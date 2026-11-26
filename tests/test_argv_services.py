"""Unit tests for the ``service_status`` argv tool (row 23, plan §5.5-§6).

The security-relevant claims are asserted directly:

* the catalog entry carries the plan's exact template: only the ``show`` verb,
  ``{unit}`` as the sole placeholder, exactly one ``--`` immediately before it,
  ``cwd="/"``, ``stdin="devnull"`` and the explicit ``PATH``/``LC_ALL``/
  ``SYSTEMD_PAGER`` environment;
* slot substitution changes exactly one argv item; leading-dash, path-bearing,
  control-character and over-long unit names never reach the child;
* the real spawn receives a list argv, ``shell=False``, ``stdin=DEVNULL``,
  ``cwd="/"``, the template env, a new session and closed fds;
* output is parsed line-by-line into the five declared fields, unknown keys are
  dropped, missing values are ``null``, and the payload matches the declared
  ``returns`` schema;
* a non-zero child exit stays ``E_UPSTREAM_FAILED`` and carries a sanitised
  stderr tail of at most 512 bytes (plan §6); a missing binary is
  ``E_BINARY_MISSING`` and nothing is spawned;
* a catalog object mutated after load (different binary, write verb, native
  kind) is an ``E_INTERNAL`` wiring error, not a command.

A fake delegate covers parsing and error plumbing; the spawn-contract test uses
a recording ``Popen`` wrapper that delegates to the real process, so the syscall
arguments are observable without depending on a live systemd.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest
from jsonschema import Draft202012Validator

from read_tools.argv.services import (
    SERVICE_STATUS_ARGV,
    SERVICE_STATUS_BINARY,
    SERVICE_STATUS_CWD,
    SERVICE_STATUS_ENV,
    SERVICE_STATUS_FIELDS,
    SERVICE_STATUS_LIMITS,
    SERVICE_STATUS_RESULT_FIELDS,
    SERVICE_STATUS_RETURNS,
    SERVICE_STATUS_TOOL,
    SERVICE_STATUS_TOOL_NAME,
    ServiceStatusRunner,
    parse_service_status,
)
from read_tools.catalog import Catalog, CatalogTool
from read_tools.envelope import ErrorCode
from read_tools.executor import (
    ARGV_STDERR_TAIL_BYTES,
    BoundedCommandRunner,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
    build_argv,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry
from read_tools.validate import ValidationError, validate_systemd_unit_name
from tools.lint_catalog import lint_catalog

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "tools" / "toolfile.schema.json"

UNIT = "dbus.service"

DEFAULT_LIMITS: dict[str, int] = {"max_output_bytes": 262144, "timeout_seconds": 15}

GOLDEN_STDOUT = (
    "LoadState=loaded\n"
    "ActiveState=active\n"
    "SubState=running\n"
    "UnitFileState=enabled\n"
    "FragmentPath=/usr/lib/systemd/system/dbus.service\n"
)

GOLDEN_PAYLOAD: dict[str, str | None] = {
    "load_state": "loaded",
    "active_state": "active",
    "sub_state": "running",
    "unit_file_state": "enabled",
    "fragment_path": "/usr/lib/systemd/system/dbus.service",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_tool() -> CatalogTool:
    """Return the shipped catalog entry as an executor-facing tool."""
    return CatalogTool.from_mapping(SERVICE_STATUS_TOOL)


def make_context(
    arguments: Mapping[str, Any] | None = None,
    *,
    limits: Mapping[str, int] | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the runner."""
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    return DispatchContext(
        tool=SERVICE_STATUS_TOOL_NAME,
        arguments=dict(arguments) if arguments is not None else {"unit": UNIT},
        limits=effective,
        policy=Policy(allowed_roots=(os.path.expanduser("~"),)),
    )


def make_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped entry."""
    return {
        "schema_version": "1.0.0",
        "catalog": {
            "name": "read_tools",
            "description": "Test catalog for the service_status row.",
            "handler_registry": "read_tools",
            "platforms": ["linux"],
        },
        "policy": {
            "allowed_roots": ["~"],
            "denied_paths": ["/etc/shadow*"],
            "denied_env_patterns": ["*KEY*"],
            "symlink_policy": "deny-any-component",
            "require_regular_file_for_read": True,
            "deny_when_running_as_root": True,
            "child_env": {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"},
            "binary_allowlist": [SERVICE_STATUS_BINARY],
        },
        "limits_defaults": dict(DEFAULT_LIMITS),
        "tools": [copy.deepcopy(dict(SERVICE_STATUS_TOOL))],
    }


def make_catalog() -> Catalog:
    """Load the one-tool document through the real loader and linter."""
    return Catalog.from_document(make_document(), expected_tool_count=1)


class FakeRunner:
    """A ``CommandRunner`` that returns (or raises) a prepared result."""

    def __init__(
        self,
        result: HandlerResult | Mapping[str, Any] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.result = result
        self.error = error
        self.calls: list[tuple[CatalogTool, DispatchContext]] = []

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult | Mapping[str, Any]:
        """Record the call and return the prepared result."""
        self.calls.append((tool, context))
        if self.error is not None:
            raise self.error
        assert self.result is not None
        return self.result


class RecordingPopen:
    """A ``Popen`` factory that records the spawn arguments and delegates."""

    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.processes: list[subprocess.Popen[bytes]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        self.calls.append((args, kwargs))
        process = cast(subprocess.Popen[bytes], subprocess.Popen(*args, **kwargs))
        self.processes.append(process)
        return process


def make_executor(delegate: FakeRunner) -> Executor:
    """Wire the real dispatch pipeline around a fake child runner."""
    return Executor(
        make_catalog(),
        HandlerRegistry(),
        command_runner=ServiceStatusRunner(delegate),
        geteuid=lambda: 1000,
    )


# ---------------------------------------------------------------------------
# Catalog entry and template
# ---------------------------------------------------------------------------


def test_the_entry_pins_the_plan_template_and_safe_spawn_options() -> None:
    """The entry is the §5.5 template: one read verb, one guarded slot."""
    execution = SERVICE_STATUS_TOOL["exec"]

    assert SERVICE_STATUS_TOOL["name"] == SERVICE_STATUS_TOOL_NAME
    assert SERVICE_STATUS_TOOL["read_only"] is True
    assert execution["kind"] == "argv"
    assert execution["binary"] == SERVICE_STATUS_BINARY == "systemctl"
    assert tuple(execution["argv"]) == SERVICE_STATUS_ARGV
    assert execution["slots"] == {"unit": {"from": "unit", "validator": "systemd-unit-name"}}
    assert execution["env"] == SERVICE_STATUS_ENV
    assert execution["cwd"] == SERVICE_STATUS_CWD == "/"
    assert execution["stdin"] == "devnull"
    assert SERVICE_STATUS_TOOL["limits"] == SERVICE_STATUS_LIMITS
    assert SERVICE_STATUS_LIMITS == {"max_output_bytes": 8192, "timeout_seconds": 3}


def test_the_slot_is_guarded_by_a_terminator_and_no_write_verb_exists() -> None:
    """``--`` precedes ``{unit}``, and the template contains only ``show``."""
    argv = SERVICE_STATUS_ARGV

    assert argv[0] == "show"
    assert argv.count("--") == 1
    assert argv.index("--") == len(argv) - 2
    assert argv.index("{unit}") == len(argv) - 1
    assert sum("{unit}" in item for item in argv) == 1
    assert sum("{" in item for item in argv) == 1

    write_verbs = {
        "start",
        "stop",
        "restart",
        "reload",
        "try-restart",
        "reload-or-restart",
        "enable",
        "disable",
        "reenable",
        "preset",
        "mask",
        "unmask",
        "isolate",
        "kill",
        "clean",
        "edit",
        "link",
        "revert",
        "set-property",
        "daemon-reload",
        "daemon-reexec",
    }
    assert write_verbs.isdisjoint(argv)


def test_the_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_loader_keeps_every_template_field_verbatim() -> None:
    """Loading performs no rewrite of argv, env, cwd, stdin, slots or limits."""
    tool = make_catalog().tool(SERVICE_STATUS_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "argv"
    assert tool.binary == SERVICE_STATUS_BINARY
    assert tool.argv == SERVICE_STATUS_ARGV
    assert tool.slots == {"unit": {"from": "unit", "validator": "systemd-unit-name"}}
    assert tool.env == SERVICE_STATUS_ENV
    assert tool.cwd == "/"
    assert tool.stdin == "devnull"
    assert tool.limits == SERVICE_STATUS_LIMITS


def test_slot_substitution_changes_exactly_one_argv_item() -> None:
    """The rendered argv is byte-identical to the template except the unit."""
    expected = [*SERVICE_STATUS_ARGV[:-1], UNIT]

    rendered = build_argv(make_tool(), {"unit": UNIT})

    assert rendered == expected
    assert rendered[:-1] == list(SERVICE_STATUS_ARGV[:-1])
    assert rendered[-1] == UNIT


@pytest.mark.parametrize(
    "unit",
    ["dbus.service", "ssh@foo.service", "a:b.service", "x" * 128, "a.service"],
)
def test_valid_unit_names_reach_the_slot_unchanged(unit: str) -> None:
    """Accepted names are byte-identical after validation (no rewriting)."""
    assert validate_systemd_unit_name(unit) == unit
    assert build_argv(make_tool(), {"unit": unit})[-1] == unit


@pytest.mark.parametrize(
    ("unit", "reason"),
    [
        ("-stop.service", "leading_dash"),
        ("--property=LoadState", "leading_dash"),
        ("a/b.service", "path_separator"),
        ("a\\b.service", "path_separator"),
        ("a\nb.service", "control_character"),
        ("a\x00b.service", "control_character"),
        ("", "empty"),
        ("x" * 129, "too_long"),
        ("dbus.service --now", "invalid_token"),
        ("dbus;reboot", "invalid_token"),
    ],
)
def test_unit_names_outside_the_validator_are_refused(unit: str, reason: str) -> None:
    """Leading-dash, path and metacharacter tokens cannot become argv items."""
    with pytest.raises(ValidationError) as caught:
        validate_systemd_unit_name(unit)

    assert caught.value.reason == reason


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def test_parse_keeps_only_the_declared_properties() -> None:
    """Unknown ``systemctl show`` keys are dropped, never passed through."""
    stdout = GOLDEN_STDOUT + "Id=dbus.service\nNames=dbus.service\nMainPID=1\n"

    assert parse_service_status(stdout) == GOLDEN_PAYLOAD


def test_parse_returns_every_field_in_declaration_order() -> None:
    """The payload always has exactly the five declared keys."""
    payload = parse_service_status(GOLDEN_STDOUT)

    assert tuple(payload) == SERVICE_STATUS_RESULT_FIELDS
    assert SERVICE_STATUS_RESULT_FIELDS == (
        "load_state",
        "active_state",
        "sub_state",
        "unit_file_state",
        "fragment_path",
    )


def test_parse_marks_a_missing_property_as_null() -> None:
    """A property the child did not print is ``None``, not an absent key."""
    payload = parse_service_status("LoadState=loaded\nActiveState=inactive\n")

    assert payload["load_state"] == "loaded"
    assert payload["active_state"] == "inactive"
    assert payload["sub_state"] is None
    assert payload["unit_file_state"] is None
    assert payload["fragment_path"] is None
    assert set(payload) == set(SERVICE_STATUS_FIELDS.values())


def test_parse_preserves_an_empty_value_distinct_from_a_missing_one() -> None:
    """``UnitFileState=`` is systemd's "unset"; it stays ``\"\"``, not ``None``."""
    payload = parse_service_status("UnitFileState=\n")

    assert payload["unit_file_state"] == ""
    assert payload["load_state"] is None


def test_parse_splits_on_the_first_equals_and_keeps_the_last_duplicate() -> None:
    """A value may contain ``=``; a repeated property's last line wins."""
    payload = parse_service_status(
        "LoadState=first\nLoadState=second\nFragmentPath=/usr/lib/x=1.service\n"
    )

    assert payload["load_state"] == "second"
    assert payload["fragment_path"] == "/usr/lib/x=1.service"


def test_parse_ignores_blank_and_unparsable_lines() -> None:
    """Blank lines and lines without ``=`` do not abort the parse."""
    payload = parse_service_status("\nnot a pair\nActiveState=active\n\t\n")

    assert payload["active_state"] == "active"
    assert payload["load_state"] is None


def test_parse_handles_crlf_output() -> None:
    """``splitlines`` removes both terminators, so values carry no stray ``\\r``."""
    payload = parse_service_status("LoadState=loaded\r\nActiveState=active\r\n")

    assert payload["load_state"] == "loaded"
    assert payload["active_state"] == "active"


def test_parse_rejects_a_non_string_document() -> None:
    """The parser accepts decoded text only; bytes are a caller bug."""
    with pytest.raises(TypeError):
        parse_service_status(b"LoadState=loaded\n")  # pyright: ignore[reportArgumentType]


def test_the_payload_matches_the_declared_returns_schema() -> None:
    """Both a full and an empty snapshot satisfy the published ``returns``."""
    validator = Draft202012Validator(SERVICE_STATUS_RETURNS)

    assert list(validator.iter_errors(GOLDEN_PAYLOAD)) == []
    assert list(validator.iter_errors(parse_service_status(""))) == []


# ---------------------------------------------------------------------------
# Runner: parsing and protocol
# ---------------------------------------------------------------------------


def test_the_runner_parses_the_delegate_stdout_and_preserves_counters() -> None:
    """The child's raw ``stdout`` becomes the parsed payload; counters survive."""
    delegate = FakeRunner(
        HandlerResult(
            data={"stdout": GOLDEN_STDOUT, "stderr": ""},
            exit_code=0,
            bytes_out=len(GOLDEN_STDOUT.encode()),
        )
    )
    context = make_context()

    result = ServiceStatusRunner(delegate).run(make_tool(), context)

    assert result.data == GOLDEN_PAYLOAD
    assert result.exit_code == 0
    assert result.bytes_out == len(GOLDEN_STDOUT.encode())
    assert result.truncated is False
    assert result.errors == 0
    assert delegate.calls == [(make_tool(), context)]


def test_the_runner_accepts_a_raw_mapping_from_the_delegate() -> None:
    """A delegate may return the bare ``{"stdout", "stderr"}`` mapping."""
    delegate = FakeRunner({"stdout": "LoadState=loaded\n", "stderr": ""})

    result = ServiceStatusRunner(delegate).run(make_tool(), make_context())

    assert result.data["load_state"] == "loaded"
    assert result.data["active_state"] is None


def test_the_runner_counts_unparsable_lines_as_errors() -> None:
    """A line the parser cannot use is visible in ``meta.errors`` (M23)."""
    delegate = FakeRunner({"stdout": "not a pair\nLoadState=loaded\n\n", "stderr": ""})

    result = ServiceStatusRunner(delegate).run(make_tool(), make_context())

    assert result.errors == 1
    assert result.data["load_state"] == "loaded"


def test_the_runner_propagates_a_truncated_result() -> None:
    """Truncation is reported, never silently repaired."""
    delegate = FakeRunner(
        HandlerResult(
            data={"stdout": "LoadState=loaded\n", "stderr": ""},
            truncated=True,
            exit_code=0,
        )
    )

    result = ServiceStatusRunner(delegate).run(make_tool(), make_context())

    assert result.truncated is True
    assert result.data["load_state"] == "loaded"


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("stdout", "argv_result_not_mapping"),
        (HandlerResult(data=["stdout"]), "argv_result_not_mapping"),
        (HandlerResult(data={}), "argv_stdout_not_string"),
        (HandlerResult(data={"stdout": None}), "argv_stdout_not_string"),
        (HandlerResult(data={"stdout": b"LoadState=loaded"}), "argv_stdout_not_string"),
    ],
)
def test_the_runner_refuses_a_delegate_that_breaks_the_result_protocol(
    raw: object,
    reason: str,
) -> None:
    """A malformed runner result is a wiring error, not a parsed payload."""
    delegate = FakeRunner(cast(Any, raw))

    with pytest.raises(ExecutionError) as caught:
        ServiceStatusRunner(delegate).run(make_tool(), make_context())

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"exec_kind": "native"}, "service_status_not_argv"),
        ({"binary": "rpm"}, "service_status_binary_mismatch"),
        ({"argv": ("stop", "--", "{unit}")}, "service_status_argv_mismatch"),
        ({"argv": SERVICE_STATUS_ARGV[:-1]}, "service_status_argv_mismatch"),
    ],
)
def test_the_runner_refuses_a_catalog_tool_mutated_after_load(
    changes: dict[str, Any],
    reason: str,
) -> None:
    """A rewritten template is refused before anything is spawned (plan T7)."""
    tool = replace(make_tool(), **changes)
    delegate = FakeRunner(HandlerResult(data={"stdout": GOLDEN_STDOUT, "stderr": ""}))

    with pytest.raises(ExecutionError) as caught:
        ServiceStatusRunner(delegate).run(tool, make_context())

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason
    assert delegate.calls == []


def test_the_runner_rejects_a_delegate_without_a_run_method() -> None:
    """A misconfigured host fails at construction, not mid-call."""
    with pytest.raises(TypeError):
        ServiceStatusRunner(object())  # pyright: ignore[reportArgumentType]


def test_the_default_delegate_is_the_bounded_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    """The default delegate resolves through ``shutil.which`` like row 10."""
    monkeypatch.setattr(shutil, "which", lambda *_args, **_kwargs: None)

    with pytest.raises(ExecutionError) as caught:
        ServiceStatusRunner().run(make_tool(), make_context())

    assert caught.value.code is ErrorCode.E_BINARY_MISSING


# ---------------------------------------------------------------------------
# Runner: real spawn contract and failure mapping
# ---------------------------------------------------------------------------


def test_the_real_spawn_uses_the_guarded_template_and_safe_popen_surface() -> None:
    """List argv, ``shell=False``, devnull stdin, ``cwd="/"``, explicit env."""
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(
        popen=popen,
        which=lambda _binary, path=None: sys.executable,
    )

    with pytest.raises(ExecutionError) as caught:
        ServiceStatusRunner(delegate).run(make_tool(), make_context())

    assert caught.value.code is ErrorCode.E_UPSTREAM_FAILED
    assert caught.value.reason == "nonzero_exit"

    args, kwargs = popen.calls[0]
    assert args[0] == [*SERVICE_STATUS_ARGV[:-1], UNIT]
    assert isinstance(args[0], list)
    assert "capture_output" not in kwargs
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["stdout"] is subprocess.PIPE
    assert kwargs["stderr"] is subprocess.PIPE
    assert kwargs["cwd"] == "/"
    assert kwargs["env"] == dict(SERVICE_STATUS_ENV)
    assert kwargs["start_new_session"] is True
    assert kwargs["close_fds"] is True
    assert kwargs["executable"] == sys.executable

    details = caught.value.details
    assert details is not None
    assert isinstance(details["exit_code"], int)
    tail = details["stderr_tail"]
    assert isinstance(tail, str) and tail
    assert len(tail.encode("utf-8")) <= ARGV_STDERR_TAIL_BYTES


def test_a_missing_binary_is_e_binary_missing_and_nothing_is_spawned() -> None:
    """Resolution happens before ``Popen``; a missing program is not ENOENT."""
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(
        popen=popen,
        which=lambda _binary, path=None: None,
    )

    with pytest.raises(ExecutionError) as caught:
        ServiceStatusRunner(delegate).run(make_tool(), make_context())

    assert caught.value.code is ErrorCode.E_BINARY_MISSING
    assert caught.value.reason == "binary_not_found"
    assert popen.calls == []


def test_the_upstream_stderr_tail_is_bounded_and_sanitised() -> None:
    """The plan's ≤512-byte tail keeps its end and drops control characters."""
    code = "import sys\nsys.stderr.write('A' * 600 + '\\x00\\x1bZ')\nsys.exit(3)\n"
    tool = CatalogTool(
        name="probe",
        category="system_state",
        description="stderr tail probe",
        parameters={"type": "object", "additionalProperties": True},
        exec_kind="argv",
        binary=sys.executable,
        argv=(sys.executable, "-c", code),
        env={},
        cwd="/",
        stdin="devnull",
    )
    delegate = BoundedCommandRunner(which=lambda _binary, path=None: sys.executable)

    with pytest.raises(ExecutionError) as caught:
        delegate.run(tool, make_context(limits={"max_output_bytes": 4096, "timeout_seconds": 5}))

    assert caught.value.code is ErrorCode.E_UPSTREAM_FAILED
    details = caught.value.details
    assert details is not None
    assert details["exit_code"] == 3
    tail = details["stderr_tail"]
    assert isinstance(tail, str)
    assert len(tail.encode("utf-8")) <= ARGV_STDERR_TAIL_BYTES
    assert "\x00" not in tail
    assert "\x1b" not in tail
    assert tail.endswith("Z")
    assert tail.startswith("A")
    assert set(tail[:-1]) == {"A"}


def test_a_silent_failure_carries_only_the_exit_code() -> None:
    """An empty stderr adds no ``stderr_tail`` key to the payload."""
    tool = CatalogTool(
        name="probe",
        category="system_state",
        description="silent failure probe",
        parameters={"type": "object", "additionalProperties": True},
        exec_kind="argv",
        binary=sys.executable,
        argv=(sys.executable, "-c", "import sys; sys.exit(3)"),
        env={},
        cwd="/",
        stdin="devnull",
    )
    delegate = BoundedCommandRunner(which=lambda _binary, path=None: sys.executable)

    with pytest.raises(ExecutionError) as caught:
        delegate.run(tool, make_context(limits={"max_output_bytes": 4096, "timeout_seconds": 5}))

    assert caught.value.details == {"exit_code": 3}


# ---------------------------------------------------------------------------
# Executor integration
# ---------------------------------------------------------------------------


def test_dispatch_returns_the_parsed_status_and_audits_the_call() -> None:
    """The real pipeline validates, runs the parsed runner, and audits once."""
    delegate = FakeRunner(
        HandlerResult(
            data={"stdout": GOLDEN_STDOUT, "stderr": ""},
            exit_code=0,
            bytes_out=len(GOLDEN_STDOUT.encode()),
        )
    )
    executor = make_executor(delegate)

    envelope = executor.dispatch(SERVICE_STATUS_TOOL_NAME, {"unit": UNIT})

    assert envelope.ok is True
    assert envelope.data == GOLDEN_PAYLOAD
    assert envelope.meta.truncated is False
    assert dict(envelope.meta.limits_applied) == dict(SERVICE_STATUS_LIMITS)

    records = executor.get_audit()
    assert len(records) == 1
    record = records[0]
    assert record.tool == SERVICE_STATUS_TOOL_NAME
    assert record.exit_code == 0
    assert record.bytes_out == len(GOLDEN_STDOUT.encode())
    assert record.argument_names == ("unit",)
    assert record.paths == {}
    assert len(delegate.calls) == 1


@pytest.mark.parametrize(
    "unit",
    [
        "-stop.service",
        "a/b.service",
        "a\\b.service",
        "a\nb.service",
        "dbus;reboot",
        "dbus.service --now",
        "x" * 129,
    ],
)
def test_dispatch_refuses_an_invalid_unit_before_running_anything(unit: str) -> None:
    """Validation rejects the token; the child runner is never called."""
    delegate = FakeRunner(HandlerResult(data={"stdout": GOLDEN_STDOUT, "stderr": ""}))
    executor = make_executor(delegate)

    envelope = executor.dispatch(SERVICE_STATUS_TOOL_NAME, {"unit": unit})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert delegate.calls == []
    assert executor.get_audit()[0].outcome.value == "rejected"


def test_dispatch_requires_the_unit_parameter() -> None:
    """The only required key is enforced structurally, with the key named."""
    delegate = FakeRunner(HandlerResult(data={"stdout": GOLDEN_STDOUT, "stderr": ""}))
    executor = make_executor(delegate)

    envelope = executor.dispatch(SERVICE_STATUS_TOOL_NAME, {})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert envelope.error.details == {"reason": "missing_required", "argument": "unit"}
    assert delegate.calls == []


def test_dispatch_surfaces_an_upstream_failure_without_retrying() -> None:
    """A child failure becomes one failed envelope with the audited stderr tail."""
    error = ExecutionError(
        ErrorCode.E_UPSTREAM_FAILED,
        reason="nonzero_exit",
        details={"exit_code": 1, "stderr_tail": "Failed to connect to bus"},
    )
    delegate = FakeRunner(error=error)
    executor = make_executor(delegate)

    envelope = executor.dispatch(SERVICE_STATUS_TOOL_NAME, {"unit": UNIT})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_UPSTREAM_FAILED
    assert envelope.error.details == {"exit_code": 1, "stderr_tail": "Failed to connect to bus"}
    assert len(delegate.calls) == 1

    record = executor.get_audit()[0]
    assert record.outcome.value == "error"
    assert record.reason == "nonzero_exit"
