"""Tests for ``executor.py`` and ``registry.py`` (plan §7.1, TODO row 9).

The dispatch pipeline is tested as a contract, not as a call graph:

* every success and every rejection leaves exactly one audit record;
* steps happen in order — privilege before lookup, structure before defaults,
  defaults before semantic validation, limits before execution;
* default resolution happens after structural validation, and a
  ``sandboxed-path`` value reaches the handler normalized;
* the audit ring buffer is bounded, the callback cannot break dispatch, and no
  record contains an environment value, file content, or query string;
* handlers fail through the closed plan error enum, never through a raw
  exception message.

The final section is the §10.2 **poisoned-catalog suite**: deliberately unsafe
catalog documents must be refused by the loader before an executor can ever be
constructed around them.
"""

from __future__ import annotations

import copy
import errno
import json
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

from read_tools.catalog import (
    Catalog,
    CatalogError,
    CatalogTool,
    load_catalog,
)
from read_tools.envelope import ERROR_MESSAGES, ErrorCode
from read_tools.executor import (
    AUDIT_CAPACITY,
    AuditOutcome,
    AuditRecord,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
    merge_limits,
)
from read_tools.policy import PathRefused, Policy, RefusalReason
from read_tools.registry import (
    HandlerNotFound,
    HandlerRegistry,
    RegistryError,
)
from read_tools.validate import ValidationError

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "catalog"
VALID_MINIMAL = FIXTURE_DIR / "valid_minimal.json"
VALID_ARGV = FIXTURE_DIR / "valid_argv.json"

HANDLER_ID = "filesystem.read_file"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def fixture(name: str | Path) -> dict[str, Any]:
    """Return a fresh parsed copy of a catalog fixture."""
    path = name if isinstance(name, Path) else FIXTURE_DIR / name
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def build_catalog(
    tmp_path: Path,
    document: dict[str, Any] | None = None,
    *,
    expected_tool_count: int = 1,
) -> Catalog:
    """Load a fixture around ``tmp_path`` as the expanded ``{cwd}`` root.

    The stub handlers in this module return deliberately arbitrary payloads to
    observe pipeline mechanics, so the fixture's real ``returns`` contracts are
    removed. Row 29's ``tests/test_integration.py`` owns the strict-returns
    contract check and exercises it through the shipped catalog.
    """
    source = copy.deepcopy(document if document is not None else fixture(VALID_MINIMAL))
    for tool in source.get("tools", []):
        if isinstance(tool, dict):
            tool.pop("returns", None)
    return Catalog.from_document(
        source,
        cwd=str(tmp_path),
        expected_tool_count=expected_tool_count,
    )


def make_sandbox(tmp_path: Path) -> Path:
    """Write a regular file under the test root and return its path."""
    target = tmp_path / "target.txt"
    target.write_text("one\ntwo\nthree\n", encoding="utf-8")
    return target


class RecordingHandler:
    """A native handler that records its context and returns a canned result."""

    def __init__(self, result: Any = None) -> None:
        self.contexts: list[DispatchContext] = []
        self.result = result

    def __call__(self, context: DispatchContext) -> Any:
        self.contexts.append(context)
        if self.result is not None:
            return self.result
        return {"path": context.arguments.get("path"), "content": "one\ntwo\nthree\n"}


class RecordingRunner:
    """A fake argv runner for row 9's execution seam (row 10 owns the real one)."""

    def __init__(self) -> None:
        self.calls: list[tuple[CatalogTool, DispatchContext]] = []

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
        self.calls.append((tool, context))
        return HandlerResult(data={"unit": context.arguments["unit"]}, exit_code=0)


def build_executor(
    tmp_path: Path,
    *,
    document: dict[str, Any] | None = None,
    handler: Any = None,
    registry: HandlerRegistry | None = None,
    **kwargs: Any,
) -> Executor:
    """Build an executor over the read_file fixture with a recording handler."""
    catalog = build_catalog(tmp_path, document)
    if registry is None:
        registry = HandlerRegistry()
        registry.register(HANDLER_ID, handler if handler is not None else RecordingHandler())
    kwargs.setdefault("geteuid", lambda: 1000)
    return Executor(catalog, registry, **kwargs)


def audit_dicts(executor: Executor) -> list[dict[str, Any]]:
    """Return the JSON projection of every buffered audit record."""
    return [record.to_dict() for record in executor.get_audit()]


# ---------------------------------------------------------------------------
# Success path and the single audit record
# ---------------------------------------------------------------------------


def test_success_envelope_and_audit_record(tmp_path: Path) -> None:
    """A valid call returns data and leaves one complete success record."""
    target = make_sandbox(tmp_path)
    handler = RecordingHandler()
    executor = build_executor(tmp_path, handler=handler)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.ok is True
    assert envelope.tool == "read_file"
    assert envelope.error is None
    assert envelope.data == {"path": str(target), "content": "one\ntwo\nthree\n"}
    assert envelope.meta.truncated is False
    assert envelope.meta.skipped == 0
    assert envelope.meta.errors == 0
    assert envelope.meta.limits_applied["max_output_bytes"] == 262144
    assert envelope.meta.limits_applied["max_lines"] == 2000
    assert envelope.meta.duration_ms >= 0

    context = handler.contexts[0]
    assert context.tool == "read_file"
    assert context.handler_id == HANDLER_ID
    assert context.arguments == {"path": str(target), "offset": 1, "limit": 200}
    assert context.limits == envelope.meta.limits_applied
    assert context.policy is executor.catalog.policy

    records = executor.get_audit()
    assert len(records) == 1
    record = records[0]
    assert record.call_id == 1
    assert record.timestamp > 0
    assert record.tool == "read_file"
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.stage == "return"
    assert record.error_code is None
    assert record.validator is None
    assert record.reason is None
    assert record.effective_limits == envelope.meta.limits_applied
    assert record.duration_ms >= 0
    assert record.exit_code is None
    assert record.bytes_out is not None and record.bytes_out > 0
    assert record.skipped == 0
    assert record.errors == 0
    assert record.argument_names == ("path", "offset", "limit")
    assert record.paths == {"path": str(target)}


def test_call_alias_and_audit_projection_are_json_ready(tmp_path: Path) -> None:
    """``call`` is the plan vocabulary and the audit projection is plain JSON."""
    target = make_sandbox(tmp_path)
    executor = build_executor(tmp_path)

    envelope = executor.call("read_file", {"path": str(target)})

    assert envelope.ok
    projection = audit_dicts(executor)
    assert projection[0]["outcome"] == "success"
    json.dumps(projection)


def test_defaults_are_applied_after_validation_without_mutating_input(tmp_path: Path) -> None:
    """Defaults fill absent keys; the caller's argument mapping is untouched."""
    target = make_sandbox(tmp_path)
    handler = RecordingHandler()
    executor = build_executor(tmp_path, handler=handler)
    supplied = {"path": str(target)}

    envelope = executor.dispatch("read_file", supplied)

    assert envelope.ok
    assert supplied == {"path": str(target)}
    assert handler.contexts[0].arguments["offset"] == 1
    assert handler.contexts[0].arguments["limit"] == 200


def test_semantic_validation_hands_the_handler_a_normalized_path(tmp_path: Path) -> None:
    """The path a handler opens is the normalized string the policy walked."""
    target = make_sandbox(tmp_path)
    handler = RecordingHandler()
    executor = build_executor(tmp_path, handler=handler)
    requested = f"{tmp_path}/./target.txt"

    envelope = executor.dispatch("read_file", {"path": requested})

    assert envelope.ok
    assert handler.contexts[0].arguments["path"] == str(target)
    assert executor.get_audit()[0].paths == {"path": str(target)}


def test_lower_tool_limit_wins_in_meta_and_audit(tmp_path: Path) -> None:
    """A tool limit may lower a default; the effective set reflects it."""
    target = make_sandbox(tmp_path)
    document = fixture(VALID_MINIMAL)
    document["tools"][0]["limits"] = {"max_output_bytes": 1024, "max_lines": 10}
    executor = build_executor(tmp_path, document=document)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.meta.limits_applied["max_output_bytes"] == 1024
    assert envelope.meta.limits_applied["max_lines"] == 10
    assert envelope.meta.limits_applied["max_input_bytes"] == 1048576
    assert executor.get_audit()[0].effective_limits["max_output_bytes"] == 1024


def test_handler_result_counters_reach_meta_and_audit(tmp_path: Path) -> None:
    """``skipped``/``errors``/``truncated`` are never silently dropped."""
    target = make_sandbox(tmp_path)
    handler = RecordingHandler(
        HandlerResult(
            data={"path": str(target), "lines": 1},
            truncated=True,
            skipped=2,
            errors=3,
            bytes_out=7,
            exit_code=0,
        )
    )
    executor = build_executor(tmp_path, handler=handler)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.ok
    assert envelope.meta.truncated is True
    assert envelope.meta.skipped == 2
    assert envelope.meta.errors == 3
    record = executor.get_audit()[0]
    assert record.skipped == 2
    assert record.errors == 3
    assert record.bytes_out == 7
    assert record.exit_code == 0


def test_plain_mapping_handler_result_is_wrapped(tmp_path: Path) -> None:
    """A handler may return just its data mapping."""
    target = make_sandbox(tmp_path)
    executor = build_executor(tmp_path, handler=RecordingHandler({"ok": True}))

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.ok
    assert envelope.data == {"ok": True}
    assert executor.get_audit()[0].bytes_out == len(b'{"ok": true}')


# ---------------------------------------------------------------------------
# Pipeline order and rejection auditing
# ---------------------------------------------------------------------------


def test_privilege_is_checked_before_tool_lookup(tmp_path: Path) -> None:
    """A root invocation is refused even when the tool name is also unknown."""
    handler = RecordingHandler()
    executor = build_executor(tmp_path, handler=handler, geteuid=lambda: 0)

    envelope = executor.dispatch("not_a_tool", {})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PRIVILEGED
    assert envelope.error.message == ERROR_MESSAGES[ErrorCode.E_PRIVILEGED]
    assert handler.contexts == []
    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.REJECTED
    assert record.stage == "privilege"
    assert record.validator == "privilege"
    assert record.reason == "euid_is_root"


def test_policy_can_allow_root_when_configured(tmp_path: Path) -> None:
    """``deny_when_running_as_root: false`` is honoured but still audited."""
    target = make_sandbox(tmp_path)
    catalog = build_catalog(tmp_path)
    catalog = replace(catalog, deny_when_running_as_root=False)
    registry = HandlerRegistry()
    registry.register(HANDLER_ID, RecordingHandler())
    executor = Executor(catalog, registry, geteuid=lambda: 0)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.ok
    assert executor.get_audit()[0].outcome is AuditOutcome.SUCCESS


@pytest.mark.parametrize("name", ["read_file ", "READ_FILE", "file"])
def test_tool_lookup_is_exact_and_audited(tmp_path: Path, name: str) -> None:
    """Lookup is exact; a rejected name leaves a rejection record."""
    handler = RecordingHandler()
    executor = build_executor(tmp_path, handler=handler)

    envelope = executor.dispatch(name, {})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_UNKNOWN_TOOL
    assert envelope.tool == name
    assert handler.contexts == []
    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.REJECTED
    assert record.stage == "tool_lookup"
    assert record.validator == "tool-lookup"
    assert record.reason == "unknown_tool"
    assert record.effective_limits  # defaults are still reported


def test_invalid_tool_name_type_is_fail_closed(tmp_path: Path) -> None:
    """A non-string tool name becomes an unknown-tool envelope, not a crash."""
    executor = build_executor(tmp_path)

    envelope = executor.dispatch(cast(Any, 17), {})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_UNKNOWN_TOOL
    assert envelope.tool == "<invalid>"


def test_unknown_argument_key_is_rejected_before_defaults(tmp_path: Path) -> None:
    """Unknown keys are refused and the offending key is in envelope details."""
    target = make_sandbox(tmp_path)
    handler = RecordingHandler()
    executor = build_executor(tmp_path, handler=handler)

    envelope = executor.dispatch("read_file", {"path": str(target), "extra": 1})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert envelope.error.details == {"argument": "extra", "reason": "unknown_key"}
    assert handler.contexts == []
    record = executor.get_audit()[0]
    assert record.stage == "structure"
    assert record.validator == "structural"
    assert record.reason == "unknown_key"
    assert record.argument_names == ("path", "extra")


def test_missing_required_key_is_rejected(tmp_path: Path) -> None:
    """A missing required parameter names the missing key."""
    executor = build_executor(tmp_path)

    envelope = executor.dispatch("read_file", {})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert envelope.error.details == {"argument": "path", "reason": "missing_required"}


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ({"offset": "1"}, "type"),
        ({"offset": True}, "type"),
        ({"offset": 0}, "minimum"),
        ({"limit": 5000}, "maximum"),
        ({"path": 17}, "type"),
    ],
)
def test_schema_keyword_failures_are_rejected(
    tmp_path: Path,
    arguments: dict[str, Any],
    reason: str,
) -> None:
    """Type, minimum, maximum, and boolean-as-integer all fail structurally."""
    target = make_sandbox(tmp_path)
    payload = {"path": str(target), **arguments}
    executor = build_executor(tmp_path)

    envelope = executor.dispatch("read_file", payload)

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert envelope.error.details is not None
    assert envelope.error.details["reason"] == reason
    assert envelope.error.details["argument"] in arguments


def test_non_object_arguments_are_rejected(tmp_path: Path) -> None:
    """Model-supplied arguments must be a JSON object."""
    executor = build_executor(tmp_path)

    envelope = executor.dispatch("read_file", cast(Any, ["not", "an", "object"]))

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert envelope.error.details == {"reason": "arguments_not_object"}


def test_none_arguments_are_rejected(tmp_path: Path) -> None:
    """JSON null is not an argument object."""
    executor = build_executor(tmp_path)

    envelope = executor.dispatch("read_file", None)

    assert envelope.error is not None
    assert envelope.error.details == {"reason": "arguments_not_object"}


def test_unimplemented_validator_is_refused_at_dispatch(tmp_path: Path) -> None:
    """A post-load mutation cannot smuggle an unknown validator past the loader."""
    target = make_sandbox(tmp_path)
    document = fixture(VALID_MINIMAL)
    tool = CatalogTool.from_mapping(document["tools"][0])
    tool.parameters["properties"]["offset"]["x-validator"] = "no-such-validator"
    catalog = Catalog(
        schema_version="1.0.0",
        metadata={},
        policy=Policy(allowed_roots=(str(tmp_path),)),
        limits_defaults=dict(document["limits_defaults"]),
        tools=(tool,),
    )
    executor = Executor(catalog, HandlerRegistry(), geteuid=lambda: 1000)

    envelope = executor.dispatch("read_file", {"path": str(target), "offset": 1})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert envelope.error.details == {
        "argument": "offset",
        "validator": "no-such-validator",
    }
    record = executor.get_audit()[0]
    assert record.stage == "structure"
    assert record.validator == "structural"
    assert record.reason == "unimplemented_validator"


def test_invalid_parameter_schema_becomes_internal_error(tmp_path: Path) -> None:
    """A malformed post-load schema is E_INTERNAL, not a traceback."""
    target = make_sandbox(tmp_path)
    document = fixture(VALID_MINIMAL)
    tool = CatalogTool.from_mapping(document["tools"][0])
    parameters = cast(dict[str, Any], tool.parameters)
    parameters["type"] = ["object", 17]  # not a valid JSON Schema type list
    catalog = Catalog(
        schema_version="1.0.0",
        metadata={},
        policy=Policy(allowed_roots=(str(tmp_path),)),
        limits_defaults=dict(document["limits_defaults"]),
        tools=(tool,),
    )
    executor = Executor(catalog, HandlerRegistry(), geteuid=lambda: 1000)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INTERNAL
    assert executor.get_audit()[0].reason == "invalid_parameter_schema"


def test_limit_above_default_after_load_is_refused(tmp_path: Path) -> None:
    """A catalog mutated after load cannot widen an effective cap."""
    target = make_sandbox(tmp_path)
    catalog = build_catalog(tmp_path)
    limits = cast(dict[str, int], catalog.tools[0].limits)
    limits["max_lines"] = 999999
    registry = HandlerRegistry()
    registry.register(HANDLER_ID, RecordingHandler())
    executor = Executor(catalog, registry, geteuid=lambda: 1000)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_CATALOG
    record = executor.get_audit()[0]
    assert record.stage == "limits"
    assert record.reason == "limit_exceeds_default"


# ---------------------------------------------------------------------------
# Semantic validators
# ---------------------------------------------------------------------------


def test_denied_path_is_refused_with_reason_only_in_audit(tmp_path: Path) -> None:
    """A deny-list hit collapses to E_PATH_REFUSED; the reason stays in audit."""
    secret = tmp_path / ".env"
    secret.write_text("SECRET=1\n", encoding="utf-8")
    document = fixture(VALID_MINIMAL)
    document["policy"]["denied_paths"] = ["**/.env"]
    handler = RecordingHandler()
    executor = build_executor(tmp_path, document=document, handler=handler)

    envelope = executor.dispatch("read_file", {"path": str(secret)})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED
    assert envelope.error.message == ERROR_MESSAGES[ErrorCode.E_PATH_REFUSED]
    assert handler.contexts == []
    record = executor.get_audit()[0]
    assert record.stage == "semantic"
    assert record.validator == "sandboxed-path"
    assert record.reason == "denied_pattern"
    assert record.detail == "pattern[0]"
    assert record.paths == {"path": str(secret)}


@pytest.mark.parametrize(
    "requested",
    ["../escape", "/not/an/allowed/root", "-leading-dash"],
)
def test_path_policy_failures_are_refused(tmp_path: Path, requested: str) -> None:
    """Traversal, outside-root paths, and leading-dash segments all refuse."""
    executor = build_executor(tmp_path)

    envelope = executor.dispatch("read_file", {"path": requested})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED
    record = executor.get_audit()[0]
    assert record.validator == "sandboxed-path"
    assert record.reason in {
        "parent_segment",
        "outside_allowed_roots",
        "leading_dash_segment",
        "not_found",
        "permission_denied",
        "not_a_directory",
        "symlink_component",
        "control_character",
        "empty",
        "too_long",
    }


def test_bounded_int_cap_uses_effective_limits(tmp_path: Path) -> None:
    """A parameter named like a limit key is intersected with that cap."""
    target = make_sandbox(tmp_path)
    document = fixture(VALID_MINIMAL)
    document["tools"][0]["parameters"]["properties"]["max_depth"] = {
        "type": "integer",
        "minimum": 0,
        "maximum": 20,
        "x-validator": "bounded-int",
    }
    executor = build_executor(tmp_path, document=document)

    envelope = executor.dispatch("read_file", {"path": str(target), "max_depth": 9})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    record = executor.get_audit()[0]
    assert record.validator == "bounded-int"
    assert record.reason == "above_cap"


def test_enum_and_query_validators_run_in_the_chain(tmp_path: Path) -> None:
    """enum-token and query-string are reached through the same dispatcher."""
    target = make_sandbox(tmp_path)
    document = fixture(VALID_MINIMAL)
    properties = document["tools"][0]["parameters"]["properties"]
    properties["sort"] = {
        "type": "string",
        "enum": ["name", "size"],
        "x-validator": "enum-token",
    }
    properties["query"] = {"type": "string", "x-validator": "query-string"}
    executor = build_executor(tmp_path, document=document)

    bad_enum = executor.dispatch("read_file", {"path": str(target), "sort": "mtime"})
    bad_query = executor.dispatch(
        "read_file",
        {"path": str(target), "query": "bad\nquery"},
    )

    assert bad_enum.error is not None and bad_enum.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert bad_query.error is not None and bad_query.error.code is ErrorCode.E_INVALID_ARGUMENT
    records = executor.get_audit()
    # ``enum`` is a structural (§7.1 step 3) check first; query shape is §7.2.
    assert records[0].validator == "structural"
    assert records[0].reason == "enum"
    assert records[1].validator == "query-string"
    assert records[1].reason == "control_character"


# ---------------------------------------------------------------------------
# Execution seam and handler failures
# ---------------------------------------------------------------------------


def test_missing_handler_is_a_wiring_error(tmp_path: Path) -> None:
    """A catalog capability the host did not register becomes E_INTERNAL."""
    target = make_sandbox(tmp_path)
    executor = build_executor(tmp_path, registry=HandlerRegistry())

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INTERNAL
    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.ERROR
    assert record.stage == "execute"
    assert record.reason == "handler_not_registered"
    assert record.detail == HANDLER_ID


def test_native_tool_without_handler_id_is_refused(tmp_path: Path) -> None:
    """A native catalog entry without a logical handler id cannot dispatch."""
    target = make_sandbox(tmp_path)
    document = fixture(VALID_MINIMAL)
    del document["tools"][0]["exec"]["handler"]
    # The schema requires a handler for native tools, so construct directly.
    tool = CatalogTool.from_mapping(document["tools"][0])
    catalog = Catalog(
        schema_version="1.0.0",
        metadata={},
        policy=Policy(allowed_roots=(str(tmp_path),)),
        limits_defaults=dict(document["limits_defaults"]),
        tools=(tool,),
    )
    executor = Executor(catalog, HandlerRegistry(), geteuid=lambda: 1000)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INTERNAL
    assert executor.get_audit()[0].reason == "handler_id_missing"


def test_argv_without_runner_is_refused(tmp_path: Path) -> None:
    """Row 10 supplies the argv runner; the row 9 seam fails closed without it."""
    catalog = build_catalog(tmp_path, fixture(VALID_ARGV))
    executor = Executor(catalog, HandlerRegistry(), geteuid=lambda: 1000)

    envelope = executor.dispatch("service_status", {"unit": "dbus.service"})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INTERNAL
    record = executor.get_audit()[0]
    assert record.stage == "execute"
    assert record.reason == "command_runner_unavailable"


def test_argv_runner_receives_validated_context(tmp_path: Path) -> None:
    """The execution seam gets the tool and the validated, defaulted arguments."""
    catalog = build_catalog(tmp_path, fixture(VALID_ARGV))
    runner = RecordingRunner()
    executor = Executor(catalog, HandlerRegistry(), command_runner=runner, geteuid=lambda: 1000)

    envelope = executor.dispatch("service_status", {"unit": "dbus.service"})

    assert envelope.ok
    assert envelope.data == {"unit": "dbus.service"}
    tool, context = runner.calls[0]
    assert tool.name == "service_status"
    assert context.tool == "service_status"
    assert context.arguments == {"unit": "dbus.service"}
    assert context.limits["timeout_seconds"] == 3
    record = executor.get_audit()[0]
    assert record.exit_code == 0
    assert record.bytes_out is not None


@pytest.mark.parametrize(
    ("error", "code", "reason"),
    [
        (OSError(errno.ENOENT, "x"), ErrorCode.E_NOT_FOUND, "ENOENT"),
        (OSError(errno.EACCES, "x"), ErrorCode.E_PERMISSION_DENIED, "EACCES"),
        (OSError(errno.ENOTDIR, "x"), ErrorCode.E_NOT_A_DIRECTORY, "ENOTDIR"),
        (OSError(errno.EISDIR, "x"), ErrorCode.E_NOT_REGULAR_FILE, "EISDIR"),
        (OSError("no errno"), ErrorCode.E_INTERNAL, "os_error"),
    ],
)
def test_os_errors_use_the_closed_errno_table(
    tmp_path: Path,
    error: OSError,
    code: ErrorCode,
    reason: str,
) -> None:
    """Handlers raise ``OSError``; the executor maps it through §7.3."""
    target = make_sandbox(tmp_path)

    def failing(_context: DispatchContext) -> Any:
        raise error

    executor = build_executor(tmp_path, handler=failing)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is code
    assert envelope.error.message == ERROR_MESSAGES[code]
    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.ERROR
    assert record.validator == "handler"
    assert record.reason == reason


def test_execution_error_preserves_machine_details(tmp_path: Path) -> None:
    """A handler's domain failure keeps its code and JSON details."""
    target = make_sandbox(tmp_path)

    def failing(_context: DispatchContext) -> Any:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="malformed_json",
            detail="line 3",
            details={"format": "json"},
        )

    executor = build_executor(tmp_path, handler=failing)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PARSE_FAILED
    assert envelope.error.details == {"format": "json"}
    record = executor.get_audit()[0]
    assert record.reason == "malformed_json"
    assert record.detail == "line 3"


def test_handler_validation_error_is_mapped(tmp_path: Path) -> None:
    """A handler that raises ``ValidationError`` still gets a plan code."""
    target = make_sandbox(tmp_path)

    def failing(_context: DispatchContext) -> Any:
        raise ValidationError("query-string", "query", "too_long")

    executor = build_executor(tmp_path, handler=failing)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert executor.get_audit()[0].validator == "query-string"
    assert executor.get_audit()[0].reason == "too_long"


def test_handler_path_refusal_is_mapped(tmp_path: Path) -> None:
    """A ``PathRefused`` from a handler collapses to E_PATH_REFUSED."""
    target = make_sandbox(tmp_path)

    def failing(_context: DispatchContext) -> Any:
        raise PathRefused(RefusalReason.DENIED_PATTERN, detail="pattern[2]")

    executor = build_executor(tmp_path, handler=failing)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED
    record = executor.get_audit()[0]
    assert record.validator == "sandboxed-path"
    assert record.reason == "denied_pattern"


def test_handler_catalog_error_is_mapped(tmp_path: Path) -> None:
    """A catalog refusal raised during execution keeps its fixed code."""
    target = make_sandbox(tmp_path)

    def failing(_context: DispatchContext) -> Any:
        raise CatalogError("structure", detail="synthetic")

    executor = build_executor(tmp_path, handler=failing)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_CATALOG
    assert envelope.error.details == {"reason": "structure", "path": "$", "detail": "synthetic"}
    assert executor.get_audit()[0].validator == "catalog"


def test_unexpected_handler_exception_does_not_leak_its_message(tmp_path: Path) -> None:
    """E_INTERNAL records the class name, never ``str(exc)``."""
    target = make_sandbox(tmp_path)
    secret = "SECRET-FILE-CONTENT"

    def failing(_context: DispatchContext) -> Any:
        raise RuntimeError(secret)

    executor = build_executor(tmp_path, handler=failing)

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INTERNAL
    record = executor.get_audit()[0]
    assert record.reason == "RuntimeError"
    assert record.detail is None
    assert secret not in json.dumps(audit_dicts(executor))


def test_non_mapping_handler_result_is_rejected(tmp_path: Path) -> None:
    """A handler returning a list violates the result contract."""
    target = make_sandbox(tmp_path)
    executor = build_executor(tmp_path, handler=lambda _context: ["not", "a", "mapping"])

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INTERNAL
    record = executor.get_audit()[0]
    assert record.stage == "postprocess"
    assert record.validator == "postprocess"
    assert record.reason == "handler_result_not_mapping"
    assert record.outcome is AuditOutcome.ERROR


# ---------------------------------------------------------------------------
# Audit buffer, callback, and data hygiene
# ---------------------------------------------------------------------------


def test_audit_ring_buffer_is_bounded_and_keeps_newest(tmp_path: Path) -> None:
    """The oldest records fall out once the buffer is full (plan R6)."""
    target = make_sandbox(tmp_path)
    executor = build_executor(tmp_path, audit_capacity=2)

    for _ in range(3):
        assert executor.dispatch("read_file", {"path": str(target)}).ok

    records = executor.get_audit()
    assert executor.audit_capacity == 2
    assert [record.call_id for record in records] == [2, 3]
    assert all(record.outcome is AuditOutcome.SUCCESS for record in records)


def test_clear_audit_keeps_the_call_counter(tmp_path: Path) -> None:
    """Clearing records does not reuse call ids."""
    target = make_sandbox(tmp_path)
    executor = build_executor(tmp_path)

    assert executor.dispatch("read_file", {"path": str(target)}).ok
    executor.clear_audit()
    assert executor.get_audit() == ()
    assert executor.dispatch("read_file", {"path": str(target)}).ok
    assert executor.get_audit()[0].call_id == 2


def test_audit_callback_sees_every_record_and_cannot_break_dispatch(tmp_path: Path) -> None:
    """A host callback is notified after buffering; its exception is contained."""
    target = make_sandbox(tmp_path)
    seen: list[int] = []

    def callback(record: AuditRecord) -> None:
        seen.append(record.call_id)
        if record.call_id == 2:
            raise RuntimeError("host callback bug")

    executor = build_executor(tmp_path, audit_callback=callback)

    first = executor.dispatch("read_file", {"path": str(target)})
    second = executor.dispatch("read_file", {"path": str(target)})
    third = executor.dispatch("nope", {})

    assert first.ok and second.ok
    assert third.ok is False
    assert seen == [1, 2, 3]
    assert len(executor.get_audit()) == 3


def test_audit_never_keeps_query_strings_or_file_contents(tmp_path: Path) -> None:
    """Only path values are retained; query values and data stay out."""
    target = make_sandbox(tmp_path)
    document = fixture(VALID_MINIMAL)
    document["tools"][0]["parameters"]["properties"]["query"] = {
        "type": "string",
        "x-validator": "query-string",
    }
    secret_query = "SECRET-QUERY-STRING"
    secret_content = "SECRET-FILE-CONTENT"
    handler = RecordingHandler({"content": secret_content})
    executor = build_executor(tmp_path, document=document, handler=handler)

    envelope = executor.dispatch(
        "read_file",
        {"path": str(target), "query": secret_query},
    )

    assert envelope.ok
    assert envelope.data == {"content": secret_content}
    record = executor.get_audit()[0]
    assert record.argument_names == ("path", "query", "offset", "limit")
    assert "query" in record.argument_names
    assert record.paths == {"path": str(target)}
    serialized = json.dumps(audit_dicts(executor))
    assert secret_query not in serialized
    assert secret_content not in serialized


@pytest.mark.parametrize(
    ("kwargs", "exception"),
    [
        ({"audit_capacity": 0}, ValueError),
        ({"audit_capacity": True}, TypeError),
        ({"audit_capacity": "2"}, TypeError),
        ({"audit_callback": 17}, TypeError),
        ({"clock": 17}, TypeError),
        ({"geteuid": 17}, TypeError),
        ({"command_runner": object()}, TypeError),
    ],
)
def test_executor_constructor_validates_its_collaborators(
    tmp_path: Path,
    kwargs: dict[str, Any],
    exception: type[Exception],
) -> None:
    """Misconfigured audit/clock/runner collaborators fail loudly at startup."""
    catalog = build_catalog(tmp_path)
    with pytest.raises(exception):
        Executor(catalog, HandlerRegistry(), **kwargs)


def test_audit_projection_never_contains_raw_os_text(tmp_path: Path) -> None:
    """An OS error's filename never reaches the audit projection."""
    target = make_sandbox(tmp_path)
    filename = "SECRET-PATH-NAME"

    def failing(_context: DispatchContext) -> Any:
        raise OSError(errno.ENOENT, "not found", filename)

    executor = build_executor(tmp_path, handler=failing)
    executor.dispatch("read_file", {"path": str(target)})

    assert filename not in json.dumps(audit_dicts(executor))


# ---------------------------------------------------------------------------
# Result and audit value-object invariants
# ---------------------------------------------------------------------------


def test_audit_capacity_default_matches_the_plan() -> None:
    """The plan's ring buffer default is 1024 records."""
    assert AUDIT_CAPACITY == 1024


@pytest.mark.parametrize(
    "kwargs",
    [
        {"truncated": 1},
        {"skipped": -1},
        {"skipped": True},
        {"errors": "1"},
        {"bytes_out": -1},
        {"bytes_out": True},
        {"exit_code": True},
    ],
)
def test_handler_result_rejects_impossible_counters(kwargs: dict[str, Any]) -> None:
    """Counters are validated where they enter, not after they are audited."""
    with pytest.raises((TypeError, ValueError)):
        HandlerResult(data={}, **kwargs)


def test_audit_record_rejects_impossible_counters() -> None:
    """Audit records are value objects with checked non-negative counters."""
    with pytest.raises(ValueError):
        AuditRecord(
            call_id=1,
            timestamp=0.0,
            tool="x",
            outcome=AuditOutcome.SUCCESS,
            stage="return",
            skipped=-1,
        )
    with pytest.raises(TypeError):
        AuditRecord(
            call_id=True, timestamp=0.0, tool="x", outcome=AuditOutcome.SUCCESS, stage="return"
        )


def test_merge_limits_only_lowers_and_ignores_non_integers() -> None:
    """Merging takes ``min`` per key and drops non-integer noise."""
    defaults = {"max_lines": 2000, "max_entries": 1000}
    overrides = cast(dict[str, int], {"max_lines": 50, "max_entries": 5000, "new": "x"})

    merged = merge_limits(defaults, overrides)

    assert merged["max_lines"] == 50
    assert merged["max_entries"] == 1000
    assert "new" not in merged
    assert merge_limits({"a": 1}, {"a": 2}) == {"a": 1}
    assert merge_limits(cast(Any, {17: 1, "b": True}), cast(Any, {"c": 3})) == {"c": 3}


def test_executor_exposes_its_registry(tmp_path: Path) -> None:
    """The handler table is observable, so a host can diagnose a wiring gap."""
    registry = HandlerRegistry({HANDLER_ID: RecordingHandler()})
    executor = build_executor(tmp_path, registry=registry)

    assert executor.registry is registry
    assert executor.registry.names == (HANDLER_ID,)


def test_execution_error_requires_a_plan_code() -> None:
    """A handler cannot invent an error code outside the closed enum."""
    with pytest.raises(TypeError):
        ExecutionError(cast(Any, "E_INTERNAL"), reason="bad")


def test_unencodable_handler_data_has_no_payload_size(tmp_path: Path) -> None:
    """A non-JSON result still returns an envelope; ``bytes_out`` is unknown."""
    target = make_sandbox(tmp_path)
    executor = build_executor(tmp_path, handler=RecordingHandler({"object": object()}))

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.ok
    assert executor.get_audit()[0].bytes_out is None


def test_nested_defaults_and_semantic_validation(tmp_path: Path) -> None:
    """Defaults and the validator chain descend into object parameters."""
    target = make_sandbox(tmp_path)
    parameters = {
        "type": "object",
        "additionalProperties": False,
        "required": ["path"],
        "properties": {
            "path": {"type": "string", "x-validator": "sandboxed-path"},
            "options": {
                "type": "object",
                "additionalProperties": False,
                "default": {"max_depth": 2},
                "properties": {
                    "max_depth": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 20,
                        "default": 5,
                        "x-validator": "bounded-int",
                    }
                },
            },
        },
    }
    tool = CatalogTool(
        name="read_file",
        category="filesystem",
        description="nested test",
        parameters=parameters,
        handler=HANDLER_ID,
    )
    catalog = Catalog(
        schema_version="1.0.0",
        metadata={},
        policy=Policy(allowed_roots=(str(tmp_path),)),
        limits_defaults={"max_output_bytes": 1024, "max_depth": 8},
        tools=(tool,),
    )
    handler = RecordingHandler()
    registry = HandlerRegistry({HANDLER_ID: handler})
    executor = Executor(catalog, registry, geteuid=lambda: 1000)

    good = executor.dispatch("read_file", {"path": str(target), "options": {"max_depth": 3}})
    bad = executor.dispatch("read_file", {"path": str(target), "options": {"max_depth": 9}})

    assert good.ok
    assert handler.contexts[0].arguments["options"] == {"max_depth": 3}
    assert bad.error is not None and bad.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert executor.get_audit()[1].validator == "bounded-int"
    assert executor.get_audit()[1].reason == "above_cap"


def test_nested_default_object_is_filled(tmp_path: Path) -> None:
    """An object-level default is applied and then its own defaults are filled."""
    target = make_sandbox(tmp_path)
    parameters = {
        "type": "object",
        "additionalProperties": False,
        "required": ["path"],
        "properties": {
            "path": {"type": "string", "x-validator": "sandboxed-path"},
            "options": {
                "type": "object",
                "additionalProperties": False,
                "default": {},
                "properties": {
                    "limit": {"type": "integer", "default": 4},
                },
            },
        },
    }
    tool = CatalogTool(
        name="read_file",
        category="filesystem",
        description="nested defaults",
        parameters=parameters,
        handler=HANDLER_ID,
    )
    catalog = Catalog(
        schema_version="1.0.0",
        metadata={},
        policy=Policy(allowed_roots=(str(tmp_path),)),
        limits_defaults={"max_output_bytes": 1024},
        tools=(tool,),
    )
    handler = RecordingHandler()
    executor = Executor(
        catalog,
        HandlerRegistry({HANDLER_ID: handler}),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.ok
    assert handler.contexts[0].arguments["options"] == {"limit": 4}


def test_dispatch_context_is_a_defensive_copy(tmp_path: Path) -> None:
    """A handler cannot mutate the arguments or limits it was handed."""
    policy = Policy(allowed_roots=(str(tmp_path),))
    arguments: dict[str, Any] = {"x": 1}
    limits = {"max_lines": 1}

    context = DispatchContext(tool="t", arguments=arguments, limits=limits, policy=policy)
    arguments["x"] = 2
    limits["max_lines"] = 2

    assert context.arguments == {"x": 1}
    assert context.limits == {"max_lines": 1}


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


def test_registry_register_lookup_and_unregister() -> None:
    """The registry is an explicit, ordered id -> callable map."""
    handler = RecordingHandler()
    registry = HandlerRegistry()

    registry.register(HANDLER_ID, handler)

    assert len(registry) == 1
    assert HANDLER_ID in registry
    assert list(registry) == [HANDLER_ID]
    assert registry.names == (HANDLER_ID,)
    assert registry.get(HANDLER_ID) is handler
    assert registry.require(HANDLER_ID) is handler
    assert registry.get("absent") is None
    assert "absent" not in registry
    assert HANDLER_ID in repr(registry)
    assert registry.unregister(HANDLER_ID) is True
    assert registry.unregister(HANDLER_ID) is False
    assert len(registry) == 0


def test_registry_constructor_and_copy_are_independent() -> None:
    """A registry built from a mapping can be copied without sharing state."""
    handler = RecordingHandler()
    registry = HandlerRegistry({HANDLER_ID: handler})
    clone = registry.copy()

    clone.unregister(HANDLER_ID)

    assert registry.get(HANDLER_ID) is handler
    assert clone.get(HANDLER_ID) is None


def test_registry_require_names_the_missing_id() -> None:
    """A missing handler is a lookup error carrying the id as data."""
    with pytest.raises(HandlerNotFound) as excinfo:
        HandlerRegistry().require(HANDLER_ID)

    assert excinfo.value.handler_id == HANDLER_ID
    assert HANDLER_ID in str(excinfo.value)


def test_registry_refuses_duplicate_registration() -> None:
    """Silently replacing a handler would change what a catalog name means."""
    registry = HandlerRegistry({HANDLER_ID: RecordingHandler()})

    with pytest.raises(RegistryError):
        registry.register(HANDLER_ID, RecordingHandler())


def test_registry_refuses_non_callable_handlers() -> None:
    """A registered handler must actually be callable."""
    with pytest.raises(RegistryError):
        HandlerRegistry({HANDLER_ID: cast(Any, 17)})


@pytest.mark.parametrize(
    "handler_id",
    [
        "",
        "filesystem/read_file",
        "filesystem:read_file",
        "filesystem.read-file",
        "1filesystem.read_file",
        ".filesystem",
        "filesystem.",
        "filesystem..read_file",
        "with space",
    ],
)
def test_registry_refuses_non_logical_handler_ids(handler_id: str) -> None:
    """Import paths, filesystem paths, and malformed ids are refused."""
    with pytest.raises(RegistryError):
        HandlerRegistry().register(handler_id, RecordingHandler())


# ---------------------------------------------------------------------------
# Poisoned-catalog suite (plan §10.2)
# ---------------------------------------------------------------------------


def _poison_shell(document: dict[str, Any]) -> dict[str, Any]:
    """``shell: true`` must never appear in a catalog."""
    document["shell"] = True
    return document


def _poison_command_parameter(document: dict[str, Any]) -> dict[str, Any]:
    """A parameter named like a command is forbidden."""
    document["tools"][0]["parameters"]["properties"]["command"] = {"type": "string"}
    return document


def _poison_forbidden_binary(document: dict[str, Any]) -> dict[str, Any]:
    """A binary outside ``policy.binary_allowlist`` cannot be executed."""
    document = fixture(VALID_ARGV)
    document["tools"][0]["exec"]["binary"] = "curl"
    return document


@pytest.mark.parametrize("token", ["-exec", "-delete", "--recursive", "mount", "sudo"])
def test_poisoned_argv_dangerous_token_is_refused(token: str) -> None:
    """Dangerous argv payloads ride on a binary that fails the allowlist rule."""
    document = fixture(VALID_ARGV)
    document["tools"][0]["exec"]["binary"] = token if token in {"mount", "sudo"} else "find"
    document["tools"][0]["exec"]["argv"] = [token, "--", "{unit}"]
    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.code is ErrorCode.E_INVALID_CATALOG


def _poison_slot_without_validator(document: dict[str, Any]) -> dict[str, Any]:
    """Every argv slot needs its own validator."""
    document = fixture(VALID_ARGV)
    del document["tools"][0]["exec"]["slots"]["unit"]["validator"]
    return document


def _poison_slot_without_terminator(document: dict[str, Any]) -> dict[str, Any]:
    """No slot placeholder may appear before a ``--`` terminator."""
    document = fixture(VALID_ARGV)
    document["tools"][0]["exec"]["argv"] = ["show", "--", "{unit}"]
    document["tools"][0]["exec"]["argv"].remove("--")
    return document


def _poison_limit_above_default(document: dict[str, Any]) -> dict[str, Any]:
    """A per-tool limit may only lower ``limits_defaults``."""
    document = fixture(VALID_MINIMAL)
    document["tools"][0]["limits"]["max_lines"] = 999999
    return document


def _poison_unknown_limit_key(document: dict[str, Any]) -> dict[str, Any]:
    """``limits`` keys are a closed set."""
    document = fixture(VALID_MINIMAL)
    document["tools"][0]["limits"]["max_seconds"] = 1
    return document


def _poison_timeout_on_native(document: dict[str, Any]) -> dict[str, Any]:
    """``timeout_seconds`` is argv-only; ``deadline_seconds`` native-only."""
    document = fixture(VALID_MINIMAL)
    document["tools"][0]["limits"]["timeout_seconds"] = 3
    return document


def _poison_read_only_false(document: dict[str, Any]) -> dict[str, Any]:
    """Every tool in this catalog must declare ``read_only: true``."""
    document = fixture(VALID_MINIMAL)
    document["tools"][0]["read_only"] = False
    return document


def _poison_root_slash(document: dict[str, Any]) -> dict[str, Any]:
    """``allowed_roots: ["/"]`` would allow every absolute path."""
    document = fixture(VALID_MINIMAL)
    document["policy"]["allowed_roots"] = ["/"]
    return document


def _poison_duplicate_name(document: dict[str, Any]) -> dict[str, Any]:
    """Two tools with one name make dispatch ambiguous."""
    duplicate = fixture(VALID_MINIMAL)
    duplicate["tools"] = [duplicate["tools"][0], duplicate["tools"][0]]
    return duplicate


POISONED_CASES: list[tuple[str, Any, int]] = [
    ("shell: true", _poison_shell, 1),
    ("command parameter", _poison_command_parameter, 1),
    ("binary outside allowlist", _poison_forbidden_binary, 1),
    ("slot without validator", _poison_slot_without_validator, 1),
    ("slot without terminator", _poison_slot_without_terminator, 1),
    ("limit above default", _poison_limit_above_default, 1),
    ("unknown limit key", _poison_unknown_limit_key, 1),
    ("timeout on native", _poison_timeout_on_native, 1),
    ("read_only false", _poison_read_only_false, 1),
    ("allowed root /", _poison_root_slash, 1),
    ("duplicate tool name", _poison_duplicate_name, 2),
]


@pytest.mark.parametrize(
    ("label", "poison", "expected_count"),
    POISONED_CASES,
    ids=[case[0] for case in POISONED_CASES],
)
def test_poisoned_catalog_is_refused_before_an_executor_exists(
    label: str,
    poison: Any,
    expected_count: int,
) -> None:
    """Every §10.2 poisoned document fails at load, so it can never dispatch."""
    document = poison(fixture(VALID_MINIMAL))

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=expected_count)

    assert excinfo.value.code is ErrorCode.E_INVALID_CATALOG
    assert excinfo.value.reason


def test_poisoned_allowed_root_with_symlink_is_refused(tmp_path: Path) -> None:
    """An allowed root that is itself a symlink cannot be proven symlink-free."""
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    document = fixture(VALID_MINIMAL)
    document["policy"]["allowed_roots"] = [str(link)]

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.code is ErrorCode.E_INVALID_CATALOG
    assert [violation.code for violation in excinfo.value.violations] == ["L_ROOT_UNSAFE"]


def test_poisoned_tool_count_is_refused() -> None:
    """The shipped loader still pins the catalog's own tool count."""
    with pytest.raises(CatalogError) as excinfo:
        load_catalog(VALID_MINIMAL)

    assert excinfo.value.code is ErrorCode.E_INVALID_CATALOG
    assert excinfo.value.reason == "linter"
    assert [violation.code for violation in excinfo.value.violations] == ["L_TOOL_COUNT_MISMATCH"]
