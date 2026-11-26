"""Unit tests for the ``list_installed_packages`` argv tool (row 24, plan §6).

The contracts pinned here:

* the catalog entry selects one of three fixed read-only templates and carries
  the plan's exact ``manager`` enum and ``limit`` bound;
* ``manager: auto`` resolves ``ID``/``ID_LIKE`` from os-release **without**
  executing a probe, skips a symlinked ``/etc/os-release``, and falls back to
  the first allowlisted manager visible on the sandboxed child PATH;
* an unknown distribution with no visible manager is
  ``E_UNSUPPORTED_PLATFORM``; a selected manager without its binary is
  ``E_BINARY_MISSING`` and nothing is spawned;
* captured output is parsed per manager, sorted before ``limit`` (≤2000) is
  applied, malformed rows increment ``meta.errors``, and a bounded/truncated
  child result stays truncated in the payload;
* the runner rebuilds the canonical template from module constants, so a
  catalog object mutated after load cannot change the binary, argv, env, cwd or
  stdin the child sees;
* the payload satisfies the declared ``returns`` schema through the real
  executor.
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

import read_tools.argv.packages as packages_module
from read_tools.argv.packages import (
    DEFAULT_PACKAGE_LIMIT,
    MAX_OS_RELEASE_BYTES,
    MAX_PACKAGE_LIMIT,
    PACKAGE_LIST_ARGV,
    PACKAGE_LIST_CWD,
    PACKAGE_LIST_ENV,
    PACKAGE_LIST_LIMITS,
    PACKAGE_LIST_RETURNS,
    PACKAGE_LIST_STDIN,
    PACKAGE_LIST_TOOL,
    PACKAGE_LIST_TOOL_NAME,
    PACKAGE_MANAGER_ORDER,
    PACKAGE_MANAGERS,
    PackageListRunner,
    PackageManager,
    detect_package_manager,
    parse_installed_packages,
    parse_os_release,
    read_os_release_text,
)
from read_tools.catalog import Catalog, CatalogTool
from read_tools.envelope import ErrorCode
from read_tools.executor import (
    BoundedCommandRunner,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry
from tools.lint_catalog import lint_catalog

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "tools" / "toolfile.schema.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "timeout_seconds": 15,
    "max_entries": 1000,
}

DPKG_STDOUT = "zlib1g\t1:1.3\nbash\t5.2\n\n"
RPM_STDOUT = "zsh-5.9-1.x86_64\nbash-5.2-1.x86_64\n"
PACMAN_STDOUT = "zsh 5.9\nbash 5.2\n"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_tool() -> CatalogTool:
    """Return the shipped catalog entry as an executor-facing tool."""
    return CatalogTool.from_mapping(PACKAGE_LIST_TOOL)


def make_policy() -> Policy:
    """Return a policy with the plan's child PATH."""
    return Policy(
        allowed_roots=(os.path.expanduser("~"),),
        child_env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"},
    )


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
        tool=PACKAGE_LIST_TOOL_NAME,
        arguments=dict(arguments) if arguments is not None else {},
        limits=effective,
        policy=make_policy(),
    )


def make_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped entry."""
    return {
        "schema_version": "1.0.0",
        "catalog": {
            "name": "read_tools",
            "description": "Test catalog for the list_installed_packages row.",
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
            "binary_allowlist": ["dpkg-query", "rpm", "pacman"],
        },
        "limits_defaults": dict(DEFAULT_LIMITS),
        "tools": [copy.deepcopy(dict(PACKAGE_LIST_TOOL))],
    }


def make_catalog() -> Catalog:
    """Load the one-tool document through the real loader and linter."""
    return Catalog.from_document(make_document(), expected_tool_count=1)


def write_os_release(tmp_path: Path, text: str, name: str = "os-release") -> Path:
    """Write an os-release fixture and return its path."""
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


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


def make_executor(delegate: FakeRunner, *, os_release: Path | None = None) -> Executor:
    """Wire the real dispatch pipeline around a fake child runner."""
    paths = (str(os_release),) if os_release is not None else ("/nonexistent/os-release",)
    runner = PackageListRunner(delegate, os_release_paths=paths)
    return Executor(
        make_catalog(),
        HandlerRegistry(),
        command_runner=runner,
        geteuid=lambda: 1000,
    )


# ---------------------------------------------------------------------------
# Catalog entry and templates
# ---------------------------------------------------------------------------


def test_the_entry_pins_three_read_only_templates_and_safe_spawn_options() -> None:
    """The entry is the plan's argv form with one fixed command per manager."""
    execution = PACKAGE_LIST_TOOL["exec"]

    assert PACKAGE_LIST_TOOL["name"] == PACKAGE_LIST_TOOL_NAME
    assert PACKAGE_LIST_TOOL["read_only"] is True
    assert execution["kind"] == "argv"
    assert execution["binary"] == "dpkg-query"
    assert tuple(execution["argv"]) == PACKAGE_LIST_ARGV == ("-W",)
    assert execution["slots"] == {}
    assert execution["env"] == PACKAGE_LIST_ENV
    assert execution["cwd"] == PACKAGE_LIST_CWD == "/"
    assert execution["stdin"] == PACKAGE_LIST_STDIN == "devnull"
    assert PACKAGE_LIST_TOOL["limits"] == PACKAGE_LIST_LIMITS
    assert PACKAGE_LIST_LIMITS == {"max_output_bytes": 262144, "timeout_seconds": 15}

    assert {key: (spec.binary, spec.argv) for key, spec in PACKAGE_MANAGERS.items()} == {
        "dpkg": ("dpkg-query", ("-W",)),
        "rpm": ("rpm", ("-qa",)),
        "pacman": ("pacman", ("-Q",)),
    }
    assert PACKAGE_MANAGER_ORDER == ("dpkg", "rpm", "pacman")


def test_the_parameters_are_the_plan_enums_and_bounds() -> None:
    """Only ``manager`` and ``limit`` exist; neither can widen the plan."""
    parameters = PACKAGE_LIST_TOOL["parameters"]
    properties = parameters["properties"]

    assert parameters["additionalProperties"] is False
    assert parameters.get("required") is None
    assert set(properties) == {"manager", "limit"}
    assert properties["manager"]["enum"] == ["auto", "dpkg", "rpm", "pacman"]
    assert properties["manager"]["default"] == "auto"
    assert properties["manager"]["x-validator"] == "enum-token"
    assert properties["limit"]["minimum"] == 1
    assert properties["limit"]["maximum"] == MAX_PACKAGE_LIMIT == 2000
    assert properties["limit"]["default"] == DEFAULT_PACKAGE_LIMIT == 2000
    assert properties["limit"]["x-validator"] == "bounded-int"


def test_no_template_contains_a_slot_or_a_write_verb() -> None:
    """Every template is a fixed read command with no caller-controlled item."""
    write_verbs = {
        "install",
        "remove",
        "purge",
        "upgrade",
        "update",
        "add",
        "delete",
        "-S",
        "-R",
        "-U",
        "-Syu",
        "--sync",
        "--remove",
        "--upgrade",
    }

    for spec in PACKAGE_MANAGERS.values():
        assert not any("{" in item for item in spec.argv)
        assert write_verbs.isdisjoint(spec.argv)
    assert PACKAGE_MANAGERS["dpkg"].argv[0] == "-W"
    assert PACKAGE_MANAGERS["rpm"].argv == ("-qa",)
    assert PACKAGE_MANAGERS["pacman"].argv == ("-Q",)


def test_the_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_loader_keeps_every_template_field_verbatim() -> None:
    """Loading performs no rewrite of argv, env, cwd, stdin, slots or limits."""
    tool = make_catalog().tool(PACKAGE_LIST_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "argv"
    assert tool.binary == "dpkg-query"
    assert tool.argv == PACKAGE_LIST_ARGV
    assert tool.slots == {}
    assert tool.env == PACKAGE_LIST_ENV
    assert tool.cwd == "/"
    assert tool.stdin == "devnull"
    assert tool.limits == PACKAGE_LIST_LIMITS


def test_the_returns_schema_accepts_empty_and_populated_payloads() -> None:
    """Both an empty host and a populated result satisfy the published shape."""
    validator = Draft202012Validator(PACKAGE_LIST_RETURNS)
    populated = {
        "manager": "dpkg",
        "packages": [
            {"name": "bash", "version": "5.2"},
            {"name": "zsh", "version": None},
        ],
        "count": 2,
        "truncated": False,
    }

    assert list(validator.iter_errors(populated)) == []
    assert (
        list(
            validator.iter_errors(
                {"manager": "rpm", "packages": [], "count": 0, "truncated": False}
            )
        )
        == []
    )


# ---------------------------------------------------------------------------
# os-release detection
# ---------------------------------------------------------------------------


def test_parse_os_release_ignores_comments_bad_lines_and_unquotes_values() -> None:
    """Only shell-style KEY=value lines survive, with no expansion."""
    text = (
        "# comment\n"
        "\n"
        'NAME="Linux Mint"\n'
        "ID=linuxmint\n"
        'ID_LIKE="ubuntu debian"\n'
        "BROKEN\n"
        "9X=y\n"
        "=z\n"
        "ID_LIKE=arch\n"
    )

    assert parse_os_release(text) == {
        "NAME": "Linux Mint",
        "ID": "linuxmint",
        "ID_LIKE": "arch",
    }
    with pytest.raises(TypeError):
        parse_os_release(b"ID=debian\n")  # pyright: ignore[reportArgumentType]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("ID=debian\n", "dpkg"),
        ('ID=linuxmint\nID_LIKE="ubuntu debian"\n', "dpkg"),
        ("ID=ubuntu\n", "dpkg"),
        ("ID=fedora\n", "rpm"),
        ('ID=rhel\nID_LIKE="fedora"\n', "rpm"),
        ("ID=opensuse-tumbleweed\n", "rpm"),
        ("ID=arch\n", "pacman"),
        ("ID=endeavouros\nID_LIKE=arch\n", "pacman"),
        ('ID=unknown\nID_LIKE="debian"\n', "dpkg"),
        ("ID=linuxmint\n", "dpkg"),
    ],
)
def test_auto_reads_os_release_without_probing(
    tmp_path: Path,
    text: str,
    expected: str,
) -> None:
    """A known ID/ID_LIKE token decides before any visibility check runs."""
    os_release = write_os_release(tmp_path, text)
    calls: list[str] = []

    def available(binary: str, policy: Policy) -> bool:
        calls.append(binary)
        return True

    manager = detect_package_manager(
        make_policy(),
        os_release_paths=(str(os_release),),
        available=available,
    )

    assert manager == expected
    assert calls == []


def test_auto_skips_a_symlinked_os_release_and_reads_the_regular_file(
    tmp_path: Path,
) -> None:
    """The target host's ``/etc/os-release`` is a symlink; the fallback works."""
    target = write_os_release(tmp_path, "ID=fedora\n", name="os-release-real")
    link = tmp_path / "os-release-link"
    link.symlink_to(target)

    assert read_os_release_text((str(link),)) == ""
    assert (
        detect_package_manager(
            make_policy(),
            os_release_paths=(str(link), str(target)),
            available=lambda _binary, _policy: pytest.fail("os-release should decide"),
        )
        == "rpm"
    )


def test_auto_skips_a_non_regular_os_release_candidate(tmp_path: Path) -> None:
    """A directory at the first candidate is skipped, not read as a document."""
    assert read_os_release_text((str(tmp_path),)) == ""
    assert (
        detect_package_manager(
            make_policy(),
            os_release_paths=(str(tmp_path), str(tmp_path / "missing")),
            available=lambda _binary, _policy: True,
        )
        == "dpkg"
    )


def test_auto_falls_back_to_the_first_visible_allowlisted_binary(tmp_path: Path) -> None:
    """Unknown distributions choose in fixed manager order, never by probing."""
    unknown = write_os_release(tmp_path, "ID=plan9\nID_LIKE=plan9\n")
    calls: list[str] = []

    def available(binary: str, policy: Policy) -> bool:
        calls.append(binary)
        return binary == "rpm"

    manager = detect_package_manager(
        make_policy(),
        os_release_paths=(str(unknown),),
        binary_allowlist=("dpkg-query", "rpm", "pacman"),
        available=available,
    )

    assert manager == "rpm"
    assert calls == ["dpkg-query", "rpm"]


def test_auto_fallback_respects_the_binary_allowlist(tmp_path: Path) -> None:
    """A visible manager whose binary is not allowlisted is never selected."""
    unknown = write_os_release(tmp_path, "ID=plan9\n")
    calls: list[str] = []

    def available(binary: str, policy: Policy) -> bool:
        calls.append(binary)
        return True

    manager = detect_package_manager(
        make_policy(),
        os_release_paths=(str(unknown),),
        binary_allowlist=("rpm",),
        available=available,
    )

    assert manager == "rpm"
    assert calls == ["rpm"]


def test_auto_without_a_visible_manager_is_unsupported_platform(tmp_path: Path) -> None:
    """An unknown distribution and no visible manager is the plan's code."""
    unknown = write_os_release(tmp_path, "ID=plan9\n")

    with pytest.raises(ExecutionError) as caught:
        detect_package_manager(
            make_policy(),
            os_release_paths=(str(unknown),),
            available=lambda _binary, _policy: False,
        )

    assert caught.value.code is ErrorCode.E_UNSUPPORTED_PLATFORM
    assert caught.value.reason == "unknown_package_manager"


def test_the_default_fallback_uses_command_available(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The visibility seam is the same lstat-only handler the model can call."""
    seen: list[str] = []

    def fake_command_available(context: DispatchContext) -> HandlerResult:
        name = context.arguments["name"]
        seen.append(name)
        return HandlerResult(data={"name": name, "available": name == "rpm"})

    monkeypatch.setattr(packages_module, "command_available", fake_command_available)

    manager = detect_package_manager(
        make_policy(),
        os_release_paths=("/nonexistent/os-release",),
        binary_allowlist=("dpkg-query", "rpm"),
    )

    assert manager == "rpm"
    assert seen == ["dpkg-query", "rpm"]


def test_a_policy_without_a_child_path_falls_through_to_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing child PATH cannot resolve a manager; report unsupported."""

    def fake_command_available(context: DispatchContext) -> HandlerResult:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="child_path_unavailable")

    monkeypatch.setattr(packages_module, "command_available", fake_command_available)

    with pytest.raises(ExecutionError) as caught:
        detect_package_manager(
            Policy(allowed_roots=("/tmp",)),
            os_release_paths=("/nonexistent/os-release",),
        )

    assert caught.value.code is ErrorCode.E_UNSUPPORTED_PLATFORM
    assert caught.value.reason == "unknown_package_manager"


def test_detect_rejects_a_non_policy() -> None:
    """A wiring bug is caught at the boundary, not halfway through detection."""
    with pytest.raises(TypeError):
        detect_package_manager(cast(Any, object()))  # pyright: ignore[reportArgumentType]


# ---------------------------------------------------------------------------
# Output parsing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("manager", "stdout", "records", "errors"),
    [
        (
            "dpkg",
            "b\t2\na\t1\nbroken\n\n",
            [{"name": "b", "version": "2"}, {"name": "a", "version": "1"}],
            1,
        ),
        ("dpkg", "\t1\nname\t\n", [{"name": "name", "version": ""}], 1),
        (
            "rpm",
            "bash-5.2-1.x86_64\nzsh-5.9-1.x86_64\nbad name\n\n",
            [
                {"name": "bash-5.2-1.x86_64", "version": None},
                {"name": "zsh-5.9-1.x86_64", "version": None},
            ],
            1,
        ),
        (
            "pacman",
            "zsh 5.9\nbash 5.2\nsingle\n\n",
            [
                {"name": "zsh", "version": "5.9"},
                {"name": "bash", "version": "5.2"},
                {"name": "single", "version": None},
            ],
            0,
        ),
        ("dpkg", "crlf\t1\r\n", [{"name": "crlf", "version": "1"}], 0),
    ],
)
def test_parse_installed_packages_is_manager_specific(
    manager: str,
    stdout: str,
    records: list[dict[str, str | None]],
    errors: int,
) -> None:
    """Each fixed format is parsed conservatively; malformed rows are counted."""
    assert parse_installed_packages(stdout, manager) == (records, errors)


def test_parse_installed_packages_rejects_unknown_input() -> None:
    """Bytes and an out-of-set manager are caller bugs, not parse failures."""
    with pytest.raises(TypeError):
        parse_installed_packages(b"x\n", "dpkg")  # pyright: ignore[reportArgumentType]
    with pytest.raises(ValueError):
        parse_installed_packages("x\n", "apt")


# ---------------------------------------------------------------------------
# Runner: manager selection, parsing and limits
# ---------------------------------------------------------------------------


def test_auto_selects_dpkg_and_runs_the_canonical_template(tmp_path: Path) -> None:
    """The runner delegates one canonical command and parses its captured rows."""
    os_release = write_os_release(tmp_path, 'ID=linuxmint\nID_LIKE="ubuntu debian"\n')
    delegate = FakeRunner({"stdout": DPKG_STDOUT, "stderr": ""})
    runner = PackageListRunner(delegate, os_release_paths=(str(os_release),))

    result = runner.run(make_tool(), make_context())

    assert result.data == {
        "manager": "dpkg",
        "packages": [
            {"name": "bash", "version": "5.2"},
            {"name": "zlib1g", "version": "1:1.3"},
        ],
        "count": 2,
        "truncated": False,
    }
    assert result.errors == 0
    assert result.skipped == 0
    assert len(delegate.calls) == 1
    canonical, context = delegate.calls[0]
    assert canonical.binary == "dpkg-query"
    assert canonical.argv == ("dpkg-query", "-W")
    assert canonical.env == PACKAGE_LIST_ENV
    assert canonical.cwd == "/"
    assert canonical.stdin == "devnull"
    assert context.tool == PACKAGE_LIST_TOOL_NAME


def test_an_explicit_manager_does_not_read_os_release() -> None:
    """An explicit manager short-circuits detection entirely."""
    delegate = FakeRunner({"stdout": RPM_STDOUT, "stderr": ""})
    runner = PackageListRunner(delegate, os_release_paths=("/nonexistent/os-release",))

    result = runner.run(make_tool(), make_context({"manager": "rpm"}))

    assert result.data["manager"] == "rpm"
    assert result.data["packages"] == [
        {"name": "bash-5.2-1.x86_64", "version": None},
        {"name": "zsh-5.9-1.x86_64", "version": None},
    ]
    canonical, _context = delegate.calls[0]
    assert canonical.binary == "rpm"
    assert canonical.argv == ("rpm", "-qa")


def test_the_package_limit_is_applied_after_a_deterministic_sort() -> None:
    """Rows are sorted by name before ``limit``; a short result is truncated."""
    delegate = FakeRunner({"stdout": PACMAN_STDOUT, "stderr": ""})
    runner = PackageListRunner(delegate)

    result = runner.run(
        make_tool(),
        make_context({"manager": "pacman", "limit": 2}),
    )

    assert result.data["packages"] == [
        {"name": "bash", "version": "5.2"},
        {"name": "zsh", "version": "5.9"},
    ]
    assert result.data["count"] == 2
    assert result.data["truncated"] is False
    assert result.truncated is False


def test_the_limit_and_max_entries_cap_are_both_enforced() -> None:
    """The effective limit is the smaller of ``limit`` and ``max_entries``."""
    delegate = FakeRunner(
        {"stdout": "z 1\na 3\nm 2\n", "stderr": ""},
    )
    runner = PackageListRunner(delegate)

    result = runner.run(
        make_tool(),
        make_context({"manager": "pacman", "limit": 5}, limits={"max_entries": 1}),
    )

    assert result.data["packages"] == [{"name": "a", "version": "3"}]
    assert result.data["count"] == 1
    assert result.data["truncated"] is True
    assert result.truncated is True


def test_a_truncated_or_failing_delegate_keeps_all_counters() -> None:
    """Truncation and malformed rows are visible, never silently repaired."""
    delegate = FakeRunner(
        HandlerResult(
            data={"stdout": "b\t2\nbroken\n", "stderr": ""},
            truncated=True,
            skipped=2,
            errors=1,
            bytes_out=1234,
            exit_code=0,
        )
    )
    runner = PackageListRunner(delegate)

    result = runner.run(make_tool(), make_context({"manager": "dpkg"}))

    assert result.data["packages"] == [{"name": "b", "version": "2"}]
    assert result.data["truncated"] is True
    assert result.truncated is True
    assert result.skipped == 2
    assert result.errors == 2
    assert result.bytes_out == 1234
    assert result.exit_code == 0


def test_the_runner_accepts_a_raw_mapping_from_the_delegate() -> None:
    """A delegate may return the bare ``{"stdout", "stderr"}`` mapping."""
    delegate = FakeRunner({"stdout": "bash 5.2\n", "stderr": ""})

    result = PackageListRunner(delegate).run(
        make_tool(),
        make_context({"manager": "pacman"}),
    )

    assert result.data["packages"] == [{"name": "bash", "version": "5.2"}]


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("stdout", "argv_result_not_mapping"),
        (HandlerResult(data=["stdout"]), "argv_result_not_mapping"),
        (HandlerResult(data={}), "argv_stdout_not_string"),
        (HandlerResult(data={"stdout": None}), "argv_stdout_not_string"),
        (HandlerResult(data={"stdout": b"bash 1\n"}), "argv_stdout_not_string"),
    ],
)
def test_the_runner_refuses_a_delegate_that_breaks_the_result_protocol(
    raw: object,
    reason: str,
) -> None:
    """A malformed runner result is a wiring error, not a parsed payload."""
    delegate = FakeRunner(cast(Any, raw))

    with pytest.raises(ExecutionError) as caught:
        PackageListRunner(delegate).run(
            make_tool(),
            make_context({"manager": "pacman"}),
        )

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"name": "other"}, "package_tool_name_mismatch"),
        ({"exec_kind": "native"}, "package_tool_not_argv"),
    ],
)
def test_the_runner_refuses_a_tool_that_is_not_the_package_tool(
    changes: dict[str, Any],
    reason: str,
) -> None:
    """A catalog object mutated after load is refused before delegating."""
    tool = replace(make_tool(), **changes)
    delegate = FakeRunner({"stdout": "bash 1\n", "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        PackageListRunner(delegate).run(tool, make_context({"manager": "pacman"}))

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason
    assert delegate.calls == []


def test_the_runner_rebuilds_the_template_instead_of_trusting_the_catalog() -> None:
    """A mutated binary, argv, env or cwd cannot reach the child."""
    tool = replace(
        make_tool(),
        binary="sh",
        argv=("-c", "rm -rf /"),
        env={"PATH": "/tmp"},
        cwd="/tmp",
        stdin=None,
    )
    delegate = FakeRunner({"stdout": "bash 1\n", "stderr": ""})

    PackageListRunner(delegate).run(tool, make_context({"manager": "pacman"}))

    canonical, _context = delegate.calls[0]
    assert canonical.binary == "pacman"
    assert canonical.argv == ("pacman", "-Q")
    assert canonical.env == PACKAGE_LIST_ENV
    assert canonical.cwd == "/"
    assert canonical.stdin == "devnull"


def test_the_runner_rejects_a_delegate_without_a_run_method() -> None:
    """A misconfigured host fails at construction, not mid-call."""
    with pytest.raises(TypeError):
        PackageListRunner(object())  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError):
        PackageListRunner(available=object())  # pyright: ignore[reportArgumentType]


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ({"manager": "apt"}, "argument_not_in_enum"),
        ({"manager": 3}, "argument_not_in_enum"),
        ({"limit": 0}, "integer_out_of_range"),
        ({"limit": 2001}, "integer_out_of_range"),
        ({"limit": True}, "integer_out_of_range"),
        ({"limit": "5"}, "integer_out_of_range"),
    ],
)
def test_direct_calls_revalidate_the_closed_arguments(
    arguments: dict[str, Any],
    reason: str,
) -> None:
    """A runner reached without the executor still refuses bad values."""
    delegate = FakeRunner({"stdout": "bash 1\n", "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        PackageListRunner(delegate).run(make_tool(), make_context(arguments))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == reason
    assert delegate.calls == []


# ---------------------------------------------------------------------------
# Missing binary, real spawn and bounded output
# ---------------------------------------------------------------------------


def test_a_missing_binary_is_e_binary_missing_and_nothing_is_spawned() -> None:
    """Resolution happens before ``Popen``; a missing program is not ENOENT."""
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(
        popen=popen,
        which=lambda _binary, path=None: None,
    )
    runner = PackageListRunner(delegate)

    with pytest.raises(ExecutionError) as caught:
        runner.run(make_tool(), make_context({"manager": "dpkg"}))

    assert caught.value.code is ErrorCode.E_BINARY_MISSING
    assert caught.value.reason == "binary_not_found"
    assert popen.calls == []


def test_the_default_delegate_is_the_bounded_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default delegate resolves through ``shutil.which`` like row 10."""
    monkeypatch.setattr(shutil, "which", lambda *_args, **_kwargs: None)

    with pytest.raises(ExecutionError) as caught:
        PackageListRunner(os_release_paths=("/nonexistent/os-release",)).run(
            make_tool(),
            make_context({"manager": "dpkg"}),
        )

    assert caught.value.code is ErrorCode.E_BINARY_MISSING


def test_the_real_spawn_uses_the_canonical_template_and_safe_popen_surface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """List argv, ``shell=False``, devnull stdin, ``cwd="/"``, explicit env."""
    code = "print('z 1'); print('a 2')"
    monkeypatch.setattr(
        packages_module,
        "PACKAGE_MANAGERS",
        {"pacman": PackageManager("pacman", sys.executable, ("-c", code))},
    )
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(
        popen=popen,
        which=lambda _binary, path=None: sys.executable,
    )
    runner = PackageListRunner(delegate)

    result = runner.run(make_tool(), make_context({"manager": "pacman"}))

    assert result.data["packages"] == [
        {"name": "a", "version": "2"},
        {"name": "z", "version": "1"},
    ]
    args, kwargs = popen.calls[0]
    assert args[0] == [sys.executable, "-c", code]
    assert isinstance(args[0], list)
    assert "capture_output" not in kwargs
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["cwd"] == "/"
    assert kwargs["env"] == dict(PACKAGE_LIST_ENV)
    assert kwargs["start_new_session"] is True
    assert kwargs["close_fds"] is True
    assert kwargs["executable"] == sys.executable


def test_a_child_that_exceeds_the_output_cap_stays_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The bounded reader stops the child and the package payload says so."""
    code = "for index in range(500): print(f'pkg{index:03d} 1')"
    monkeypatch.setattr(
        packages_module,
        "PACKAGE_MANAGERS",
        {"pacman": PackageManager("pacman", sys.executable, ("-c", code))},
    )
    delegate = BoundedCommandRunner(which=lambda _binary, path=None: sys.executable)
    runner = PackageListRunner(delegate)

    result = runner.run(
        make_tool(),
        make_context(
            {"manager": "pacman"},
            limits={"max_output_bytes": 64, "timeout_seconds": 5},
        ),
    )

    assert result.truncated is True
    assert result.data["truncated"] is True
    assert result.bytes_out is not None and result.bytes_out <= 64
    assert result.data["count"] <= MAX_PACKAGE_LIMIT


def test_os_release_reads_are_bounded(tmp_path: Path) -> None:
    """Detection reads only the configured prefix of a huge os-release file."""
    os_release = write_os_release(
        tmp_path,
        "ID=debian\n" + ("X" * (MAX_OS_RELEASE_BYTES + 100)),
    )

    text = read_os_release_text((str(os_release),))

    assert text.startswith("ID=debian\n")
    assert len(text.encode("utf-8")) == MAX_OS_RELEASE_BYTES


# ---------------------------------------------------------------------------
# Executor integration
# ---------------------------------------------------------------------------


def test_dispatch_applies_defaults_and_returns_the_parsed_packages(tmp_path: Path) -> None:
    """The real pipeline applies ``auto``/``2000``, runs once, and audits once."""
    os_release = write_os_release(tmp_path, "ID=ubuntu\n")
    delegate = FakeRunner(
        HandlerResult(
            data={"stdout": DPKG_STDOUT, "stderr": ""},
            exit_code=0,
            bytes_out=len(DPKG_STDOUT.encode()),
        )
    )
    executor = make_executor(delegate, os_release=os_release)

    envelope = executor.dispatch(PACKAGE_LIST_TOOL_NAME, {})

    assert envelope.ok is True
    assert envelope.data == {
        "manager": "dpkg",
        "packages": [
            {"name": "bash", "version": "5.2"},
            {"name": "zlib1g", "version": "1:1.3"},
        ],
        "count": 2,
        "truncated": False,
    }
    assert envelope.meta.truncated is False
    applied = dict(envelope.meta.limits_applied)
    assert {key: applied[key] for key in PACKAGE_LIST_LIMITS} == dict(PACKAGE_LIST_LIMITS)
    assert len(delegate.calls) == 1
    canonical, context = delegate.calls[0]
    assert context.arguments == {"manager": "auto", "limit": 2000}
    assert canonical.binary == "dpkg-query"

    records = executor.get_audit()
    assert len(records) == 1
    record = records[0]
    assert record.tool == PACKAGE_LIST_TOOL_NAME
    assert record.exit_code == 0
    assert record.bytes_out == len(DPKG_STDOUT.encode())
    assert record.argument_names == ("manager", "limit")


@pytest.mark.parametrize(
    "arguments",
    [
        {"manager": "apt"},
        {"limit": 0},
        {"limit": 2001},
        {"runtime": "x"},
    ],
)
def test_dispatch_refuses_invalid_arguments_before_running_anything(
    arguments: dict[str, Any],
) -> None:
    """Validation rejects the token or key; the child runner is never called."""
    delegate = FakeRunner({"stdout": DPKG_STDOUT, "stderr": ""})
    executor = make_executor(delegate)

    envelope = executor.dispatch(PACKAGE_LIST_TOOL_NAME, arguments)

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    assert delegate.calls == []
    assert executor.get_audit()[0].outcome.value == "rejected"


def test_dispatch_surfaces_an_upstream_failure_without_retrying() -> None:
    """An argv failure becomes one failed envelope with the audited reason."""
    error = ExecutionError(
        ErrorCode.E_BINARY_MISSING,
        reason="binary_not_found",
        details={"binary": "rpm"},
    )
    delegate = FakeRunner(error=error)
    executor = make_executor(delegate)

    envelope = executor.dispatch(PACKAGE_LIST_TOOL_NAME, {"manager": "rpm"})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_BINARY_MISSING
    assert envelope.error.details == {"binary": "rpm"}
    assert len(delegate.calls) == 1

    record = executor.get_audit()[0]
    assert record.outcome.value == "error"
    assert record.reason == "binary_not_found"
