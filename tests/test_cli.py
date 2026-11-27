"""Tests for ``read_tools.cli`` (plan section 8, TODO row 25).

The CLI is tested as a contract at its seams:

* the envelope on stdout is exactly the executor's envelope;
* ``--explain`` writes diagnostics to stderr and never changes stdout;
* the catalog path is selected from ``--catalog``, the environment, or the
  checked-in default, in that order;
* argument and catalog failures become plan error envelopes, not tracebacks;
* the argv router sends each argv tool to its dedicated parser runner.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping, Sequence
from io import StringIO
from pathlib import Path
from typing import Any, cast

import pytest

from read_tools.argv.packages import PACKAGE_LIST_TOOL_NAME
from read_tools.argv.services import (
    SERVICE_STATUS_ARGV,
    SERVICE_STATUS_BINARY,
    SERVICE_STATUS_TOOL_NAME,
)
from read_tools.catalog import Catalog, CatalogError, CatalogTool, CatalogViolation, load_catalog
from read_tools.cli import (
    CATALOG_ENV_VAR,
    CATALOG_ENV_VAR_ALIASES,
    DEFAULT_CATALOG_PATH,
    CatalogCommandRunner,
    build_command_runner,
    build_executor,
    build_parser,
    build_registry,
    catalog_path_from_env,
    main,
)
from read_tools.envelope import Envelope, ErrorCode
from read_tools.executor import (
    AuditOutcome,
    AuditRecord,
    CommandRunner,
    DispatchContext,
    Executor,
    HandlerResult,
)
from read_tools.native.compute import HANDLERS as COMPUTE_HANDLERS
from read_tools.native.config import HANDLERS as CONFIG_HANDLERS
from read_tools.native.db import HANDLERS as DB_HANDLERS
from read_tools.native.documents import HANDLERS as DOCUMENT_HANDLERS
from read_tools.native.env import HANDLERS as ENV_HANDLERS
from read_tools.native.files import HANDLERS as FILES_HANDLERS
from read_tools.native.metrics import HANDLERS as METRICS_HANDLERS
from read_tools.native.search import HANDLERS as SEARCH_HANDLERS
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "catalog" / "valid_minimal.json"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _loader(path: Path) -> Catalog:
    """Load a one-tool fixture as a test catalog."""
    return load_catalog(path, expected_tool_count=1)


def run_cli(
    argv: Sequence[str],
    *,
    environ: Mapping[str, str] | None = None,
    catalog_loader: Any = _loader,
    executor_factory: Any = None,
) -> tuple[int, str, str]:
    """Run ``main`` with captured streams and return ``(code, stdout, stderr)``."""
    out = StringIO()
    err = StringIO()
    code = main(
        argv,
        environ={} if environ is None else environ,
        stdout=out,
        stderr=err,
        catalog_loader=catalog_loader,
        executor_factory=executor_factory,
    )
    return code, out.getvalue(), err.getvalue()


def _context(
    arguments: Mapping[str, Any],
    limits: Mapping[str, int] | None = None,
) -> DispatchContext:
    """Build a context for the argv router tests."""
    return DispatchContext(
        tool="test",
        arguments=dict(arguments),
        limits=dict(limits or {}),
        policy=Policy(allowed_roots=("/usr",), cwd="/usr"),
    )


class FakeDelegate:
    """A ``CommandRunner`` double that records calls and returns one result."""

    def __init__(self, result: HandlerResult | Mapping[str, Any]) -> None:
        self.result = result
        self.calls: list[tuple[CatalogTool, DispatchContext]] = []

    def run(
        self,
        tool: CatalogTool,
        context: DispatchContext,
    ) -> HandlerResult | Mapping[str, Any]:
        self.calls.append((tool, context))
        return self.result


class FakeExecutor:
    """A minimal executor double for the no-audit-record branch."""

    def __init__(self, envelope: Envelope) -> None:
        self.envelope = envelope

    def call(self, name: str, arguments: Mapping[str, Any] | None = None) -> Envelope:
        return self.envelope

    def get_audit(self) -> tuple[AuditRecord, ...]:
        return ()


def _service_tool() -> CatalogTool:
    """Build the exact argv tool shape ``ServiceStatusRunner`` requires."""
    return CatalogTool(
        name=SERVICE_STATUS_TOOL_NAME,
        category="system_state",
        description="test",
        parameters={"type": "object"},
        exec_kind="argv",
        binary=SERVICE_STATUS_BINARY,
        argv=SERVICE_STATUS_ARGV,
    )


def _package_tool() -> CatalogTool:
    """Build the package-list argv tool shape ``PackageListRunner`` requires."""
    return CatalogTool(
        name=PACKAGE_LIST_TOOL_NAME,
        category="system_state",
        description="test",
        parameters={"type": "object"},
        exec_kind="argv",
        binary="dpkg-query",
        argv=("dpkg-query", "-W"),
    )


# ---------------------------------------------------------------------------
# Parser and path selection
# ---------------------------------------------------------------------------


def test_parser_accepts_common_options_before_and_after_call() -> None:
    """The two common options are not positional-order sensitive."""
    parser = build_parser()

    before = parser.parse_args(["--explain", "--catalog", "a.json", "call", "read_file", "{}"])
    after = parser.parse_args(["call", "read_file", "{}", "--explain", "--catalog", "b.json"])

    assert before.explain is True
    assert before.catalog == "a.json"
    assert after.explain is True
    assert after.catalog == "b.json"


def test_catalog_path_precedence(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Explicit, primary env, alias env, then default, in that order."""
    monkeypatch.setattr("read_tools.cli.DEFAULT_CATALOG_PATH", FIXTURE)
    alias = CATALOG_ENV_VAR_ALIASES[0]

    assert catalog_path_from_env("explicit.json", {CATALOG_ENV_VAR: "env.json"}) == Path(
        "explicit.json"
    )
    assert catalog_path_from_env(None, {CATALOG_ENV_VAR: "env.json"}) == Path("env.json")
    assert catalog_path_from_env(None, {alias: "alias.json"}) == Path("alias.json")
    assert catalog_path_from_env(None, {CATALOG_ENV_VAR: ""}) == FIXTURE
    assert catalog_path_from_env(None, {}) == FIXTURE

    # The default is a module constant, not a cwd-relative surprise.
    assert DEFAULT_CATALOG_PATH.name == "tools.json"
    assert tmp_path != DEFAULT_CATALOG_PATH


# ---------------------------------------------------------------------------
# Call path: success and failure envelopes
# ---------------------------------------------------------------------------


def test_call_success_prints_envelope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A valid call prints the same envelope a host would receive."""
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "note.txt"
    target.write_text("one\ntwo\n", encoding="utf-8")

    code, out, err = run_cli(
        ["call", "read_file", json.dumps({"path": str(target)})],
        environ={CATALOG_ENV_VAR: str(FIXTURE)},
    )

    assert code == 0
    assert err == ""
    envelope = json.loads(out)
    assert envelope["ok"] is True
    assert envelope["tool"] == "read_file"
    assert envelope["data"]["content"] == "one\ntwo"
    assert envelope["meta"]["truncated"] is False


def test_call_failure_is_an_envelope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A refused path is a normal failed envelope, not a traceback."""
    monkeypatch.chdir(tmp_path)
    secret = tmp_path / ".ssh" / "id_rsa"
    secret.parent.mkdir()
    secret.write_text("not-a-real-key\n", encoding="utf-8")

    code, out, err = run_cli(
        ["call", "read_file", json.dumps({"path": str(secret)})],
        environ={CATALOG_ENV_VAR: str(FIXTURE)},
    )

    assert code == 1
    assert err == ""
    envelope = json.loads(out)
    assert envelope["ok"] is False
    assert envelope["error"]["code"] == "E_PATH_REFUSED"
    assert "data" not in envelope


def test_explain_writes_audit_to_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``--explain`` exposes the audit reason without changing stdout."""
    monkeypatch.chdir(tmp_path)
    secret = tmp_path / ".ssh" / "id_rsa"
    secret.parent.mkdir()
    secret.write_text("not-a-real-key\n", encoding="utf-8")

    code, out, err = run_cli(
        ["--explain", "call", "read_file", json.dumps({"path": str(secret)})],
        environ={CATALOG_ENV_VAR: str(FIXTURE)},
    )

    assert code == 1
    envelope = json.loads(out)
    assert envelope["error"]["code"] == "E_PATH_REFUSED"
    assert "call 1: read_file -> rejected at semantic" in err
    assert "error: E_PATH_REFUSED" in err
    assert "validator: sandboxed-path" in err
    assert "reason: denied_pattern" in err
    assert "path path:" in err


def test_explain_success_writes_audit_to_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A successful call also gets an audit explanation when requested."""
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "note.txt"
    target.write_text("one\n", encoding="utf-8")

    code, out, err = run_cli(
        ["call", "read_file", json.dumps({"path": str(target)}), "--explain"],
        environ={CATALOG_ENV_VAR: str(FIXTURE)},
    )

    assert code == 0
    assert json.loads(out)["ok"] is True
    assert "call 1: read_file -> success at return" in err
    assert "limits:" in err
    assert "bytes_out:" in err


def test_invalid_json_is_an_invalid_argument_envelope(tmp_path: Path) -> None:
    """Malformed JSON is a plan error, not a parser crash."""
    code, out, err = run_cli(
        ["call", "read_file", "{", "--explain"],
        environ={CATALOG_ENV_VAR: str(FIXTURE)},
    )

    assert code == 1
    envelope = json.loads(out)
    assert envelope["error"]["code"] == "E_INVALID_ARGUMENT"
    assert "reason: invalid_json" in err


def test_non_object_json_is_an_invalid_argument_envelope(tmp_path: Path) -> None:
    """The argument document must be a JSON object."""
    code, out, err = run_cli(
        ["call", "read_file", "[]", "--explain"],
        environ={CATALOG_ENV_VAR: str(FIXTURE)},
    )

    assert code == 1
    envelope = json.loads(out)
    assert envelope["error"]["code"] == "E_INVALID_ARGUMENT"
    assert "reason: arguments_not_object" in err


def test_missing_catalog_is_a_catalog_error(tmp_path: Path) -> None:
    """A missing catalog becomes ``E_INVALID_CATALOG`` and exit status 2."""
    missing = tmp_path / "missing.json"
    code, out, err = run_cli(
        ["call", "read_file", "{}", "--catalog", str(missing), "--explain"],
        environ={},
    )

    assert code == 2
    envelope = json.loads(out)
    assert envelope["error"]["code"] == "E_INVALID_CATALOG"
    assert "catalog: read" in err


def test_explicit_catalog_wins_over_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``--catalog`` has precedence over an environment value."""
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "note.txt"
    target.write_text("one\n", encoding="utf-8")

    code, out, _ = run_cli(
        ["call", "read_file", json.dumps({"path": str(target)}), "--catalog", str(FIXTURE)],
        environ={CATALOG_ENV_VAR: str(tmp_path / "missing.json")},
    )

    assert code == 0
    assert json.loads(out)["ok"] is True


def test_environment_alias_selects_catalog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The compatibility alias works when the primary variable is absent."""
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "note.txt"
    target.write_text("one\n", encoding="utf-8")

    code, out, _ = run_cli(
        ["call", "read_file", json.dumps({"path": str(target)})],
        environ={CATALOG_ENV_VAR_ALIASES[0]: str(FIXTURE)},
    )

    assert code == 0
    assert json.loads(out)["ok"] is True


def test_main_uses_default_streams_environment_and_argv(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The public entry point works with no injected seams."""
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "note.txt"
    target.write_text("one\n", encoding="utf-8")
    monkeypatch.setenv(CATALOG_ENV_VAR, str(FIXTURE))
    monkeypatch.setattr("read_tools.cli.load_catalog", _loader)
    out = StringIO()
    err = StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr(
        sys,
        "argv",
        ["read-tools", "call", "read_file", json.dumps({"path": str(target)})],
    )

    code = main()

    assert code == 0
    assert json.loads(out.getvalue())["ok"] is True
    assert err.getvalue() == ""


def test_explain_without_audit_record_does_not_fail(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An executor double with no audit record still prints a valid envelope."""
    monkeypatch.chdir(tmp_path)
    fake = FakeExecutor(Envelope.success("read_file", {"value": 1}))

    code, out, err = run_cli(
        ["call", "read_file", "{}", "--explain"],
        environ={CATALOG_ENV_VAR: str(FIXTURE)},
        executor_factory=lambda _catalog: cast(Executor, fake),
    )

    assert code == 0
    assert json.loads(out)["ok"] is True
    assert err == ""


# ---------------------------------------------------------------------------
# Registry, executor construction, and argv routing
# ---------------------------------------------------------------------------


def test_build_registry_contains_every_native_handler() -> None:
    """Every published native handler id is registered exactly once."""
    registry = build_registry()
    expected = {
        *FILES_HANDLERS,
        *SEARCH_HANDLERS,
        *CONFIG_HANDLERS,
        *ENV_HANDLERS,
        *METRICS_HANDLERS,
        *DB_HANDLERS,
        *DOCUMENT_HANDLERS,
        *COMPUTE_HANDLERS,
    }

    assert len(registry) == 18
    assert set(registry.names) == expected
    assert "filesystem.read_file" in registry


def test_build_executor_uses_defaults_and_explicit_parts() -> None:
    """The default wiring and the explicit wiring both produce an executor."""
    catalog = _loader(FIXTURE)
    explicit_registry = HandlerRegistry()
    delegate = FakeDelegate(HandlerResult(data={}))

    explicit = build_executor(catalog, registry=explicit_registry, command_runner=delegate)
    default = build_executor(catalog)

    assert explicit.registry is explicit_registry
    assert isinstance(default.registry, HandlerRegistry)
    assert len(default.registry) == 18


def test_build_command_runner_uses_bounded_runner_by_default() -> None:
    """The default delegate is the bounded runner from the executor module."""
    runner = build_command_runner()

    assert isinstance(runner, CatalogCommandRunner)


def test_catalog_command_runner_rejects_bad_delegate() -> None:
    """A delegate without ``run`` is refused at construction time."""
    with pytest.raises(TypeError):
        CatalogCommandRunner(cast(CommandRunner, object()))


def test_catalog_command_runner_routes_service_status() -> None:
    """``service_status`` goes through the service parser."""
    delegate = FakeDelegate(
        HandlerResult(
            data={
                "stdout": "LoadState=loaded\nActiveState=active\nSubState=running\n",
                "stderr": "",
            }
        )
    )
    runner = CatalogCommandRunner(delegate)

    result = runner.run(_service_tool(), _context({"unit": "ssh.service"}))

    assert isinstance(result, HandlerResult)
    assert result.data["active_state"] == "active"
    assert delegate.calls[0][0].name == SERVICE_STATUS_TOOL_NAME


def test_catalog_command_runner_routes_package_list() -> None:
    """``list_installed_packages`` goes through the package parser."""
    delegate = FakeDelegate(HandlerResult(data={"stdout": "pkg\t1.0\n", "stderr": ""}))
    runner = CatalogCommandRunner(delegate)

    result = runner.run(
        _package_tool(),
        _context({"manager": "dpkg", "limit": 10}, {"max_entries": 1000}),
    )

    assert isinstance(result, HandlerResult)
    assert result.data["manager"] == "dpkg"
    assert result.data["packages"] == [{"name": "pkg", "version": "1.0"}]
    assert delegate.calls[0][0].binary == "dpkg-query"


def test_catalog_command_runner_falls_through_for_other_tools() -> None:
    """Any other argv tool is delegated without a parser wrapper."""
    delegate = FakeDelegate(HandlerResult(data={"ok": True}))
    runner = CatalogCommandRunner(delegate)
    tool = CatalogTool(
        name="other",
        category="test",
        description="test",
        parameters={"type": "object"},
        exec_kind="argv",
        binary="true",
        argv=("true",),
    )

    result = runner.run(tool, _context({}))

    assert isinstance(result, HandlerResult)
    assert result.data == {"ok": True}
    assert delegate.calls[0][0] is tool


# ---------------------------------------------------------------------------
# Explain helpers
# ---------------------------------------------------------------------------


def test_explain_audit_prints_every_available_field() -> None:
    """The audit explanation includes error, limits, counters, and paths."""
    record = AuditRecord(
        call_id=7,
        timestamp=1.0,
        tool="read_file",
        outcome=AuditOutcome.ERROR,
        stage="execute",
        error_code=ErrorCode.E_TIMEOUT,
        validator="handler",
        reason="timeout",
        detail="child",
        effective_limits={"timeout_seconds": 1},
        duration_ms=2,
        exit_code=9,
        bytes_out=12,
        skipped=1,
        errors=2,
        argument_names=("path",),
        paths={"path": "/tmp/x"},
    )
    stream = StringIO()

    from read_tools.cli import _explain_audit

    _explain_audit(record, stream)
    text = stream.getvalue()

    assert "call 7: read_file -> error at execute" in text
    assert "error: E_TIMEOUT" in text
    assert "validator: handler" in text
    assert "reason: timeout" in text
    assert "detail: child" in text
    assert "arguments: path" in text
    assert "path path: /tmp/x" in text
    assert "limits:" in text
    assert "exit_code: 9" in text
    assert "bytes_out: 12" in text
    assert "skipped: 1, errors: 2" in text


def test_explain_catalog_error_prints_violations() -> None:
    """Catalog violations and a detail are printed for the operator."""
    violation = CatalogViolation(code="L_ROOT_UNSAFE", path="$.policy", message="bad root")
    exc = CatalogError(
        "linter",
        path="$.policy",
        violations=(violation,),
        detail="root",
    )
    stream = StringIO()

    from read_tools.cli import _explain_catalog_error

    _explain_catalog_error(exc, stream)
    text = stream.getvalue()

    assert "catalog: linter at $.policy" in text
    assert "detail: root" in text
    assert "L_ROOT_UNSAFE $.policy: bad root" in text


def test_explain_details_serialises_containers() -> None:
    """List and mapping detail values are JSON-encoded; scalars are plain."""
    stream = StringIO()

    from read_tools.cli import _explain_details

    _explain_details({"a": [1, 2], "b": {"c": 3}, "d": "x"}, stream)
    text = stream.getvalue()

    assert "a: [1, 2]" in text
    assert 'b: {"c": 3}' in text
    assert "d: x" in text


def test_write_envelope_serialises_non_json_values() -> None:
    """The envelope writer falls back to ``str`` for unusual data values."""
    stream = StringIO()

    from read_tools.cli import _write_envelope

    _write_envelope(Envelope.success("test", {"path": Path("/tmp/x")}), stream)
    payload = json.loads(stream.getvalue())

    assert payload["data"]["path"] == "/tmp/x"
