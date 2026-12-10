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

import errno
import hashlib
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
    EXIT_CATALOG_ERROR,
    EXIT_OK,
    EXIT_SPEC_DRIFT,
    EXIT_TOOL_ERROR,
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
from read_tools.projections import PROVIDERS, ProjectionError
from read_tools.registry import HandlerRegistry

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "catalog" / "valid_minimal.json"

#: The shipped catalog: the export load pins ``cwd`` and anchors policy roots, so
#: it cannot use the one-tool fixture the ``call`` tests inject.
SHIPPED_CATALOG = Path(__file__).resolve().parents[1] / "tools" / "tools.json"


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


# ---------------------------------------------------------------------------
# Export path: parser, writes, --check, refusals and --explain
# ---------------------------------------------------------------------------


def _export_out(tmp_path: Path) -> Path:
    """Return an absent output directory under ``tmp_path``."""
    return tmp_path / "specs"


def _spec_names() -> list[str]:
    """Return the seven committed artifact names in write order."""
    return [f"{provider}.json" for provider in PROVIDERS] + ["manifest.json"]


def test_parser_accepts_common_options_before_and_after_export() -> None:
    """The export subparser repeats the common options without overriding."""
    parser = build_parser()

    before = parser.parse_args(["--explain", "--catalog", "a.json", "export"])
    after = parser.parse_args(["export", "--explain", "--catalog", "b.json"])

    assert before.command == "export"
    assert before.explain is True
    assert before.catalog == "a.json"
    assert after.explain is True
    assert after.catalog == "b.json"


def test_export_parser_defaults() -> None:
    """``export`` alone means a full write into ``specs``."""
    args = build_parser().parse_args(["export"])

    assert args.provider == "all"
    assert args.out == "specs"
    assert args.check is False


def test_export_parser_rejects_an_unknown_provider(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An unknown provider is an argparse usage error, not a projection refusal."""
    with pytest.raises(SystemExit) as exc_info:
        build_parser().parse_args(["export", "--provider", "nope"])

    assert exc_info.value.code == EXIT_CATALOG_ERROR
    assert "invalid choice" in capsys.readouterr().err


def test_export_exit_statuses_are_distinct() -> None:
    """``3`` is export-only drift; the call statuses keep their meanings."""
    assert EXIT_SPEC_DRIFT == 3
    assert (EXIT_OK, EXIT_TOOL_ERROR, EXIT_CATALOG_ERROR) == (0, 1, 2)
    assert len({EXIT_OK, EXIT_TOOL_ERROR, EXIT_CATALOG_ERROR, EXIT_SPEC_DRIFT}) == 4


def test_export_writes_the_full_artifact_set(tmp_path: Path) -> None:
    """A full export writes six payloads and one manifest, silently."""
    out = _export_out(tmp_path)

    code, stdout, stderr = run_cli(["export", "--catalog", str(SHIPPED_CATALOG), "--out", str(out)])

    assert code == EXIT_OK
    assert stdout == ""
    assert stderr == ""
    assert sorted(path.name for path in out.iterdir()) == sorted(_spec_names())
    assert all(path.is_file() for path in out.iterdir())


def test_export_partial_provider_writes_one_file_and_no_manifest(tmp_path: Path) -> None:
    """A ``--provider`` write never touches the manifest (E15)."""
    out = _export_out(tmp_path)

    code, stdout, _ = run_cli(
        [
            "export",
            "--catalog",
            str(SHIPPED_CATALOG),
            "--out",
            str(out),
            "--provider",
            "gemini",
        ]
    )

    assert code == EXIT_OK
    assert stdout == ""
    assert [path.name for path in out.iterdir()] == ["gemini.json"]


def test_export_check_is_fresh_after_a_write(tmp_path: Path) -> None:
    """A full ``--check`` on a just-written tree reports nothing."""
    out = _export_out(tmp_path)
    argv = ["--catalog", str(SHIPPED_CATALOG), "--out", str(out)]
    run_cli(["export", *argv])

    code, stdout, stderr = run_cli(["export", *argv, "--check"])

    assert code == EXIT_OK
    assert stdout == ""
    assert stderr == ""


def test_export_check_reports_drift_and_exits_three(tmp_path: Path) -> None:
    """A missing, edited or stray entry is drift, and nothing is repaired."""
    out = _export_out(tmp_path)
    argv = ["--catalog", str(SHIPPED_CATALOG), "--out", str(out)]
    run_cli(["export", *argv])
    (out / "gemini.json").unlink()
    (out / "anthropic.json").write_text("{}\n", encoding="utf-8")
    (out / "notes.txt").write_text("stray\n", encoding="utf-8")
    before = {path.name: path.read_bytes() for path in out.iterdir()}

    code, stdout, stderr = run_cli(["export", *argv, "--check"])

    assert code == EXIT_SPEC_DRIFT
    assert stdout == ""
    assert stderr.splitlines() == [
        "export: anthropic.json: content differs",
        "export: gemini.json: missing",
        "export: notes.txt: unexpected",
    ]
    # A comparison mode is not a repair mode (E10).
    assert {path.name: path.read_bytes() for path in out.iterdir()} == before


@pytest.mark.parametrize("entry", ["extra.json", "nested"])
def test_export_check_reports_an_unexpected_entry(tmp_path: Path, entry: str) -> None:
    """A stray provider file or a subdirectory is ``unexpected`` (E14)."""
    out = _export_out(tmp_path)
    argv = ["--catalog", str(SHIPPED_CATALOG), "--out", str(out)]
    run_cli(["export", *argv])
    target = out / entry
    if entry == "nested":
        target.mkdir()
    else:
        target.write_text("{}\n", encoding="utf-8")

    code, _, stderr = run_cli(["export", *argv, "--check"])

    assert code == EXIT_SPEC_DRIFT
    assert stderr == f"export: {entry}: unexpected\n"


def test_export_check_absent_directory_reports_every_missing_file(tmp_path: Path) -> None:
    """A check never creates ``--out`` and names every expected file (E10)."""
    out = _export_out(tmp_path)

    code, stdout, stderr = run_cli(
        ["export", "--catalog", str(SHIPPED_CATALOG), "--out", str(out), "--check"]
    )

    assert code == EXIT_SPEC_DRIFT
    assert stdout == ""
    assert stderr.splitlines() == [f"export: {name}: missing" for name in sorted(_spec_names())]
    assert not out.exists()


def test_export_check_partial_provider_has_one_global_expected_set(
    tmp_path: Path,
) -> None:
    """``--provider gemini --check`` ignores the other files, even stale ones."""
    out = _export_out(tmp_path)
    argv = ["--catalog", str(SHIPPED_CATALOG), "--out", str(out)]
    run_cli(["export", *argv])
    (out / "anthropic.json").write_text("{}\n", encoding="utf-8")

    code, stdout, stderr = run_cli(["export", *argv, "--check", "--provider", "gemini"])

    assert code == EXIT_OK
    assert stdout == ""
    assert stderr == ""


def test_export_missing_catalog_is_one_stderr_line(tmp_path: Path) -> None:
    """A missing catalog is ``export: read at <path>``, exit ``2``, no write."""
    out = _export_out(tmp_path)
    missing = tmp_path / "absent.json"

    code, stdout, stderr = run_cli(["export", "--catalog", str(missing), "--out", str(out)])

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert stderr == f"export: read at {missing}\n"
    assert not out.exists()


def test_export_unparseable_catalog_is_one_stderr_line(tmp_path: Path) -> None:
    """A malformed catalog is ``export: parse at <path>``, exit ``2``."""
    out = _export_out(tmp_path)
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")

    code, stdout, stderr = run_cli(["export", "--catalog", str(broken), "--out", str(out)])

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert stderr == f"export: parse at {broken}\n"
    assert not out.exists()


def test_export_catalog_explain_prints_detail_and_violations() -> None:
    """``--explain`` adds the catalog detail and violations under the refusal."""
    violation = CatalogViolation(code="L_ROOT_UNSAFE", path="$.policy", message="bad root")
    exc = CatalogError("linter", path="$.policy", violations=(violation,), detail="root")
    stream = StringIO()

    from read_tools.cli import _explain_export_catalog_error

    _explain_export_catalog_error(exc, stream)

    assert stream.getvalue() == "  detail: root\n  L_ROOT_UNSAFE $.policy: bad root\n"


def test_export_projection_refusal_names_provider_and_tool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The line is composed from the fields, never from ``str(exc)``."""

    def refuse(*_args: Any, **_kwargs: Any) -> tuple[Path, ...]:
        raise ProjectionError("name_shape", provider="gemini", tool_name="read_file")

    monkeypatch.setattr("read_tools.cli.write_specs", refuse)

    code, stdout, stderr = run_cli(
        ["export", "--catalog", str(SHIPPED_CATALOG), "--out", str(_export_out(tmp_path))]
    )

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert stderr == "export: gemini/read_file: name_shape\n"


def test_export_projection_refusal_without_context_degrades(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A context-free ``ProjectionError`` prints ``export: projection: <reason>``."""

    def refuse(*_args: Any, **_kwargs: Any) -> tuple[str, ...]:
        raise ProjectionError("dangling_ref")

    monkeypatch.setattr("read_tools.cli.check_specs", refuse)

    code, stdout, stderr = run_cli(
        [
            "export",
            "--catalog",
            str(SHIPPED_CATALOG),
            "--out",
            str(_export_out(tmp_path)),
            "--check",
        ]
    )

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert stderr == "export: projection: dangling_ref\n"


def test_export_os_error_names_reason_and_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An ``OSError`` with a filename is one ``export: <reason> at <path>`` line."""

    def refuse(*_args: Any, **_kwargs: Any) -> tuple[Path, ...]:
        raise OSError(errno.EACCES, "Permission denied", "/blocked/specs")

    monkeypatch.setattr("read_tools.cli.write_specs", refuse)

    code, stdout, stderr = run_cli(
        ["export", "--catalog", str(SHIPPED_CATALOG), "--out", str(_export_out(tmp_path))]
    )

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert stderr == "export: Permission denied at /blocked/specs\n"


def test_export_refuses_an_unsafe_output_directory(tmp_path: Path) -> None:
    """An existing non-directory ``--out`` is refused before any write."""
    out = tmp_path / "specs"
    out.write_text("not a directory\n", encoding="utf-8")

    code, stdout, stderr = run_cli(["export", "--catalog", str(SHIPPED_CATALOG), "--out", str(out)])

    assert code == EXIT_CATALOG_ERROR
    assert stdout == ""
    assert stderr == f"export: refusing non-directory output path: {out}\n"
    assert out.read_text(encoding="utf-8") == "not a directory\n"


def test_export_explain_summary_after_a_write(tmp_path: Path) -> None:
    """``--explain`` reports the catalog digest, output directory and files."""
    out = _export_out(tmp_path)
    digest = hashlib.sha256(SHIPPED_CATALOG.read_bytes()).hexdigest()

    code, stdout, stderr = run_cli(
        ["export", "--catalog", str(SHIPPED_CATALOG), "--out", str(out), "--explain"]
    )

    assert code == EXIT_OK
    assert stdout == ""
    assert stderr.splitlines() == [
        f"export: catalog {SHIPPED_CATALOG} (sha256 {digest})",
        f"export: out {out} (provider all)",
        *[f"export: wrote {name}" for name in _spec_names()],
    ]


def test_export_explain_check_reports_no_drift(tmp_path: Path) -> None:
    """A fresh ``--check --explain`` says so and exits ``0``."""
    out = _export_out(tmp_path)
    argv = ["--catalog", str(SHIPPED_CATALOG), "--out", str(out), "--explain"]
    run_cli(["export", *argv])

    code, stdout, stderr = run_cli(["export", *argv, "--check"])

    assert code == EXIT_OK
    assert stdout == ""
    assert stderr.splitlines()[-1] == "export: no drift"


def test_export_explain_check_lists_findings(tmp_path: Path) -> None:
    """``--explain`` lists each finding once, after the resolved paths."""
    out = _export_out(tmp_path)
    argv = ["--catalog", str(SHIPPED_CATALOG), "--out", str(out), "--explain"]
    run_cli(["export", *argv])
    (out / "mcp.json").unlink()

    code, stdout, stderr = run_cli(["export", *argv, "--check"])

    assert code == EXIT_SPEC_DRIFT
    assert stdout == ""
    assert stderr.splitlines()[-1] == "export: mcp.json: missing"
    assert "export: no drift" not in stderr


def test_catalog_digest_reports_unknown_when_unreadable(tmp_path: Path) -> None:
    """The diagnostic digest never fails a completed export."""
    from read_tools.cli import _catalog_digest

    assert _catalog_digest(tmp_path / "absent.json") == "unknown"
    assert (
        _catalog_digest(SHIPPED_CATALOG) == hashlib.sha256(SHIPPED_CATALOG.read_bytes()).hexdigest()
    )
