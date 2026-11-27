"""Local command-line interface for the read-only tool catalog (plan section 8).

The wire protocol is the envelope from :mod:`read_tools.envelope`, so the CLI
prints exactly what a host program receives::

    read-tools call <tool> '<json-object>'

The catalog path is selected in this order:

1. ``--catalog PATH`` (highest precedence),
2. ``READ_TOOLS_CATALOG``,
3. ``READ_TOOLS_CATALOG_PATH`` (compatibility alias),
4. ``tools/tools.json`` next to this package.

The default output is one JSON envelope on stdout. ``--explain`` adds a
human-readable explanation on stderr; it never changes the envelope. That is
the local diagnostic channel plan R12 describes: the opaque wire error stays
opaque, while the operator can see the audit record's stage, validator, reason,
detail, and the path that was refused.

Examples::

    read-tools call read_file '{"path": "/etc/hostname"}'
    read-tools --explain call read_file '{"path": "/etc/shadow"}'
    read-tools call disk_usage '{}' --catalog ./tools/tools.json

Exit status: ``0`` for a successful envelope, ``1`` for a tool or argument
failure, ``2`` for a catalog load failure or an argparse usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final, TextIO

from read_tools.argv.git import (
    GIT_DIFF_TOOL_NAME,
    GIT_LOG_TOOL_NAME,
    GIT_SHOW_TOOL_NAME,
    GitDiffRunner,
    GitLogRunner,
    GitShowRunner,
)
from read_tools.argv.packages import (
    PACKAGE_LIST_TOOL_NAME,
    PackageListRunner,
)
from read_tools.argv.services import (
    SERVICE_STATUS_TOOL_NAME,
    ServiceStatusRunner,
)
from read_tools.catalog import Catalog, CatalogError, CatalogTool, load_catalog
from read_tools.envelope import Envelope, ErrorCode
from read_tools.executor import (
    AuditRecord,
    BoundedCommandRunner,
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
from read_tools.registry import HandlerRegistry

__all__ = [
    "CATALOG_ENV_VAR",
    "CATALOG_ENV_VAR_ALIASES",
    "DEFAULT_CATALOG_PATH",
    "EXIT_CATALOG_ERROR",
    "EXIT_OK",
    "EXIT_TOOL_ERROR",
    "CatalogCommandRunner",
    "build_command_runner",
    "build_executor",
    "build_parser",
    "build_registry",
    "catalog_path_from_env",
    "main",
]

#: Primary environment variable selecting the catalog document.
CATALOG_ENV_VAR: Final = "READ_TOOLS_CATALOG"

#: Compatibility alias accepted when the primary variable is absent.
CATALOG_ENV_VAR_ALIASES: Final[tuple[str, ...]] = ("READ_TOOLS_CATALOG_PATH",)

#: Checked-in catalog location, resolved relative to this module so the CLI
#: works from any working directory. Row 26 creates the file.
DEFAULT_CATALOG_PATH: Final = Path(__file__).resolve().parents[2] / "tools" / "tools.json"

#: Process exit statuses. ``2`` mirrors argparse's usage-error convention.
EXIT_OK: Final = 0
EXIT_TOOL_ERROR: Final = 1
EXIT_CATALOG_ERROR: Final = 2


class CatalogCommandRunner:
    """Route argv tools to the runner that understands their output.

    ``service_status``, ``list_installed_packages`` and the three git tools
    (``git_log``, ``git_diff``, ``git_show``) all execute through the bounded
    runner but parse different child output. The executor accepts one
    ``CommandRunner``, so this thin router selects the right parser by the
    catalog tool's exact name. Any other argv tool falls through to the bounded
    runner unchanged. The registry of *native* handlers is untouched: the git
    family is argv-only (v1.1 plan §5), so
    ``test_native_handler_registry_matches_the_catalog`` keeps counting 14.
    """

    __slots__ = (
        "_delegate",
        "_git_diff",
        "_git_log",
        "_git_show",
        "_packages",
        "_service",
    )

    def __init__(
        self,
        delegate: CommandRunner | None = None,
        *,
        binary_allowlist: Iterable[str] | None = None,
    ) -> None:
        """Bind the child runner and the two output-parsing wrappers."""
        if delegate is not None and not callable(getattr(delegate, "run", None)):
            raise TypeError("delegate must provide a callable run()")
        self._delegate = delegate if delegate is not None else BoundedCommandRunner()
        self._service = ServiceStatusRunner(self._delegate)
        self._packages = PackageListRunner(
            self._delegate,
            binary_allowlist=binary_allowlist,
        )
        self._git_log = GitLogRunner(self._delegate)
        self._git_diff = GitDiffRunner(self._delegate)
        self._git_show = GitShowRunner(self._delegate)

    def run(
        self,
        tool: CatalogTool,
        context: DispatchContext,
    ) -> HandlerResult | Mapping[str, Any]:
        """Execute ``tool`` through the matching argv runner."""
        if tool.name == SERVICE_STATUS_TOOL_NAME:
            return self._service.run(tool, context)
        if tool.name == PACKAGE_LIST_TOOL_NAME:
            return self._packages.run(tool, context)
        if tool.name == GIT_LOG_TOOL_NAME:
            return self._git_log.run(tool, context)
        if tool.name == GIT_DIFF_TOOL_NAME:
            return self._git_diff.run(tool, context)
        if tool.name == GIT_SHOW_TOOL_NAME:
            return self._git_show.run(tool, context)
        return self._delegate.run(tool, context)


def build_registry() -> HandlerRegistry:
    """Register every native handler this package ships.

    The mapping is explicit and local: no import-time discovery walks the
    package. A handler id exists only because a module in this tuple publishes
    it, which keeps the catalog's logical names tied to reviewed code.
    """
    registry = HandlerRegistry()
    for handlers in (
        FILES_HANDLERS,
        SEARCH_HANDLERS,
        CONFIG_HANDLERS,
        ENV_HANDLERS,
        METRICS_HANDLERS,
        DB_HANDLERS,
        DOCUMENT_HANDLERS,
        COMPUTE_HANDLERS,
    ):
        for handler_id, handler in handlers.items():
            registry.register(handler_id, handler)
    return registry


def build_command_runner(
    delegate: CommandRunner | None = None,
    *,
    binary_allowlist: Iterable[str] | None = None,
) -> CommandRunner:
    """Return the argv router used by the default executor."""
    return CatalogCommandRunner(delegate, binary_allowlist=binary_allowlist)


def build_executor(
    catalog: Catalog,
    *,
    registry: HandlerRegistry | None = None,
    command_runner: CommandRunner | None = None,
) -> Executor:
    """Build an executor with the package's handlers and argv runners."""
    runner = (
        command_runner
        if command_runner is not None
        else build_command_runner(binary_allowlist=catalog.binary_allowlist)
    )
    return Executor(
        catalog,
        registry if registry is not None else build_registry(),
        command_runner=runner,
    )


def catalog_path_from_env(
    explicit: str | None,
    environ: Mapping[str, str],
) -> Path:
    """Resolve the catalog path from ``--catalog``, the environment, or default."""
    if explicit:
        return Path(explicit).expanduser()
    for name in (CATALOG_ENV_VAR, *CATALOG_ENV_VAR_ALIASES):
        value = environ.get(name)
        if value:
            return Path(value).expanduser()
    return DEFAULT_CATALOG_PATH


def build_parser() -> argparse.ArgumentParser:
    """Build the ``read-tools`` argument parser.

    ``--catalog`` and ``--explain`` are accepted before or after the ``call``
    subcommand. The subparser uses ``argparse.SUPPRESS`` so an absent
    subcommand option cannot overwrite a value already parsed at the top level.
    """
    parser = argparse.ArgumentParser(
        prog="read-tools",
        description="Call a read-only tool from a catalog and print its envelope.",
    )
    _add_common_options(parser, suppress=False)
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    call = subparsers.add_parser(
        "call",
        help="call one tool with a JSON argument object",
        description="Call one catalog tool and print its JSON envelope.",
    )
    _add_common_options(call, suppress=True)
    call.add_argument("tool", help="exact tool name from the catalog")
    call.add_argument(
        "arguments",
        nargs="?",
        default="{}",
        metavar="JSON",
        help="JSON object of tool arguments (default: {})",
    )
    return parser


def _add_common_options(parser: argparse.ArgumentParser, *, suppress: bool) -> None:
    """Add the options shared by the top-level parser and ``call``."""
    default: Any = argparse.SUPPRESS if suppress else None
    parser.add_argument(
        "--catalog",
        metavar="PATH",
        default=default,
        help="catalog JSON document (default: $READ_TOOLS_CATALOG or tools/tools.json)",
    )
    parser.add_argument(
        "--explain",
        action="store_true",
        default=default,
        help="print the audit explanation on stderr",
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    catalog_loader: Callable[[Path], Catalog] | None = None,
    executor_factory: Callable[[Catalog], Executor] | None = None,
) -> int:
    """Run the CLI and return its process exit status.

    The seams (``environ``, streams, loader, executor factory) keep the module
    unit-testable without spawning a child process or reading the real catalog.
    """
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    output = stdout if stdout is not None else _stdout()
    diagnostics = stderr if stderr is not None else _stderr()
    environment = environ if environ is not None else _environ()
    return _run_call(
        args,
        environ=environment,
        stdout=output,
        stderr=diagnostics,
        catalog_loader=catalog_loader,
        executor_factory=executor_factory,
    )


def _run_call(
    args: argparse.Namespace,
    *,
    environ: Mapping[str, str],
    stdout: TextIO,
    stderr: TextIO,
    catalog_loader: Callable[[Path], Catalog] | None,
    executor_factory: Callable[[Catalog], Executor] | None,
) -> int:
    """Execute the parsed ``call`` command."""
    tool = str(args.tool)
    explain = bool(args.explain)

    try:
        arguments = json.loads(args.arguments)
    except json.JSONDecodeError as exc:
        details = {"reason": "invalid_json", "message": exc.msg}
        envelope = Envelope.failure(tool, ErrorCode.E_INVALID_ARGUMENT, details=details)
        _write_envelope(envelope, stdout)
        if explain:
            _explain_details(details, stderr)
        return EXIT_TOOL_ERROR

    if not isinstance(arguments, dict):
        details = {"reason": "arguments_not_object"}
        envelope = Envelope.failure(tool, ErrorCode.E_INVALID_ARGUMENT, details=details)
        _write_envelope(envelope, stdout)
        if explain:
            _explain_details(details, stderr)
        return EXIT_TOOL_ERROR

    catalog_path = catalog_path_from_env(args.catalog, environ)
    loader = catalog_loader if catalog_loader is not None else load_catalog
    try:
        catalog = loader(catalog_path)
    except CatalogError as exc:
        _write_envelope(Envelope.failure(tool, exc.to_payload()), stdout)
        if explain:
            _explain_catalog_error(exc, stderr)
        return EXIT_CATALOG_ERROR

    factory = executor_factory if executor_factory is not None else build_executor
    executor = factory(catalog)
    envelope = executor.call(tool, arguments)
    _write_envelope(envelope, stdout)
    if explain:
        records = executor.get_audit()
        if records:
            _explain_audit(records[-1], stderr)
    return EXIT_OK if envelope.ok else EXIT_TOOL_ERROR


def _write_envelope(envelope: Envelope, stream: TextIO) -> None:
    """Write one JSON envelope followed by a newline."""
    stream.write(json.dumps(envelope.to_dict(), ensure_ascii=False, default=str) + "\n")


def _explain_audit(record: AuditRecord, stream: TextIO) -> None:
    """Write the human-readable audit explanation for one call."""
    stream.write(f"call {record.call_id}: {record.tool} -> {record.outcome} at {record.stage}\n")
    if record.error_code is not None:
        stream.write(f"  error: {record.error_code}\n")
    if record.validator is not None:
        stream.write(f"  validator: {record.validator}\n")
    if record.reason is not None:
        stream.write(f"  reason: {record.reason}\n")
    if record.detail is not None:
        stream.write(f"  detail: {record.detail}\n")
    if record.argument_names:
        stream.write(f"  arguments: {', '.join(record.argument_names)}\n")
    for name, value in record.paths.items():
        stream.write(f"  path {name}: {value}\n")
    if record.effective_limits:
        stream.write(f"  limits: {json.dumps(dict(record.effective_limits), sort_keys=True)}\n")
    stream.write(f"  duration_ms: {record.duration_ms}\n")
    if record.exit_code is not None:
        stream.write(f"  exit_code: {record.exit_code}\n")
    if record.bytes_out is not None:
        stream.write(f"  bytes_out: {record.bytes_out}\n")
    if record.skipped or record.errors:
        stream.write(f"  skipped: {record.skipped}, errors: {record.errors}\n")


def _explain_catalog_error(exc: CatalogError, stream: TextIO) -> None:
    """Write the human-readable explanation for a catalog refusal."""
    stream.write(f"catalog: {exc.reason} at {exc.path}\n")
    if exc.detail is not None:
        stream.write(f"  detail: {exc.detail}\n")
    for violation in exc.violations:
        stream.write(f"  {violation.code} {violation.path}: {violation.message}\n")


def _explain_details(details: Mapping[str, Any], stream: TextIO) -> None:
    """Write a small argument-error detail mapping as ``key: value`` lines."""
    for key in sorted(details):
        value = details[key]
        if isinstance(value, (dict, list)):
            value = json.dumps(value, sort_keys=True, default=str)
        stream.write(f"  {key}: {value}\n")


def _stdout() -> TextIO:
    """Return the current stdout, looked up at call time for testability."""
    return sys.stdout


def _stderr() -> TextIO:
    """Return the current stderr, looked up at call time for testability."""
    return sys.stderr


def _environ() -> Mapping[str, str]:
    """Return the process environment, looked up at call time."""
    return os.environ


if __name__ == "__main__":  # pragma: no cover - exercised as a script
    raise SystemExit(main())
