"""Cross-tool integration suite for the shipped catalog (TODO row 29).

Rows 11-24 test each handler through a one-tool catalog; row 26 assembles the
shipped document. This suite closes the gap between them and pins three
properties of the whole catalog:

* **Every tool dispatches.** Each tool of ``tools/tools.json`` -- the sixteen
  v1 tools plus the v1.1 families committed so far -- runs through the real
  loader, executor, registry and handler/parser wiring with one representative,
  policy-valid call and returns ``ok: true``.
* **Every payload honours its declared contract.** The suite enables
  ``READ_TOOLS_STRICT_RETURNS=1`` (the mode ``scripts/check.sh`` exports) so the
  executor itself validates handler output against ``returns`` and rejects a
  contract violation as ``E_INTERNAL``. The tests additionally validate the
  payload independently, so a bug that disabled the executor check would still
  fail here (plan §5.2, acceptance criterion 9).
* **Reads are repeatable.** ``f(x) == f(f(x))`` (plan §10.6) is interpreted at
  the dispatch boundary: two identical calls with identical inputs produce
  identical envelopes apart from ``meta.duration_ms``. Every volatile source is
  pinned -- recorded ``/proc`` fixtures, a synthetic ``statvfs``, fixed load
  averages, and a recorded argv runner -- so the comparison is exact rather
  than a shape-only check.

The argv tools still go through their real catalog entries and their real
``ServiceStatusRunner``/``PackageListRunner`` parsers; only the child process is
replaced by recorded stdout. That keeps the suite offline, deterministic and
free of any dependency on the host's systemd or package manager.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

import pytest
from jsonschema import Draft202012Validator

from read_tools.argv.git import GIT_DIFF_TOOL_NAME, GIT_LOG_TOOL_NAME, GIT_SHOW_TOOL_NAME
from read_tools.catalog import Catalog, CatalogError, CatalogTool, load_catalog
from read_tools.cli import CatalogCommandRunner, build_registry
from read_tools.envelope import Envelope, ErrorCode
from read_tools.executor import (
    AuditOutcome,
    DispatchContext,
    Executor,
    HandlerResult,
)
from read_tools.native import metrics
from read_tools.native.compute import CALCULATOR_TOOL_NAME
from read_tools.native.db import SQLITE_SCHEMA_TOOL_NAME, SQLITE_TABLE_TOOL_NAME
from read_tools.native.documents import READ_DOCUMENT_TOOL_NAME
from read_tools.registry import HandlerRegistry

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
CATALOG_PATH: Final = REPO_ROOT / "tools" / "tools.json"
MINIMAL_CATALOG_PATH: Final = REPO_ROOT / "tests" / "fixtures" / "catalog" / "valid_minimal.json"
FIXTURE_ROOT: Final = REPO_ROOT / "tests" / "fixtures"
FILES_ROOT: Final = FIXTURE_ROOT / "files"
PROC_GOLDEN_ROOT: Final = FILES_ROOT / "proc"
TEXT_FILE: Final = FILES_ROOT / "text.txt"

#: Plan §5.2 switch; ``scripts/check.sh`` exports it for the whole gate.
STRICT_RETURNS_ENV: Final = "READ_TOOLS_STRICT_RETURNS"

#: Recorded child stdout. The service runner maps these five keys and drops
#: anything else; the package runner reads one ``name<TAB>version`` row per line.
SERVICE_STDOUT: Final = (
    "LoadState=loaded\n"
    "ActiveState=active\n"
    "SubState=running\n"
    "UnitFileState=enabled\n"
    "FragmentPath=/usr/lib/systemd/system/dbus.service\n"
)
DPKG_STDOUT: Final = "bash\t5.2\nzlib1g\t1:1.3\n"

#: Recorded ``git log`` output in the fixed five-field format (tab-separated:
#: the executor's post-processor strips NUL, see ``read_tools.argv.git``).
GIT_LOG_STDOUT: Final = (
    "\n".join(
        "\t".join(fields)
        for fields in (
            (
                "1" * 40,
                "read-tools",
                "read-tools@example.invalid",
                "2023-01-02T00:00:00+00:00",
                "second",
            ),
            (
                "2" * 40,
                "read-tools",
                "read-tools@example.invalid",
                "2023-01-01T00:00:00+00:00",
                "first",
            ),
        )
    )
    + "\n"
)

#: Recorded ``git diff`` output: a unified diff of one file, contiguous lines.
GIT_DIFF_STDOUT: Final = (
    "diff --git a/first.txt b/first.txt\n"
    "index 1111111..2222222 100644\n"
    "--- a/first.txt\n"
    "+++ b/first.txt\n"
    "@@ -1 +1 @@\n"
    "-alpha\n"
    "+alpha beta\n"
)

#: Recorded ``git show`` output: a commit display of the fixture's HEAD.
GIT_SHOW_STDOUT: Final = (
    "commit " + "3" * 40 + "\n"
    "Author: read-tools <read-tools@example.invalid>\n"
    "Date:   Tue Jan 3 00:00:00 2023 +0000\n"
    "\n"
    "    third commit\n"
)

#: Synthetic filesystem statistics keep ``disk_usage`` byte-for-byte repeatable.
STATVFS_RESULT: Final = os.statvfs_result((4096, 4096, 1000, 250, 200, 5000, 4000, 3900, 0, 255))

#: Fixed load averages keep ``load_average`` repeatable without the live host.
LOAD_AVERAGES: Final[tuple[float, float, float]] = (0.5, 0.25, 0.125)

#: One hostile-but-valid ``comm`` value proves the fixture is parsed by the
#: last-``)`` rule (finding M9) rather than by a naive split.
PROCESS_FIXTURES: Final[tuple[tuple[int, str], ...]] = ((1, "systemd"), (42, "worker (pool)"))


def representative_calls() -> dict[str, dict[str, Any]]:
    """Return one policy-valid call per shipped tool, keyed by exact name.

    Paths point into the checked-in fixture tree, which lies under the
    ``{cwd}`` allowed root when the catalog is loaded with ``cwd=REPO_ROOT``.
    ``limit`` keeps the two host-facing listings small; the argv tools name an
    explicit package manager so detection never reads the host's os-release.
    """
    return {
        "read_file": {"path": str(TEXT_FILE)},
        "list_directory": {"path": str(FILES_ROOT)},
        "stat_path": {"path": str(TEXT_FILE)},
        "read_structured_config": {"path": str(MINIMAL_CATALOG_PATH), "format": "json"},
        "hash_file": {"path": str(TEXT_FILE)},
        "find_paths": {"root": str(FILES_ROOT), "name_pattern": "*.txt"},
        "search_text": {"root": str(FILES_ROOT), "files_pattern": "*.txt", "query": "alpha"},
        "command_available": {"name": "python3"},
        "list_env_names": {},
        "read_env_var": {"name": "PATH"},
        "service_status": {"unit": "dbus.service"},
        "list_installed_packages": {"manager": "dpkg", "limit": 5},
        "disk_usage": {"path": str(FILES_ROOT)},
        "memory_usage": {},
        "load_average": {},
        "list_processes": {"limit": 5},
    }


def git_log_call(repo: Path) -> dict[str, Any]:
    """Return a representative ``git_log`` call for a generated working tree."""
    return {"repo_path": str(repo), "revision": "HEAD", "count": 5}


def git_diff_call(repo: Path) -> dict[str, Any]:
    """Return a representative ``git_diff`` call for a generated working tree."""
    return {"repo_path": str(repo), "staged": False, "path": "first.txt"}


def git_show_call(repo: Path) -> dict[str, Any]:
    """Return a representative ``git_show`` call for a generated working tree."""
    return {"repo_path": str(repo), "revision": "HEAD"}


def build_markdown(path: Path) -> Path:
    """Create a small Markdown document with frontmatter and return its path."""
    path.write_text(
        "---\ntitle: Fixture\ntags: [alpha, beta]\n---\n# Heading\n\nBody text.\n",
        encoding="utf-8",
    )
    return path


def build_sqlite_db(path: Path) -> Path:
    """Create a two-table database with two rows and return its path."""
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("CREATE TABLE alpha (id INTEGER PRIMARY KEY, name TEXT)")
        connection.execute("INSERT INTO alpha (id, name) VALUES (1, 'first')")
        connection.execute("INSERT INTO alpha (id, name) VALUES (2, 'second')")
        connection.execute("CREATE VIEW beta AS SELECT id FROM alpha")
        connection.commit()
    finally:
        connection.close()
    return path


TOOL_NAMES: Final[tuple[str, ...]] = tuple(
    sorted(
        (
            *representative_calls(),
            GIT_LOG_TOOL_NAME,
            GIT_DIFF_TOOL_NAME,
            GIT_SHOW_TOOL_NAME,
            SQLITE_SCHEMA_TOOL_NAME,
            SQLITE_TABLE_TOOL_NAME,
            READ_DOCUMENT_TOOL_NAME,
            CALCULATOR_TOOL_NAME,
        )
    )
)


def process_stat_line(pid: int, comm: str) -> str:
    """Return one valid ``/proc/<pid>/stat`` line with the required fields."""
    tokens = [
        "S",  # 0 state
        "1",  # 1 ppid
        "1",
        "1",
        "0",
        "-1",
        "4194560",
        "100",
        "0",
        "0",
        "0",
        "5",  # 11 utime
        "10",  # 12 stime
        "0",
        "0",
        "20",
        "0",
        "1",  # 17 threads
        "0",
        "1000",
        "4096",  # 20 vsize
        "1024",  # 21 rss pages
    ]
    return f"{pid} ({comm}) {' '.join(tokens)}\n"


def stable_projection(envelope: Envelope) -> dict[str, Any]:
    """Return the envelope without its elapsed-time metadata.

    ``meta.duration_ms`` is a measurement of the call, not part of its result,
    so it is the only field excluded from the repeatability comparison.
    """
    payload = envelope.to_dict()
    meta = dict(payload["meta"])
    meta.pop("duration_ms", None)
    payload["meta"] = meta
    return payload


class RecordedCommandRunner:
    """A ``CommandRunner`` that replays recorded child stdout per argv tool."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, DispatchContext]] = []

    def run(
        self,
        tool: CatalogTool,
        context: DispatchContext,
    ) -> HandlerResult | Mapping[str, Any]:
        """Record the delegated call and return deterministic child output."""
        self.calls.append((tool.name, context))
        if tool.name == "service_status":
            stdout = SERVICE_STDOUT
        elif tool.name == "list_installed_packages":
            stdout = DPKG_STDOUT
        elif tool.name == GIT_LOG_TOOL_NAME:
            stdout = GIT_LOG_STDOUT
        elif tool.name == GIT_DIFF_TOOL_NAME:
            stdout = GIT_DIFF_STDOUT
        elif tool.name == GIT_SHOW_TOOL_NAME:
            stdout = GIT_SHOW_STDOUT
        else:  # pragma: no cover - the shipped catalog has exactly five argv tools
            raise AssertionError(f"unexpected argv tool {tool.name!r}")
        return HandlerResult(
            data={"stdout": stdout, "stderr": ""},
            exit_code=0,
            bytes_out=len(stdout.encode("utf-8")),
        )


def violating_handler(_context: DispatchContext) -> HandlerResult:
    """Return a payload that violates the minimal catalog's ``returns``."""
    return HandlerResult(
        data={
            "path": "/tmp/contract.txt",
            "lines": "many",  # declared as integer
            "total_lines": 1,
            "truncated": False,
            "content": "contract",
        }
    )


def load_minimal_catalog() -> Catalog:
    """Load the one-tool fixture through the real schema and linter."""
    return load_catalog(MINIMAL_CATALOG_PATH, cwd=str(REPO_ROOT), expected_tool_count=1)


def build_strict_executor(catalog: Catalog, handler: Any = violating_handler) -> Executor:
    """Build an executor over ``catalog`` with a single test handler."""
    return Executor(
        catalog,
        HandlerRegistry({"filesystem.read_file": handler}),
        geteuid=lambda: 1000,
    )


def read_file_tool(catalog: Catalog) -> CatalogTool:
    """Return the minimal catalog's ``read_file`` tool, asserting it exists."""
    tool = catalog.tool("read_file")
    assert tool is not None
    return tool


@pytest.fixture(scope="module")
def catalog() -> Catalog:
    """Load the shipped document with a fixed ``{cwd}``."""
    return load_catalog(CATALOG_PATH, cwd=str(REPO_ROOT))


@pytest.fixture()
def calls(tmp_path: Path) -> dict[str, dict[str, Any]]:
    """One representative call per shipped tool, keyed by exact name.

    ``git_log`` needs a working tree, so this fixture creates one in
    ``tmp_path``: the recorded runner never spawns git, and ``GitLogRunner``
    only requires a ``.git`` entry next to the validated ``repo_path``.
    """
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    database = build_sqlite_db(tmp_path / "fixture.sqlite")
    markdown = build_markdown(tmp_path / "fixture.md")
    return {
        **representative_calls(),
        GIT_LOG_TOOL_NAME: git_log_call(repo),
        GIT_DIFF_TOOL_NAME: git_diff_call(repo),
        GIT_SHOW_TOOL_NAME: git_show_call(repo),
        SQLITE_SCHEMA_TOOL_NAME: {"db_path": str(database)},
        SQLITE_TABLE_TOOL_NAME: {"db_path": str(database), "table": "alpha"},
        READ_DOCUMENT_TOOL_NAME: {"path": str(markdown)},
        CALCULATOR_TOOL_NAME: {"expression": "2 + 3 * 4"},
    }


@pytest.fixture()
def recorded_proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create a recorded procfs under ``tmp_path`` and point metrics at it.

    The committed goldens carry a ``.golden`` suffix, so the test copies them
    to the kernel's exact names. Two numeric pid directories keep
    ``list_processes`` non-vacuous; the other files are ignored by the walker.
    """
    proc = tmp_path / "proc"
    proc.mkdir()
    for name in ("meminfo", "uptime", "stat"):
        (proc / name).write_text(
            (PROC_GOLDEN_ROOT / f"{name}.golden").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    for pid, comm in PROCESS_FIXTURES:
        directory = proc / str(pid)
        directory.mkdir()
        (directory / "stat").write_text(process_stat_line(pid, comm), encoding="utf-8")
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))
    return proc


@pytest.fixture()
def executor(
    catalog: Catalog,
    recorded_proc: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Executor:
    """Build the real catalog executor with every volatile source pinned.

    ``git_log`` needs a repository under an allowed root; the fixture's
    repository lives in ``tmp_path``, so this test executor *adds* that
    directory to the shipped roots. The file-backed tools keep reading the
    checked-in fixtures under the loader's ``{cwd}`` root, and the shipped
    catalog's production roots are unchanged.
    """
    monkeypatch.setattr(os, "statvfs", lambda _path: STATVFS_RESULT)
    monkeypatch.setattr(os, "getloadavg", lambda: LOAD_AVERAGES)
    scoped = replace(
        catalog,
        policy=replace(
            catalog.policy,
            allowed_roots=(*catalog.policy.allowed_roots, str(tmp_path)),
        ),
    )
    runner = CatalogCommandRunner(RecordedCommandRunner())
    return Executor(scoped, build_registry(), command_runner=runner, geteuid=lambda: 1000)


# ---------------------------------------------------------------------------
# Dispatch coverage
# ---------------------------------------------------------------------------


def test_the_matrix_covers_exactly_the_shipped_catalog(
    catalog: Catalog,
    calls: dict[str, dict[str, Any]],
) -> None:
    """The integration matrix names every shipped tool, and nothing else."""
    assert set(calls) == set(catalog.tool_names)
    assert len(TOOL_NAMES) == 23
    for tool in catalog.tools:
        assert tool.read_only is True
        assert tool.returns is not None


@pytest.mark.parametrize("name", TOOL_NAMES)
def test_every_tool_dispatches_and_satisfies_its_returns_contract(
    executor: Executor,
    catalog: Catalog,
    calls: dict[str, dict[str, Any]],
    name: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every shipped tool succeeds and its payload matches the declared shape."""
    monkeypatch.setenv(STRICT_RETURNS_ENV, "1")

    envelope = executor.dispatch(name, calls[name])

    assert envelope.ok is True, envelope.to_dict()
    assert envelope.error is None
    assert envelope.tool == name

    tool = catalog.tool(name)
    assert tool is not None and tool.returns is not None
    Draft202012Validator.check_schema(tool.returns)
    assert list(Draft202012Validator(tool.returns).iter_errors(envelope.data)) == []

    meta = envelope.to_dict()["meta"]
    assert set(meta) == {"truncated", "duration_ms", "limits_applied", "skipped", "errors"}
    assert meta["skipped"] >= 0
    assert meta["errors"] >= 0

    audit = executor.get_audit()[-1]
    assert audit.tool == name
    assert audit.outcome is AuditOutcome.SUCCESS
    assert audit.stage == "return"
    assert audit.error_code is None


@pytest.mark.parametrize("name", TOOL_NAMES)
def test_repeated_dispatch_is_idempotent(
    executor: Executor,
    calls: dict[str, dict[str, Any]],
    name: str,
) -> None:
    """``f(x) == f(f(x))``: an identical call repeats an identical envelope."""
    first = executor.dispatch(name, calls[name])
    second = executor.dispatch(name, calls[name])

    assert first.ok is True, first.to_dict()
    assert second.ok is True, second.to_dict()
    assert stable_projection(first) == stable_projection(second)


# ---------------------------------------------------------------------------
# Strict-returns mode
# ---------------------------------------------------------------------------


def test_strict_mode_rejects_a_handler_that_violates_its_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enabling the mode turns a bad payload into an audited ``E_INTERNAL``."""
    monkeypatch.setenv(STRICT_RETURNS_ENV, "1")
    catalog = load_minimal_catalog()
    executor = build_strict_executor(catalog)

    envelope = executor.dispatch("read_file", {"path": str(TEXT_FILE)})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INTERNAL
    assert envelope.error.details == {
        "reason": "returns_contract_violation",
        "path": "lines",
    }

    audit = executor.get_audit()[-1]
    assert audit.outcome is AuditOutcome.ERROR
    assert audit.stage == "return"
    assert audit.validator == "returns"
    assert audit.reason == "returns_contract_violation"
    assert audit.detail == "lines"


def test_strict_mode_is_off_unless_the_switch_is_exactly_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``true``/``0``/empty leave the contract check off, as the plan specifies."""
    catalog = load_minimal_catalog()
    executor = build_strict_executor(catalog)

    for value in ("0", "true", ""):
        monkeypatch.setenv(STRICT_RETURNS_ENV, value)
        envelope = executor.dispatch("read_file", {"path": str(TEXT_FILE)})
        assert envelope.ok is True, value

    monkeypatch.delenv(STRICT_RETURNS_ENV, raising=False)
    assert executor.dispatch("read_file", {"path": str(TEXT_FILE)}).ok is True


def test_strict_mode_refuses_an_invalid_returns_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A malformed ``returns`` schema is a host wiring bug, not a payload bug."""
    monkeypatch.setenv(STRICT_RETURNS_ENV, "1")
    catalog = load_minimal_catalog()
    tool = read_file_tool(catalog)
    broken = replace(catalog, tools=(replace(tool, returns={"type": "nonsense"}),))
    executor = build_strict_executor(broken)

    envelope = executor.dispatch("read_file", {"path": str(TEXT_FILE)})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INTERNAL
    assert executor.get_audit()[-1].reason == "invalid_returns_schema"


def test_a_tool_without_a_returns_schema_is_skipped_in_strict_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A private tool may omit ``returns``; strict mode does not invent one."""
    monkeypatch.setenv(STRICT_RETURNS_ENV, "1")
    catalog = load_minimal_catalog()
    tool = read_file_tool(catalog)
    without_returns = replace(catalog, tools=(replace(tool, returns=None),))
    executor = build_strict_executor(without_returns)

    envelope = executor.dispatch("read_file", {"path": str(TEXT_FILE)})

    assert envelope.ok is True


# ---------------------------------------------------------------------------
# Poisoned catalogs and injected values (v1.1 families)
# ---------------------------------------------------------------------------


def test_a_poisoned_catalog_refuses_an_unallowlisted_git_binary() -> None:
    """A hand-edited git binary outside ``policy.binary_allowlist`` never loads."""
    document = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    git_entry = next(tool for tool in document["tools"] if tool["name"] == GIT_LOG_TOOL_NAME)
    git_entry["exec"]["binary"] = "bash"

    with pytest.raises(CatalogError) as caught:
        Catalog.from_document(document, expected_tool_count=23)

    assert caught.value.code is ErrorCode.E_INVALID_CATALOG
    assert caught.value.path.startswith("$.tools[")


def test_an_injected_revision_is_refused_at_semantic_validation(
    executor: Executor,
    calls: dict[str, dict[str, Any]],
) -> None:
    """An option-shaped revision never reaches the git child (T-G1)."""
    envelope = executor.dispatch(
        GIT_SHOW_TOOL_NAME,
        {
            "repo_path": calls[GIT_SHOW_TOOL_NAME]["repo_path"],
            "revision": "--output=/tmp/leak",
        },
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    audit = executor.get_audit()[-1]
    assert audit.stage == "semantic"
    assert audit.validator == "git-revision"


def test_an_injected_table_identifier_is_refused_at_semantic_validation(
    executor: Executor,
    calls: dict[str, dict[str, Any]],
) -> None:
    """A SQL fragment in ``table`` never becomes a statement (T-S2)."""
    envelope = executor.dispatch(
        SQLITE_TABLE_TOOL_NAME,
        {**calls[SQLITE_TABLE_TOOL_NAME], "table": '"; DROP TABLE items; --'},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT
    audit = executor.get_audit()[-1]
    assert audit.stage == "semantic"
    assert audit.validator == "table-identifier"


def test_the_shipped_catalog_final_tool_count_is_23() -> None:
    """Acceptance criterion 1: exactly the sixteen v1 tools plus the seven v1.1 ones."""
    catalog = load_catalog(CATALOG_PATH, cwd=str(REPO_ROOT))

    assert len(catalog.tools) == 23
    assert len(catalog.tool_names) == 23
    assert all(tool.read_only is True for tool in catalog.tools)
