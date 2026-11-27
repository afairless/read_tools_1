"""Read-only proof and forbidden-API harness (plan section 10.3, TODO row 28).

The catalog promises that neither a tool nor the executor writes anything
(plan R6/P9). These tests hold that promise at three independent seams:

* **Metadata snapshot** -- every entry under ``tests/fixtures`` **and** the
  generated v1.1 fixtures (a git repository, a WAL SQLite database and a
  Markdown document under ``tmp_path``) is recorded as
  ``(inode, size, mtime_ns, mode)`` before and after dispatching all 23 tools.
  The two snapshots must be byte-identical, ``.git/index``'s ``mtime_ns`` must
  be unchanged, and no ``-wal``/``-shm``/``-journal`` sidecar may appear.
  ``atime`` is deliberately excluded: reading a file is expected to update it.
* **Audit hook** -- ``tests/no_write_probe.py`` runs in a fresh interpreter,
  installs ``sys.addaudithook`` *before* importing ``read_tools``, dispatches
  every tool and reports any write-capable ``open`` plus every mutating
  ``os``/``shutil`` event. The parent asserts the report is empty and the
  ``subprocess.Popen`` argv is always a list. A deliberate write proves the
  hook and the ``tmp_path`` baseline filter are falsifiable rather than
  decorative.
* **Forbidden APIs** -- a source-tree fragment scan and an AST pass assert the
  acceptance criteria that review alone cannot keep true: no ``shell=True``,
  ``os.system``, ``os.popen``, ``capture_output=``, ``eval(``,
  ``os.path.realpath(`` or ``shutil.rmtree`` in ``src/``, and every
  ``subprocess``/``Popen`` call site passes an argv list with ``shell=False``.

**Documented limitation (finding M14).** A Python audit hook cannot observe
writes made by a child process. The five argv tools are therefore additionally
exercised under ``bwrap --ro-bind / / --dev /dev --proc /proc`` in the
``bwrap``-marked test below. Since v1.1 the git family makes that the largest
unauditable child surface, so ``scripts/check.sh`` treats a missing ``bwrap`` as
a hard failure for this stage instead of a skip (plan §12.4 item 4).
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

import pytest

from read_tools.catalog import load_catalog
from read_tools.cli import build_executor

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
SRC_ROOT: Final = REPO_ROOT / "src"
TESTS_ROOT: Final = Path(__file__).resolve().parent
FIXTURE_ROOT: Final = TESTS_ROOT / "fixtures"
PROBE_PATH: Final = TESTS_ROOT / "no_write_probe.py"
CATALOG_PATH: Final = REPO_ROOT / "tools" / "tools.json"

#: Plan section 12.4: these may appear in ``tests/`` only, never in ``src/``.
FORBIDDEN_SOURCE_FRAGMENTS: Final[tuple[str, ...]] = (
    "shell=True",
    "os.system",
    "os.popen",
    "capture_output=",
    "eval(",
    "os.path.realpath(",
    "shutil.rmtree",
    "os.chdir",
    "enable_load_extension",
    "zipfile.extract",
    "PdfWriter",
)

#: A module that calls ``sqlite3.connect`` must carry this literal: the only
#: safe open is a ``mode=ro`` URI (plan §7.2, §12.4 item 3).
SQLITE_READ_ONLY_MARKER: Final = "mode=ro"

#: Direct subprocess entry points whose command argument must be a list.
SUBPROCESS_CALLABLES: Final[frozenset[str]] = frozenset(
    {
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.run",
    }
)

#: Tools that read the generated corpus. Their success is the non-vacuity
#: check for the v1.1 matrix; host-dependent tools (``systemctl``,
#: ``dpkg-query``) may legitimately fail inside a container, which the v1 proof
#: already tolerated.
GENERATED_OK_TOOLS: Final[frozenset[str]] = frozenset(
    {
        "git_log",
        "git_diff",
        "git_show",
        "sqlite_schema",
        "sqlite_table",
        "read_document",
        "calculator",
    }
)

#: The probe's audit hook lives in the child, so this process need not import
#: or mutate anything to run it.
PROBE_TIMEOUT_SECONDS: Final = 120


def representative_calls(
    generated_root: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Return one representative, policy-valid argument set per shipped tool.

    The sixteen v1 tools read the checked-in fixture tree, which is inside the
    ``{cwd}`` allowed root when pytest runs from the repository root. When
    ``generated_root`` is given, the v1.1 tools read the generated repository,
    WAL database and Markdown document beneath it (plan §12.4 item 1), so the
    matrix covers all 23 tools instead of excusing seven of them. The calls are
    deliberately ordinary: the proof is that ordinary use writes nothing, not
    that a rejected call does nothing.
    """
    files = FIXTURE_ROOT / "files"
    calls: dict[str, dict[str, Any]] = {
        "read_file": {"path": str(files / "text.txt")},
        "list_directory": {"path": str(files)},
        "stat_path": {"path": str(files / "text.txt")},
        "read_structured_config": {
            "path": str(FIXTURE_ROOT / "catalog" / "valid_minimal.json"),
            "format": "json",
        },
        "hash_file": {"path": str(files / "text.txt")},
        "find_paths": {"root": str(files), "name_pattern": "*.txt"},
        "search_text": {"root": str(files), "files_pattern": "*.txt", "query": "alpha"},
        "command_available": {"name": "python3"},
        "list_env_names": {},
        "read_env_var": {"name": "PATH"},
        "service_status": {"unit": "dbus.service"},
        "list_installed_packages": {"manager": "dpkg", "limit": 5},
        "disk_usage": {"path": str(files)},
        "memory_usage": {},
        "load_average": {},
        "list_processes": {"limit": 5},
        "calculator": {"expression": "2 + 3 * 4"},
    }
    if generated_root is not None:
        repo = generated_root / "repo"
        database = generated_root / "proof.sqlite"
        calls.update(
            {
                "git_log": {"repo_path": str(repo), "revision": "HEAD", "count": 5},
                "git_diff": {"repo_path": str(repo), "path": "first.txt"},
                "git_show": {"repo_path": str(repo), "revision": "HEAD"},
                "sqlite_schema": {"db_path": str(database)},
                "sqlite_table": {"db_path": str(database), "table": "items"},
                "read_document": {"path": str(generated_root / "proof.md")},
            }
        )
    return calls


def probe_spec(
    generated_root: Path | None = None,
    *,
    baseline: str | None = None,
    selftest_write: str | None = None,
) -> dict[str, Any]:
    """Build the JSON spec the probe reads from ``sys.argv[1]``."""
    return {
        "src": str(SRC_ROOT),
        "repo": str(REPO_ROOT),
        "catalog": str(CATALOG_PATH),
        "generated_root": None if generated_root is None else str(generated_root),
        "calls": representative_calls(generated_root),
        "baseline": baseline,
        "selftest_write": selftest_write,
    }


def child_environment() -> dict[str, str]:
    """Return the parent environment with bytecode writes disabled."""
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


def run_probe(
    spec: Mapping[str, Any],
    *,
    prefix: Sequence[str] = (),
) -> dict[str, Any]:
    """Run the probe in a fresh interpreter and return its JSON report."""
    command = [
        *prefix,
        sys.executable,
        str(PROBE_PATH),
        json.dumps(spec, sort_keys=True),
    ]
    completed = subprocess.run(
        command,
        cwd=str(REPO_ROOT),
        env=child_environment(),
        capture_output=True,
        text=True,
        timeout=PROBE_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        pytest.fail(
            f"read-only probe exited {completed.returncode}\n"
            f"stdout: {completed.stdout[-2000:]}\n"
            f"stderr: {completed.stderr[-2000:]}"
        )
    payload = json.loads(completed.stdout)
    assert isinstance(payload, dict)
    return payload


def metadata_snapshot(root: Path) -> dict[str, tuple[int, int, int, int]]:
    """Map every tree entry to ``(inode, size, mtime_ns, mode)`` via ``lstat``.

    ``os.walk(followlinks=False)`` reports a symlinked directory in ``dirnames``
    but never descends into it, and ``lstat`` describes the link itself, so the
    sandbox fixture's symlink corpus is covered without following anything.
    """
    snapshot: dict[str, tuple[int, int, int, int]] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in [*dirnames, *filenames]:
            path = os.path.join(dirpath, name)
            stat = os.lstat(path)
            snapshot[path] = (stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_mode)
    return snapshot


def source_files() -> list[Path]:
    """Return every Python module under ``src/``, sorted for stable failures."""
    return sorted(SRC_ROOT.rglob("*.py"))


def forbidden_fragments(text: str) -> list[str]:
    """Return the forbidden source fragments present in ``text``."""
    return [fragment for fragment in FORBIDDEN_SOURCE_FRAGMENTS if fragment in text]


def called_name(node: ast.expr) -> str | None:
    """Render a call target as a dotted name when it is statically knowable."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = called_name(node.value)
        return node.attr if parent is None else f"{parent}.{node.attr}"
    return None


def is_string_argument(node: ast.expr) -> bool:
    """Return whether an argument is a string literal or f-string command."""
    if isinstance(node, ast.JoinedStr):
        return True
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def subprocess_violations(source: str, filename: str) -> list[str]:
    """Return subprocess safety violations in one Python source string.

    Two rules are checked statically, complementing the runtime argv assertion
    in the probe:

    * every ``shell=`` keyword is the literal ``False``;
    * every direct ``subprocess``/``Popen`` call receives an argv list (or an
      identifier that holds one) rather than a command string. Delegating
      factories such as ``self._popen`` are included by name.
    """
    violations: list[str] = []
    tree = ast.parse(source, filename=filename)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg != "shell":
                continue
            value = keyword.value
            if not (isinstance(value, ast.Constant) and value.value is False):
                violations.append(f"{filename}:{node.lineno}: shell is not the literal False")
        name = called_name(node.func)
        if name is None:
            continue
        is_target = (
            name in SUBPROCESS_CALLABLES
            or name == "popen"
            or name.endswith("._popen")
            or name == "_popen"
        )
        if not is_target:
            continue
        if node.args:
            if is_string_argument(node.args[0]):
                violations.append(f"{filename}:{node.lineno}: argv argument is a string")
            continue
        argv_keyword = next((keyword for keyword in node.keywords if keyword.arg == "args"), None)
        if argv_keyword is None or is_string_argument(argv_keyword.value):
            violations.append(f"{filename}:{node.lineno}: call has no argv list")
    return violations


# ---------------------------------------------------------------------------
# Generated v1.1 fixtures
# ---------------------------------------------------------------------------


def build_wal_database(path: Path) -> Path:
    """Create a WAL-mode database with a table, a row and a view."""
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        connection.execute("INSERT INTO items (id, name) VALUES (1, 'first')")
        connection.execute("CREATE VIEW names AS SELECT name FROM items")
        connection.commit()
    finally:
        connection.close()
    return path


def build_markdown_document(path: Path) -> Path:
    """Create a small Markdown document with frontmatter and body text."""
    path.write_text(
        "---\ntitle: read-only proof\ntags: [alpha, beta]\n---\n# Proof\n\nBody.\n",
        encoding="utf-8",
    )
    return path


@pytest.fixture()
def proof_root(fresh_git_repo: Path, tmp_path: Path) -> Path:
    """Create the generated fixtures the 23-tool matrix reads (plan §12.4).

    ``fresh_git_repo`` builds a stat-fresh repository at ``tmp_path/repo``; the
    WAL database and the Markdown document sit next to it, so one directory is
    the whole generated corpus and one snapshot covers it.
    """
    assert fresh_git_repo == tmp_path / "repo"
    build_wal_database(tmp_path / "proof.sqlite")
    build_markdown_document(tmp_path / "proof.md")
    return tmp_path


# ---------------------------------------------------------------------------
# Metadata snapshot
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.geteuid() == 0, reason="the executor refuses to run as root")
def test_dispatching_every_tool_leaves_the_fixture_tree_unchanged(
    proof_root: Path,
) -> None:
    """A full run of the 23-tool matrix changes no fixture or generated metadata."""
    before = metadata_snapshot(FIXTURE_ROOT)
    assert before, "the fixture tree must not be empty for this proof to mean anything"
    generated_before = metadata_snapshot(proof_root)
    assert generated_before, "the generated corpus must not be empty"
    index = proof_root / "repo" / ".git" / "index"
    index_before = os.lstat(index).st_mtime_ns

    # The generated corpus lives under tmp_path, which the shipped policy does
    # not allow; adding it is the §12.4 item 1 seam, and every call must still
    # reach its handler rather than be refused.
    scoped = load_catalog(CATALOG_PATH, cwd=str(REPO_ROOT))
    scoped = replace(
        scoped,
        policy=replace(
            scoped.policy,
            allowed_roots=(*scoped.policy.allowed_roots, str(proof_root)),
        ),
    )
    executor = build_executor(scoped)
    for name, arguments in representative_calls(proof_root).items():
        envelope = executor.dispatch(name, arguments)
        assert isinstance(envelope.ok, bool), name
        if name in GENERATED_OK_TOOLS:
            assert envelope.ok is True, (name, envelope.to_dict())

    assert metadata_snapshot(FIXTURE_ROOT) == before
    assert metadata_snapshot(proof_root) == generated_before
    assert os.lstat(index).st_mtime_ns == index_before
    for suffix in ("-wal", "-shm", "-journal"):
        assert not (proof_root / f"proof.sqlite{suffix}").exists(), suffix


# ---------------------------------------------------------------------------
# Audit-hook proof
# ---------------------------------------------------------------------------


def test_the_probe_covers_exactly_the_shipped_catalog(proof_root: Path) -> None:
    """The 23-tool matrix names every shipped tool, with no exception set."""
    catalog = load_catalog(CATALOG_PATH)

    assert len(catalog.tool_names) == 23
    assert set(representative_calls(proof_root)) == set(catalog.tool_names)


def test_no_tool_or_executor_path_writes_anything(proof_root: Path) -> None:
    """A full dispatch records no write event and no forbidden execution."""
    payload = run_probe(probe_spec(proof_root))
    calls = representative_calls(proof_root)

    assert set(payload["calls"]) == set(calls)
    for name in GENERATED_OK_TOOLS:
        assert payload["calls"][name]["ok"] is True, name
    assert payload["write_events"] == []
    assert payload["baseline_events"] == []
    assert payload["forbidden_exec_events"] == []
    # ``non_persistent_events`` legitimately records ``/dev/null`` opens (the
    # argv children's stdin); persistent writable targets are the two lists
    # above.

    spawn_events = payload["spawn_events"]
    assert spawn_events, "the argv tools must have spawned to make the proof non-vacuous"
    for event in spawn_events:
        assert event["event"] == "subprocess.Popen"
        argv = event["argv"]
        assert isinstance(argv, list) and argv
        assert all(isinstance(item, str) for item in argv)


def test_the_audit_hook_records_a_write_outside_the_baseline(tmp_path: Path) -> None:
    """The hook is live: a deliberate write outside the baseline is reported."""
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    outside = tmp_path / "outside.txt"

    payload = run_probe(
        probe_spec(baseline=str(baseline), selftest_write=str(outside)),
    )

    assert any(event["paths"] == [str(outside)] for event in payload["write_events"])
    assert payload["baseline_events"] == []


def test_the_audit_hook_excuses_only_the_given_baseline(tmp_path: Path) -> None:
    """A write inside ``tmp_path`` is classified apart, not silently ignored."""
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    inside = baseline / "probe.txt"

    payload = run_probe(
        probe_spec(baseline=str(baseline), selftest_write=str(inside)),
    )

    assert payload["write_events"] == []
    assert any(event["paths"] == [str(inside)] for event in payload["baseline_events"])


# ---------------------------------------------------------------------------
# Forbidden-API lint
# ---------------------------------------------------------------------------


def test_the_forbidden_fragment_scan_is_falsifiable() -> None:
    """The scan detects a known-bad snippet instead of always passing."""
    assert forbidden_fragments("subprocess.run(cmd, shell=True, capture_output=True)") == [
        "shell=True",
        "capture_output=",
    ]


def test_the_new_forbidden_fragments_are_detected() -> None:
    """Each v1.1 addition is real, not a decorative list entry."""
    snippet = (
        "os.chdir('/')\n"
        "connection.enable_load_extension(True)\n"
        "zipfile.extractall(path)\n"
        "PdfWriter()\n"
    )
    assert set(forbidden_fragments(snippet)) == {
        "os.chdir",
        "enable_load_extension",
        "zipfile.extract",
        "PdfWriter",
    }


def mode_ro_violations(sources: Mapping[str, str]) -> list[str]:
    """Return modules that open SQLite without the literal ``mode=ro`` marker.

    This is a per-module rule, not a fragment entry: the plan (§12.4 item 3)
    requires that any module calling ``sqlite3.connect`` also contains the
    read-only marker, because the marker is what proves the safe URI was used.
    """
    offenders: list[str] = []
    for name, text in sources.items():
        if "sqlite3.connect" in text and SQLITE_READ_ONLY_MARKER not in text:
            offenders.append(name)
    return offenders


def test_the_mode_ro_marker_rule_is_falsifiable() -> None:
    """A connect without the marker is flagged; one with it is not."""
    assert mode_ro_violations({"bad.py": "sqlite3.connect('x.db')"}) == ["bad.py"]
    assert (
        mode_ro_violations({"good.py": "sqlite3.connect('file:x?mode=ro&immutable=1', uri=True)"})
        == []
    )
    assert mode_ro_violations({"other.py": "print('no database here')"}) == []


def test_every_sqlite3_connect_module_declares_mode_ro() -> None:
    """The rule is not vacuous: the SQLite module is found and passes."""
    sources = {
        str(path.relative_to(REPO_ROOT)): path.read_text(encoding="utf-8")
        for path in source_files()
    }

    assert any("sqlite3.connect" in text for text in sources.values())
    assert mode_ro_violations(sources) == []


def test_src_contains_no_forbidden_api_fragments() -> None:
    """Acceptance criterion 4: none of the forbidden wrappers appears in src/."""
    offenders = []
    for path in source_files():
        for fragment in forbidden_fragments(path.read_text(encoding="utf-8")):
            offenders.append(f"{path.relative_to(REPO_ROOT)}: {fragment}")
    assert offenders == []


def test_the_subprocess_ast_lint_is_falsifiable() -> None:
    """The AST lint flags a string command and a non-literal shell value."""
    violations = subprocess_violations(
        'subprocess.run("ls -l", shell=True)\n',
        "<synthetic>",
    )
    assert len(violations) == 2


def test_every_source_module_passes_the_subprocess_ast_lint() -> None:
    """Acceptance criterion 5: argv lists and ``shell=False`` at every call site."""
    offenders: list[str] = []
    for path in source_files():
        source = path.read_text(encoding="utf-8")
        offenders.extend(subprocess_violations(source, str(path.relative_to(REPO_ROOT))))
    assert offenders == []


# ---------------------------------------------------------------------------
# Child-process coverage (finding M14)
# ---------------------------------------------------------------------------


@pytest.mark.bwrap
def test_all_tools_stay_read_only_under_a_read_only_root(proof_root: Path) -> None:
    """The same dispatch under ``bwrap --ro-bind / /`` writes nothing.

    This is the only end-to-end proof covering writes performed by the five
    argv children (``systemctl``, ``dpkg-query`` and the git family), which a
    Python audit hook cannot see. Tool verdicts must match the unconfined run,
    and the argv tools must still have spawned, so a blanket failure would not
    pass as a proof. ``scripts/check.sh`` makes a missing ``bwrap`` a hard
    failure for this stage (plan §12.4 item 4).
    """
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        pytest.skip("bwrap is not installed; run scripts/check.sh, which requires it")

    spec = probe_spec(proof_root)
    prefix = [
        bwrap,
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/usr/sbin",
        "--setenv",
        "HOME",
        str(Path.home()),
        "--setenv",
        "PYTHONDONTWRITEBYTECODE",
        "1",
    ]
    command = [*prefix, sys.executable, str(PROBE_PATH), json.dumps(spec, sort_keys=True)]
    completed = subprocess.run(
        command,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=PROBE_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0 and completed.stderr.startswith("bwrap:"):
        pytest.skip(f"bwrap cannot create a namespace here: {completed.stderr.strip()}")
    if completed.returncode != 0:
        pytest.fail(
            f"bwrap read-only probe exited {completed.returncode}\n"
            f"stdout: {completed.stdout[-2000:]}\n"
            f"stderr: {completed.stderr[-2000:]}"
        )

    payload = json.loads(completed.stdout)
    baseline = run_probe(spec)

    assert payload["write_events"] == []
    assert payload["baseline_events"] == []
    assert payload["forbidden_exec_events"] == []
    assert payload["calls"] == baseline["calls"]
    for name in GENERATED_OK_TOOLS:
        assert payload["calls"][name]["ok"] is True, name
    assert payload["spawn_events"], "the argv tools must still have run under bwrap"
