"""Read-only proof and forbidden-API harness (plan section 10.3, TODO row 28).

The catalog promises that neither a tool nor the executor writes anything
(plan R6/P9). These tests hold that promise at three independent seams:

* **Metadata snapshot** -- every entry under ``tests/fixtures`` is recorded as
  ``(inode, size, mtime_ns, mode)`` before and after dispatching the probe
  matrix -- one representative call per shipped tool that reads the fixture
  tree (see :data:`GENERATED_FIXTURE_TOOLS` for the exceptions) -- and the two
  snapshots must be byte-identical. ``atime`` is deliberately excluded: reading
  a file is expected to update it.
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
writes made by a child process. The two argv tools are therefore additionally
exercised under ``bwrap --ro-bind / / --dev /dev --proc /proc`` in the
``bwrap``-marked test below; ``scripts/check.sh`` runs that test separately
when the binary exists and prints a loud skip notice otherwise.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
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
)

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

#: Tools whose dispatch needs a *generated* fixture (a repository or a
#: database) rather than the checked-in fixture tree. v1.1 plan step 16 wires
#: them into this proof together with the generated repository/database and the
#: ``tmp_path`` policy seam; until that step lands, the matrix must still cover
#: every other shipped tool. Adding a generated fixture tool here keeps the
#: ``git_log``/``git_diff``/``git_show`` family accounted for; no existing
#: tool may move in.
GENERATED_FIXTURE_TOOLS: Final[frozenset[str]] = frozenset(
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


def representative_calls() -> dict[str, dict[str, Any]]:
    """Return one representative, policy-valid argument set per shipped tool.

    Paths point at the checked-in fixture tree, which is inside the ``{cwd}``
    allowed root when pytest runs from the repository root. The calls are
    deliberately ordinary: the proof is that ordinary use writes nothing, not
    that a rejected call does nothing.
    """
    files = FIXTURE_ROOT / "files"
    return {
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
        "list_installed_packages": {"limit": 5},
        "disk_usage": {},
        "memory_usage": {},
        "load_average": {},
        "list_processes": {"limit": 5},
    }


def probe_spec(
    *,
    baseline: str | None = None,
    selftest_write: str | None = None,
) -> dict[str, Any]:
    """Build the JSON spec the probe reads from ``sys.argv[1]``."""
    return {
        "src": str(SRC_ROOT),
        "repo": str(REPO_ROOT),
        "catalog": str(CATALOG_PATH),
        "calls": representative_calls(),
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
# Metadata snapshot
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.geteuid() == 0, reason="the executor refuses to run as root")
def test_dispatching_every_tool_leaves_the_fixture_tree_unchanged() -> None:
    """A full run of the probe matrix changes no fixture metadata."""
    before = metadata_snapshot(FIXTURE_ROOT)
    assert before, "the fixture tree must not be empty for this proof to mean anything"

    executor = build_executor(load_catalog(CATALOG_PATH))
    for name, arguments in representative_calls().items():
        envelope = executor.dispatch(name, arguments)
        assert isinstance(envelope.ok, bool), name

    assert metadata_snapshot(FIXTURE_ROOT) == before


# ---------------------------------------------------------------------------
# Audit-hook proof
# ---------------------------------------------------------------------------


def test_the_probe_covers_exactly_the_shipped_catalog() -> None:
    """No shipped tool outside the generated-fixture set is omitted."""
    catalog = load_catalog(CATALOG_PATH)
    assert set(representative_calls()) == set(catalog.tool_names) - GENERATED_FIXTURE_TOOLS
    assert set(catalog.tool_names) >= GENERATED_FIXTURE_TOOLS


def test_no_tool_or_executor_path_writes_anything() -> None:
    """A full dispatch records no write event and no forbidden execution."""
    payload = run_probe(probe_spec())

    assert set(payload["calls"]) == set(representative_calls())
    assert payload["write_events"] == []
    assert payload["baseline_events"] == []
    assert payload["forbidden_exec_events"] == []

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
def test_all_tools_stay_read_only_under_a_read_only_root() -> None:
    """The same dispatch under ``bwrap --ro-bind / /`` writes nothing.

    This is the only end-to-end proof covering writes performed by the
    ``systemctl`` and ``dpkg-query`` children, which a Python audit hook cannot
    see. Tool verdicts must match the unconfined run, and the two argv tools
    must still have spawned, so a blanket failure would not pass as a proof.
    """
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        pytest.skip("bwrap is not installed; child-process writes are unproven (plan section 10.3)")

    spec = probe_spec()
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
    assert payload["spawn_events"], "the argv tools must still have run under bwrap"
