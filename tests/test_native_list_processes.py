"""Unit tests for the ``list_processes`` handler (row 22).

Contracts pinned here:

* ``/proc`` is walked in process (never ``ps``); only numeric, non-symlink
  directories are processes, and kernel bookkeeping entries (``self``,
  ``net``, ``mounts`` …) are not counted as skipped data;
* ``/proc/<pid>/stat`` is parsed from the **last** ``)``, so a ``comm`` with a
  space and a parenthesis cannot shift ``state``/``ppid``/CPU/RSS;
* a vanished or unreadable pid increments ``meta.skipped`` and never aborts the
  listing (finding M23), while a malformed stat document is ``E_PARSE_FAILED``;
* ``resolve_names`` defaults to ``false`` and performs **no** name-service call;
  when true, ``pwd``/``grp`` are used and an unknown id or NSS failure yields
  ``null`` instead of failing the call (T15);
* sorting is deterministic: ``pid``/``cpu``/``mem`` with ties always broken on
  ``pid`` in the requested direction, and the closed ``fields`` subset keeps the
  canonical field order;
* ``limit`` (≤200) truncates, budgets and caps are enforced, and the payload
  matches the declared ``returns`` schema through the real executor.
"""

from __future__ import annotations

import errno
import grp
import json
import os
import pwd
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from read_tools.catalog import Catalog
from read_tools.envelope import ErrorCode
from read_tools.executor import (
    Deadline,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
)
from read_tools.native import metrics
from read_tools.native.metrics import (
    DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_PROCESS_LIMIT,
    DISK_USAGE_HANDLER_ID,
    HANDLERS,
    LIST_PROCESSES_HANDLER_ID,
    LOAD_AVERAGE_HANDLER_ID,
    MAX_PROCESS_LIMIT,
    MEMORY_USAGE_HANDLER_ID,
    PROC_ROOT,
    PROCESS_FIELDS,
    list_processes,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry

TEST_DIR = Path(__file__).resolve().parent
CATALOG_FIXTURE = TEST_DIR / "fixtures" / "catalog" / "valid_minimal.json"

#: The host's own units, used to compute the expected derived values.
CLK_TCK = os.sysconf("SC_CLK_TCK")
PAGE_BYTES = os.sysconf("SC_PAGE_SIZE")

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": DEFAULT_MAX_OUTPUT_BYTES,
    "max_input_bytes": DEFAULT_MAX_INPUT_BYTES,
    "max_entries": 1000,
    "max_visited": 50000,
    "max_depth": 8,
    "max_lines": 2000,
    "max_matches": 500,
    "deadline_seconds": 5,
}

#: The catalog entry the tool is dispatched through. Defining it here (rather
#: than in the shipped catalog, which row 26 owns) exercises the real schema,
#: linter and executor without depending on a later row.
LIST_PROCESSES_TOOL: dict[str, Any] = {
    "name": "list_processes",
    "title": "List processes",
    "category": "system",
    "read_only": True,
    "description": "Reports a sorted snapshot of processes from /proc.",
    "exec": {"kind": "native", "handler": "system.list_processes"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "sort": {
                "type": "string",
                "enum": ["cpu", "mem", "pid"],
                "default": "pid",
                "x-validator": "enum-token",
                "description": "Primary process sort key.",
            },
            "order": {
                "type": "string",
                "enum": ["asc", "desc"],
                "default": "asc",
                "x-validator": "enum-token",
                "description": "Sort direction.",
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 200,
                "default": 200,
                "x-validator": "bounded-int",
                "description": "Maximum number of processes to emit.",
            },
            "fields": {
                "type": "array",
                "minItems": 1,
                "maxItems": len(PROCESS_FIELDS),
                "items": {"type": "string", "enum": list(PROCESS_FIELDS)},
                "description": "Closed subset of process-record fields to return.",
            },
            "resolve_names": {
                "type": "boolean",
                "default": False,
                "description": "Resolve user and group names via NSS.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": ["processes", "count", "truncated"],
        "properties": {
            "processes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "pid": {"type": "integer"},
                        "comm": {"type": "string"},
                        "state": {"type": "string"},
                        "ppid": {"type": "integer"},
                        "cpu_seconds": {"type": "number", "minimum": 0},
                        "rss_bytes": {"type": "integer", "minimum": 0},
                        "vsize_bytes": {"type": "integer", "minimum": 0},
                        "threads": {"type": "integer", "minimum": 0},
                        "user": {"type": ["string", "null"]},
                        "group": {"type": ["string", "null"]},
                    },
                },
            },
            "count": {"type": "integer", "minimum": 0},
            "truncated": {"type": "boolean"},
        },
    },
    "limits": {"max_output_bytes": 262144},
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_policy(root: Path) -> Policy:
    """Return a policy whose only allowed root is ``root``."""
    return Policy(allowed_roots=(str(root),), cwd=str(root))


def build_context(
    arguments: Mapping[str, Any] | None = None,
    *,
    root: Path | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    base = root if root is not None else Path.cwd()
    return DispatchContext(
        tool="list_processes",
        arguments=dict(arguments or {}),
        limits=effective,
        policy=make_policy(base),
        handler_id=LIST_PROCESSES_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def run_list(
    arguments: Mapping[str, Any] | None = None,
    *,
    root: Path | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> HandlerResult:
    """Invoke ``list_processes`` directly and assert it returns a result."""
    result = list_processes(build_context(arguments, root=root, limits=limits, deadline=deadline))
    assert isinstance(result, HandlerResult)
    return result


def error_of(call: Any) -> ExecutionError:
    """Call ``call`` and return the ``ExecutionError`` it raises."""
    with pytest.raises(ExecutionError) as caught:
        call()
    return caught.value


def make_stat_line(
    pid: int,
    comm: str,
    *,
    state: str = "S",
    ppid: int = 1,
    utime: int = 0,
    stime: int = 0,
    threads: int = 1,
    vsize: int = 0,
    rss_pages: int = 0,
) -> str:
    """Build a ``/proc/<pid>/stat`` line with the documented field layout.

    The 22 tokens after ``)`` are fields 3..24 of ``proc_pid_stat(5)``; only the
    ones the handler reads are non-zero.
    """
    tokens = ["0"] * 22
    tokens[0] = state
    tokens[1] = str(ppid)
    tokens[11] = str(utime)
    tokens[12] = str(stime)
    tokens[17] = str(threads)
    tokens[20] = str(vsize)
    tokens[21] = str(rss_pages)
    return f"{pid} ({comm}) {' '.join(tokens)}\n"


def make_custom_stat(pid: int, comm: str, *, index: int, value: str) -> str:
    """Build a stat line with one of the 22 post-``comm`` tokens overridden."""
    tokens = ["0"] * 22
    tokens[0] = "S"
    tokens[1] = "1"
    tokens[index] = value
    return f"{pid} ({comm}) {' '.join(tokens)}\n"


def write_process(
    proc: Path,
    pid: int,
    *,
    comm: str = "proc",
    state: str = "S",
    ppid: int = 1,
    utime: int = 0,
    stime: int = 0,
    threads: int = 1,
    vsize: int = 0,
    rss_pages: int = 0,
    raw_stat: str | None = None,
) -> Path:
    """Create ``proc/<pid>/stat`` and return the pid directory."""
    directory = proc / str(pid)
    directory.mkdir(parents=True)
    text = (
        raw_stat
        if raw_stat is not None
        else make_stat_line(
            pid,
            comm,
            state=state,
            ppid=ppid,
            utime=utime,
            stime=stime,
            threads=threads,
            vsize=vsize,
            rss_pages=rss_pages,
        )
    )
    (directory / "stat").write_text(text, encoding="utf-8")
    return directory


def make_proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str = "proc") -> Path:
    """Create an empty fake procfs and point the module's fixed root at it."""
    proc = tmp_path / name
    proc.mkdir()
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))
    return proc


def validate_returns(data: Mapping[str, object]) -> None:
    """Check a payload against the tool's declared ``returns`` schema."""
    schema = LIST_PROCESSES_TOOL["returns"]
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(data)


def build_catalog(root: Path) -> Catalog:
    """Build a one-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = []
    document["tools"] = [json.loads(json.dumps(LIST_PROCESSES_TOOL))]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=1)


def build_executor(root: Path) -> Executor:
    """Build an executor wired to the real catalog and this module's handlers."""
    return Executor(
        build_catalog(root),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    """Return a directory usable as both ``allowed_roots`` and ``{cwd}``."""
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    return sandbox


@pytest.fixture()
def fake_proc(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """A deterministic three-process procfs, including a hostile ``comm``."""
    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 2, comm="kthreadd", ppid=0, utime=0, stime=0, rss_pages=0)
    write_process(
        proc,
        100,
        comm="init",
        ppid=0,
        utime=100,
        stime=50,
        threads=2,
        vsize=8192,
        rss_pages=4,
    )
    write_process(
        proc,
        300,
        comm="my worker (x)",
        ppid=100,
        utime=200,
        stime=100,
        threads=3,
        vsize=16384,
        rss_pages=8,
    )
    return proc


# ---------------------------------------------------------------------------
# Module contract
# ---------------------------------------------------------------------------


def test_handler_id_and_mapping_are_the_catalog_contract() -> None:
    """The logical id is dotted and the module maps all four metrics tools."""
    assert LIST_PROCESSES_HANDLER_ID == "system.list_processes"
    assert set(HANDLERS) == {
        DISK_USAGE_HANDLER_ID,
        MEMORY_USAGE_HANDLER_ID,
        LOAD_AVERAGE_HANDLER_ID,
        LIST_PROCESSES_HANDLER_ID,
    }
    assert HANDLERS[LIST_PROCESSES_HANDLER_ID] is list_processes


def test_default_proc_root_is_the_kernel_path() -> None:
    """The module default is ``/proc``; tests are what replace it."""
    assert PROC_ROOT == "/proc"


def test_limits_match_the_plan() -> None:
    """The handler caps ``limit`` at 200 (plan section 6)."""
    assert MAX_PROCESS_LIMIT == 200
    assert DEFAULT_PROCESS_LIMIT == MAX_PROCESS_LIMIT


# ---------------------------------------------------------------------------
# Snapshot shape, derived values and the hostile comm
# ---------------------------------------------------------------------------


def test_default_snapshot_is_sorted_by_pid_and_fully_typed(
    root: Path,
    fake_proc: Path,
) -> None:
    """Every record carries the closed field set in pid order, values derived."""
    result = run_list(root=root)

    data = result.data
    assert data["count"] == 3
    assert data["truncated"] is False
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)
    assert [record["pid"] for record in data["processes"]] == [2, 100, 300]
    for record in data["processes"]:
        assert list(record) == list(PROCESS_FIELDS)
    assert data["processes"][1] == {
        "pid": 100,
        "comm": "init",
        "state": "S",
        "ppid": 0,
        "cpu_seconds": round(150 / CLK_TCK, 2),
        "rss_bytes": 4 * PAGE_BYTES,
        "vsize_bytes": 8192,
        "threads": 2,
        "user": None,
        "group": None,
    }
    assert result.bytes_out == len(
        json.dumps(dict(data), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    validate_returns(data)


def test_comm_with_spaces_and_parentheses_does_not_shift_fields(
    root: Path,
    fake_proc: Path,
) -> None:
    """The last ``)`` closes ``comm`` (finding M9), so fields stay aligned."""
    records = {record["pid"]: record for record in run_list(root=root).data["processes"]}

    hostile = records[300]
    assert hostile["comm"] == "my worker (x)"
    assert hostile["state"] == "S"
    assert hostile["ppid"] == 100
    assert hostile["cpu_seconds"] == round(300 / CLK_TCK, 2)
    assert hostile["rss_bytes"] == 8 * PAGE_BYTES
    assert hostile["vsize_bytes"] == 16384
    assert hostile["threads"] == 3


@pytest.mark.parametrize(
    "comm",
    [
        "a )b( c",
        ")",
        "(((",
        "name with ) several ) parens",
    ],
)
def test_last_paren_is_the_comm_terminator(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    comm: str,
) -> None:
    """Only the final ``)`` may end the name, even if it is the only one."""
    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 4242, comm=comm, ppid=7, utime=50, stime=50, rss_pages=1)

    record = run_list(root=root).data["processes"][0]

    assert record["comm"] == comm
    assert record["state"] == "S"
    assert record["ppid"] == 7
    assert record["cpu_seconds"] == round(100 / CLK_TCK, 2)
    assert record["rss_bytes"] == PAGE_BYTES


def test_sysconf_fallback_units_are_used_when_libc_cannot_answer(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A broken ``os.sysconf`` cannot make the whole listing fail."""

    def broken(_name: str) -> int:
        raise ValueError("unsupported")

    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 77, utime=150, stime=50, rss_pages=3)
    monkeypatch.setattr(os, "sysconf", broken)

    record = run_list(root=root).data["processes"][0]

    assert record["cpu_seconds"] == 2.0
    assert record["rss_bytes"] == 3 * 4096


@pytest.mark.parametrize("answer", [0, True, 1.5])
def test_implausible_sysconf_answer_falls_back(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    answer: object,
) -> None:
    """A non-positive, boolean or non-integer answer is not a usable unit."""
    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 78, utime=100, stime=0, rss_pages=2)
    monkeypatch.setattr(os, "sysconf", lambda _name: answer)

    record = run_list(root=root).data["processes"][0]

    assert record["cpu_seconds"] == 1.0
    assert record["rss_bytes"] == 2 * 4096


# ---------------------------------------------------------------------------
# Discovery: non-process entries and vanished pids
# ---------------------------------------------------------------------------


def test_non_process_entries_are_ignored_not_counted_as_skipped(
    root: Path,
    fake_proc: Path,
) -> None:
    """``self``/``net``/``mounts`` are bookkeeping, not lost process data."""
    (fake_proc / "self").symlink_to(fake_proc / "100")
    (fake_proc / "net").mkdir()
    (fake_proc / "mounts").write_text("none\n", encoding="utf-8")
    (fake_proc / "123abc").mkdir()
    (fake_proc / "999").write_text("not a directory\n", encoding="utf-8")

    result = run_list(root=root)

    assert [record["pid"] for record in result.data["processes"]] == [2, 100, 300]
    assert result.skipped == 0
    assert result.truncated is False


def test_vanished_pid_is_skipped_not_fatal(
    root: Path,
    fake_proc: Path,
) -> None:
    """A numeric directory without ``stat`` is a vanished process (finding M23)."""
    (fake_proc / "400").mkdir()

    result = run_list(root=root)

    assert [record["pid"] for record in result.data["processes"]] == [2, 100, 300]
    assert result.skipped == 1
    validate_returns(result.data)


@pytest.mark.parametrize(
    "exc",
    [
        FileNotFoundError(errno.ENOENT, "gone"),
        PermissionError(errno.EACCES, "denied"),
        OSError(errno.ESRCH, "gone"),
        OSError(errno.ENOTDIR, "gone"),
        OSError(errno.ELOOP, "loop"),
    ],
)
def test_unreadable_pid_is_skipped_not_fatal(
    root: Path,
    fake_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc: OSError,
) -> None:
    """Vanished, hidden and symlinked stat files all become one skipped pid."""
    real_open = os.open

    def fake_open(path: str | os.PathLike[str], flags: int, *args: Any, **kwargs: Any) -> int:
        if str(path).endswith("/100/stat"):
            raise exc
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", fake_open)

    result = run_list(root=root)

    assert [record["pid"] for record in result.data["processes"]] == [2, 300]
    assert result.skipped == 1


def test_unexpected_open_error_propagates(
    root: Path,
    fake_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An I/O fault that is not a disappearance keeps the closed errno mapping."""

    def failing_open(path: object, flags: int, *args: Any, **kwargs: Any) -> int:
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(os, "open", failing_open)

    with pytest.raises(OSError) as caught:
        run_list(root=root)

    assert caught.value.errno == errno.EIO


class _FakeEntry:
    """A minimal ``os.DirEntry`` stand-in for a race that is hard to stage."""

    def __init__(
        self,
        name: str,
        *,
        is_dir: bool = True,
        stat_error: OSError | None = None,
    ) -> None:
        self.name = name
        self._is_dir = is_dir
        self._stat_error = stat_error

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        assert follow_symlinks is False
        return self._is_dir

    def stat(self, *, follow_symlinks: bool = True) -> Any:
        assert follow_symlinks is False
        if self._stat_error is not None:
            raise self._stat_error
        return SimpleNamespace(st_uid=os.getuid(), st_gid=os.getgid())


class _FakeScandir:
    """A context manager returning fixed entries, like ``os.scandir``."""

    def __init__(self, entries: list[_FakeEntry]) -> None:
        self._entries = entries

    def __enter__(self) -> list[_FakeEntry]:
        return self._entries

    def __exit__(self, *_exc: object) -> bool:
        return False


def test_entry_metadata_race_is_skipped(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A pid directory that vanishes between scandir and stat is one skip."""
    make_proc(tmp_path, monkeypatch)
    entries = [
        _FakeEntry("42", stat_error=FileNotFoundError(errno.ENOENT, "gone")),
        _FakeEntry("43", is_dir=False),
        _FakeEntry("self"),
    ]
    monkeypatch.setattr(os, "scandir", lambda _path: _FakeScandir(entries))

    result = run_list(root=root)

    assert result.data["processes"] == []
    assert result.data["count"] == 0
    assert result.skipped == 1
    assert result.truncated is False


def test_symlinked_stat_is_skipped(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``O_NOFOLLOW`` refuses a pid ``stat`` replaced by a symlink."""
    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 10, comm="real")
    linked = proc / "11"
    linked.mkdir()
    (linked / "stat").symlink_to(proc / "10" / "stat")

    result = run_list(root=root)

    assert [record["pid"] for record in result.data["processes"]] == [10]
    assert result.skipped == 1


def test_directory_named_stat_is_not_regular(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A non-regular ``stat`` is a broken procfs, not a vanished pid."""
    proc = make_proc(tmp_path, monkeypatch)
    (proc / "12" / "stat").mkdir(parents=True)

    error = error_of(lambda: run_list(root=root))

    assert error.code is ErrorCode.E_NOT_REGULAR_FILE
    assert error.reason == "not_regular_file"


def test_missing_procfs_is_unsupported(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing fixed ``/proc`` is a platform condition, not a path refusal."""
    monkeypatch.setattr(metrics, "PROC_ROOT", str(tmp_path / "absent"))

    error = error_of(lambda: run_list(root=root))

    assert error.code is ErrorCode.E_UNSUPPORTED_PLATFORM
    assert error.reason == "procfs_unavailable"


# ---------------------------------------------------------------------------
# Name resolution (T15)
# ---------------------------------------------------------------------------


def test_resolve_names_defaults_to_false_and_makes_no_nss_call(
    root: Path,
    fake_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default path imports NSS but never queries it."""
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: pytest.fail("NSS lookup on the default path"))
    monkeypatch.setattr(grp, "getgrgid", lambda _gid: pytest.fail("NSS lookup on the default path"))

    records = run_list(root=root).data["processes"]

    assert all(record["user"] is None and record["group"] is None for record in records)


def test_resolve_names_true_uses_pwd_and_grp(
    root: Path,
    fake_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With ``resolve_names`` true the names come from the pid directory's owner."""
    monkeypatch.setattr(pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_name="tester"))
    monkeypatch.setattr(grp, "getgrgid", lambda _gid: SimpleNamespace(gr_name="testers"))

    records = run_list({"resolve_names": True}, root=root).data["processes"]

    assert {record["user"] for record in records} == {"tester"}
    assert {record["group"] for record in records} == {"testers"}


@pytest.mark.parametrize(
    ("user_error", "group_error"),
    [
        (KeyError("no such user"), KeyError("no such group")),
        (OSError(errno.EIO, "nss failure"), OSError(errno.EIO, "nss failure")),
    ],
)
def test_unresolvable_owner_is_null_not_fatal(
    root: Path,
    fake_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
    user_error: Exception,
    group_error: Exception,
) -> None:
    """NSS cannot turn a complete numeric snapshot into a failed call."""

    def failing_user(_uid: int) -> Any:
        raise user_error

    def failing_group(_gid: int) -> Any:
        raise group_error

    monkeypatch.setattr(pwd, "getpwuid", failing_user)
    monkeypatch.setattr(grp, "getgrgid", failing_group)

    records = run_list({"resolve_names": True}, root=root).data["processes"]

    assert len(records) == 3
    assert all(record["user"] is None and record["group"] is None for record in records)


# ---------------------------------------------------------------------------
# Ordering, limit, truncation and the fields subset
# ---------------------------------------------------------------------------


@pytest.fixture()
def sortable_proc(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """Five processes with distinct and tied cpu/mem values."""
    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 10, comm="ten", utime=10, stime=0, rss_pages=50)
    write_process(proc, 20, comm="twenty", utime=20, stime=0, rss_pages=10)
    write_process(proc, 30, comm="thirty", utime=30, stime=0, rss_pages=40)
    write_process(proc, 40, comm="forty", utime=40, stime=0, rss_pages=20)
    write_process(proc, 50, comm="fifty", utime=40, stime=0, rss_pages=30)
    return proc


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ({"sort": "pid", "order": "asc"}, [10, 20, 30, 40, 50]),
        ({"sort": "pid", "order": "desc"}, [50, 40, 30, 20, 10]),
        ({"sort": "cpu", "order": "asc"}, [10, 20, 30, 40, 50]),
        # 40 and 50 tie on cpu; the pid tiebreak follows the requested direction.
        ({"sort": "cpu", "order": "desc"}, [50, 40, 30, 20, 10]),
        ({"sort": "mem", "order": "asc"}, [20, 40, 50, 30, 10]),
        ({"sort": "mem", "order": "desc"}, [10, 30, 50, 40, 20]),
    ],
)
def test_sorting_is_deterministic(
    root: Path,
    sortable_proc: Path,
    arguments: Mapping[str, Any],
    expected: list[int],
) -> None:
    """Both sort keys and both directions, with the pid tiebreak pinned."""
    result = run_list(arguments, root=root)

    assert [record["pid"] for record in result.data["processes"]] == expected


def test_limit_truncates_after_sorting(
    root: Path,
    sortable_proc: Path,
) -> None:
    """The limit keeps the top of the sorted snapshot and reports truncation."""
    result = run_list({"sort": "mem", "order": "desc", "limit": 2}, root=root)

    assert [record["pid"] for record in result.data["processes"]] == [10, 30]
    assert result.data["count"] == 2
    assert result.data["truncated"] is True
    assert result.truncated is True


def test_limit_at_the_process_count_is_not_truncated(
    root: Path,
    sortable_proc: Path,
) -> None:
    """A limit that exactly fits every process is not a partial answer."""
    result = run_list({"limit": 5}, root=root)

    assert result.data["count"] == 5
    assert result.truncated is False


def test_scan_budget_truncates_the_walk(
    root: Path,
    sortable_proc: Path,
) -> None:
    """``max_visited`` bounds the scan; the answer is honestly partial."""
    result = run_list(root=root, limits={"max_visited": 2})

    assert [record["pid"] for record in result.data["processes"]] == [10, 20]
    assert result.data["truncated"] is True
    assert result.skipped == 0


def test_fields_subset_keeps_canonical_order(
    root: Path,
    fake_proc: Path,
) -> None:
    """A closed subset is projected in ``PROCESS_FIELDS`` order, not input order."""
    result = run_list({"fields": ["comm", "pid"]}, root=root)

    assert result.data["count"] == 3
    for record in result.data["processes"]:
        assert list(record) == ["pid", "comm"]
    assert result.data["processes"][0] == {"pid": 2, "comm": "kthreadd"}
    validate_returns(result.data)


def test_fields_may_exclude_the_sort_key(
    root: Path,
    sortable_proc: Path,
) -> None:
    """Sorting happens on the full record, even when ``pid`` is not emitted."""
    result = run_list({"fields": ["comm"], "sort": "mem", "order": "desc"}, root=root)

    assert [record["comm"] for record in result.data["processes"]] == [
        "ten",
        "thirty",
        "fifty",
        "forty",
        "twenty",
    ]


# ---------------------------------------------------------------------------
# Wiring guards: argument types and enums
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ({"sort": "name"}, "argument_not_in_enum"),
        ({"sort": 1}, "argument_not_in_enum"),
        ({"order": "up"}, "argument_not_in_enum"),
        ({"order": None}, None),
        ({"limit": 0}, "argument_out_of_range"),
        ({"limit": 201}, "argument_out_of_range"),
        ({"limit": True}, "argument_out_of_range"),
        ({"limit": "5"}, "argument_out_of_range"),
        ({"resolve_names": "yes"}, "argument_not_a_bool"),
        ({"resolve_names": 1}, "argument_not_a_bool"),
        ({"fields": []}, "invalid_fields"),
        ({"fields": "pid"}, "invalid_fields"),
        ({"fields": ["pid", "nope"]}, "invalid_process_field"),
        ({"fields": [1]}, "invalid_process_field"),
        ({"fields": ["pid", "pid"]}, "duplicate_process_field"),
    ],
)
def test_invalid_arguments_are_refused(
    root: Path,
    fake_proc: Path,
    arguments: Mapping[str, Any],
    reason: str | None,
) -> None:
    """A directly invoked handler enforces the same closed argument surface."""
    if reason is None:
        # ``order: null`` behaves like an absent optional argument.
        assert run_list(arguments, root=root).data["count"] == 3
        return

    error = error_of(lambda: run_list(arguments, root=root))

    assert error.code is ErrorCode.E_INVALID_ARGUMENT
    assert error.reason == reason


# ---------------------------------------------------------------------------
# Budgets: deadline, input cap, output cap
# ---------------------------------------------------------------------------


def test_expired_deadline_stops_before_scanning(
    root: Path,
    fake_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The cooperative deadline is checked before ``scandir``."""
    monkeypatch.setattr(
        os, "scandir", lambda *_args, **_kwargs: pytest.fail("deadline checked after scandir")
    )

    error = error_of(lambda: run_list(root=root, deadline=Deadline(0)))

    assert error.code is ErrorCode.E_DEADLINE_EXCEEDED


def test_input_at_the_cap_is_read_completely(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``stat`` file exactly at ``max_input_bytes`` parses normally."""
    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 13, comm="capped", utime=10, stime=10)
    size = len((proc / "13" / "stat").read_bytes())

    record = run_list(root=root, limits={"max_input_bytes": size}).data["processes"][0]

    assert record["pid"] == 13
    assert record["comm"] == "capped"
    assert record["cpu_seconds"] == round(20 / CLK_TCK, 2)


def test_input_over_the_cap_is_too_large(
    root: Path,
    fake_proc: Path,
) -> None:
    """A truncated ``stat`` document cannot be parsed honestly."""
    error = error_of(lambda: run_list(root=root, limits={"max_input_bytes": 8}))

    assert error.code is ErrorCode.E_TOO_LARGE
    assert error.reason == "input_cap_exceeded"


def test_output_payload_over_the_cap_is_too_large(
    root: Path,
    fake_proc: Path,
) -> None:
    """The whole snapshot honours ``max_output_bytes``."""
    error = error_of(lambda: run_list(root=root, limits={"max_output_bytes": 5}))

    assert error.code is ErrorCode.E_TOO_LARGE
    assert error.reason == "output_cap_exceeded"


# ---------------------------------------------------------------------------
# Malformed stat documents
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_stat", "reason"),
    [
        ("no parentheses at all\n", "invalid_process_stat"),
        ("14 (unterminated\n", "invalid_process_stat"),
        (make_stat_line(14, ""), "invalid_process_stat"),
        (make_stat_line(15, "shifted"), "process_stat_pid_mismatch"),
        (make_stat_line(14, "short").split(")")[0] + ")\n", "truncated_process_stat"),
        (make_custom_stat(14, "bad", index=11, value="x"), "invalid_process_stat"),
        (make_custom_stat(14, "multi", index=0, value="SS"), "invalid_process_stat"),
    ],
)
def test_malformed_stat_is_a_parse_failure(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    raw_stat: str,
    reason: str,
) -> None:
    """A shifted or truncated stat line is never turned into a plausible record."""
    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 14, raw_stat=raw_stat)

    error = error_of(lambda: run_list(root=root))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == reason


def test_empty_comm_is_refused(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``()`` is an incomplete document, not a process named ``""``."""
    proc = make_proc(tmp_path, monkeypatch)
    write_process(proc, 16, raw_stat=make_stat_line(16, ""))

    error = error_of(lambda: run_list(root=root))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "invalid_process_stat"


# ---------------------------------------------------------------------------
# Executor wiring
# ---------------------------------------------------------------------------


def test_catalog_declares_the_plan_parameters(root: Path) -> None:
    """The catalog exposes exactly the five plan parameters, all optional."""
    tool = build_catalog(root).tool("list_processes")

    assert tool is not None
    assert "required" not in tool.parameters
    properties = tool.parameters["properties"]
    assert set(properties) == {"sort", "order", "limit", "fields", "resolve_names"}
    assert properties["limit"]["maximum"] == MAX_PROCESS_LIMIT
    assert properties["resolve_names"]["default"] is False


def test_executor_dispatches_the_snapshot(
    root: Path,
    fake_proc: Path,
) -> None:
    """The real executor reaches the handler and returns the declared shape."""
    envelope = build_executor(root).dispatch(
        "list_processes",
        {"sort": "cpu", "order": "desc", "fields": ["pid", "comm"]},
    )

    assert envelope.ok is True
    assert envelope.data is not None
    assert envelope.meta.truncated is False
    assert envelope.meta.skipped == 0
    assert [record["pid"] for record in envelope.data["processes"]] == [300, 100, 2]
    validate_returns(envelope.data)


def test_executor_applies_catalog_defaults(
    root: Path,
    fake_proc: Path,
) -> None:
    """Defaults come from the catalog: pid order, all fields, no NSS."""
    envelope = build_executor(root).dispatch("list_processes", {})

    assert envelope.ok is True
    assert envelope.data is not None
    assert envelope.meta.skipped == 0
    assert [record["pid"] for record in envelope.data["processes"]] == [2, 100, 300]
    assert all("user" in record for record in envelope.data["processes"])


@pytest.mark.parametrize(
    "arguments",
    [
        {"path": "/proc"},
        {"sort": "name"},
        {"order": "sideways"},
        {"limit": 0},
        {"limit": 201},
        {"resolve_names": "true"},
        {"fields": []},
        {"fields": ["pid", "nope"]},
    ],
)
def test_executor_rejects_invalid_arguments(
    root: Path,
    fake_proc: Path,
    arguments: Mapping[str, Any],
) -> None:
    """Structural and semantic rejections share the plan's single argument code."""
    envelope = build_executor(root).dispatch("list_processes", dict(arguments))

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT


def test_executor_surfaces_a_missing_procfs(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A platform failure travels through the closed envelope, not a traceback."""
    monkeypatch.setattr(metrics, "PROC_ROOT", str(tmp_path / "absent"))
    envelope = build_executor(root).dispatch("list_processes", {})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_UNSUPPORTED_PLATFORM


# ---------------------------------------------------------------------------
# Live smoke
# ---------------------------------------------------------------------------


@pytest.mark.slow
def test_live_procfs_smoke(root: Path) -> None:
    """One live scan keeps the parser honest against the host's real procfs."""
    result = run_list({"limit": 5}, root=root)

    records = result.data["processes"]
    assert 1 <= len(records) <= 5
    assert result.data["count"] == len(records)
    for record in records:
        assert isinstance(record["pid"], int) and record["pid"] > 0
        assert record["comm"] != ""
        assert len(record["state"]) == 1
        assert record["rss_bytes"] >= 0
        assert record["cpu_seconds"] >= 0.0
        assert record["user"] is None and record["group"] is None
    validate_returns(result.data)
