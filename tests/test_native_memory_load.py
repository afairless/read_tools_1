"""Unit tests for the ``memory_usage`` and ``load_average`` handlers (row 21).

Contracts pinned here:

* ``memory_usage`` parses the seven named ``/proc/meminfo`` fields in process
  (never ``free``), converts the kernel's kibibytes with 1024, and derives
  ``used`` as ``total - available`` and swap used as ``swap_total - swap_free``;
* percentages are computed by us, one decimal, bounded, and identically zero
  for a zero total rather than a division error;
* a missing, duplicate, non-numeric, wrong-unit or internally inconsistent
  meminfo document is ``E_PARSE_FAILED`` — never a plausible-looking number;
* ``load_average`` reads ``os.getloadavg`` plus the uptime from ``/proc/uptime``
  and the boot epoch ``btime`` from ``/proc/stat``; no ``uptime`` binary is
  spawned;
* both handlers read procfs through one fixed, caller-independent helper that
  refuses a symlink, a non-regular file, a missing procfs, an over-cap file and
  an expired deadline, and maps those cases to the plan's closed error codes;
* the recorded fixtures under ``tests/fixtures/files/proc/`` drive every parser
  branch, while one slow live smoke test keeps the real procfs honest;
* the module exports all three metrics handlers through a single ``HANDLERS``
  mapping, and each tool works through the real catalog, executor and declared
  ``returns`` schema.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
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
    DISK_USAGE_HANDLER_ID,
    HANDLERS,
    KIB_BYTES,
    LIST_PROCESSES_HANDLER_ID,
    LOAD_AVERAGE_HANDLER_ID,
    MEMORY_USAGE_HANDLER_ID,
    PROC_ROOT,
    load_average,
    memory_usage,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry

TEST_DIR = Path(__file__).resolve().parent
PROC_DIR = TEST_DIR / "fixtures" / "files" / "proc"
CATALOG_FIXTURE = TEST_DIR / "fixtures" / "catalog" / "valid_minimal.json"

MEMINFO_TEXT = (PROC_DIR / "meminfo.golden").read_text(encoding="utf-8")
UPTIME_TEXT = (PROC_DIR / "uptime.golden").read_text(encoding="utf-8")
STAT_TEXT = (PROC_DIR / "stat.golden").read_text(encoding="utf-8")

#: Deterministic load averages used unless a test deliberately patches a fault.
LOAD_AVERAGES: tuple[float, float, float] = (0.5, 0.25, 0.125)

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": DEFAULT_MAX_OUTPUT_BYTES,
    "max_input_bytes": DEFAULT_MAX_INPUT_BYTES,
    "max_lines": 2000,
    "max_entries": 1000,
    "max_visited": 50000,
    "max_depth": 8,
    "max_matches": 500,
    "deadline_seconds": 5,
}

#: The catalog entries the two tools are dispatched through. Defining them here
#: (rather than in the shipped catalog, which row 26 owns) lets the integration
#: tests use the real schema and executor without depending on a later row.
MEMORY_USAGE_TOOL: dict[str, Any] = {
    "name": "memory_usage",
    "title": "Memory usage",
    "category": "system",
    "read_only": True,
    "description": "Reports memory and swap totals from /proc/meminfo in bytes.",
    "exec": {"kind": "native", "handler": "system.memory_usage"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "properties": {},
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "total_bytes",
            "used_bytes",
            "available_bytes",
            "free_bytes",
            "used_percent",
            "available_percent",
            "free_percent",
            "swap_total_bytes",
            "swap_used_bytes",
            "swap_free_bytes",
            "swap_used_percent",
            "cached_bytes",
            "buffers_bytes",
        ],
        "properties": {
            "total_bytes": {"type": "integer", "minimum": 0},
            "used_bytes": {"type": "integer", "minimum": 0},
            "available_bytes": {"type": "integer", "minimum": 0},
            "free_bytes": {"type": "integer", "minimum": 0},
            "used_percent": {"type": "number", "minimum": 0, "maximum": 100},
            "available_percent": {"type": "number", "minimum": 0, "maximum": 100},
            "free_percent": {"type": "number", "minimum": 0, "maximum": 100},
            "swap_total_bytes": {"type": "integer", "minimum": 0},
            "swap_used_bytes": {"type": "integer", "minimum": 0},
            "swap_free_bytes": {"type": "integer", "minimum": 0},
            "swap_used_percent": {"type": "number", "minimum": 0, "maximum": 100},
            "cached_bytes": {"type": "integer", "minimum": 0},
            "buffers_bytes": {"type": "integer", "minimum": 0},
        },
    },
    "limits": {"max_output_bytes": 262144},
}

LOAD_AVERAGE_TOOL: dict[str, Any] = {
    "name": "load_average",
    "title": "Load average",
    "category": "system",
    "read_only": True,
    "description": "Reports load averages, uptime and boot time without spawning uptime.",
    "exec": {"kind": "native", "handler": "system.load_average"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "properties": {},
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": ["load1", "load5", "load15", "uptime_seconds", "btime"],
        "properties": {
            "load1": {"type": "number", "minimum": 0},
            "load5": {"type": "number", "minimum": 0},
            "load15": {"type": "number", "minimum": 0},
            "uptime_seconds": {"type": "number", "minimum": 0},
            "btime": {"type": "integer", "minimum": 0},
        },
    },
    "limits": {"max_output_bytes": 262144},
}

MEMORY_DATA_KEYS = frozenset(MEMORY_USAGE_TOOL["returns"]["properties"])
LOAD_DATA_KEYS = frozenset(LOAD_AVERAGE_TOOL["returns"]["properties"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_policy(root: Path, *, denied_paths: tuple[str, ...] = ()) -> Policy:
    """Return a policy rooted at ``root`` with the given deny globs."""
    return Policy(
        allowed_roots=(str(root),),
        denied_paths=denied_paths,
        cwd=str(root),
    )


def build_context(
    tool: str,
    handler_id: str,
    *,
    policy: Policy,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    return DispatchContext(
        tool=tool,
        arguments={},
        limits=effective,
        policy=policy,
        handler_id=handler_id,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def run_memory(
    root: Path,
    *,
    policy: Policy | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> HandlerResult:
    """Invoke ``memory_usage`` directly and assert it returns a result."""
    result = memory_usage(
        build_context(
            "memory_usage",
            MEMORY_USAGE_HANDLER_ID,
            policy=policy if policy is not None else make_policy(root),
            limits=limits,
            deadline=deadline,
        )
    )
    assert isinstance(result, HandlerResult)
    return result


def run_load(
    root: Path,
    *,
    monkeypatch: pytest.MonkeyPatch,
    averages: tuple[float, ...] = LOAD_AVERAGES,
    policy: Policy | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> HandlerResult:
    """Invoke ``load_average`` with a deterministic ``os.getloadavg``."""
    monkeypatch.setattr(os, "getloadavg", lambda: averages)
    result = load_average(
        build_context(
            "load_average",
            LOAD_AVERAGE_HANDLER_ID,
            policy=policy if policy is not None else make_policy(root),
            limits=limits,
            deadline=deadline,
        )
    )
    assert isinstance(result, HandlerResult)
    return result


def error_of(call: Any) -> ExecutionError:
    """Call ``call`` and return the ``ExecutionError`` it raises."""
    with pytest.raises(ExecutionError) as caught:
        call()
    return caught.value


def encoded_size(data: Mapping[str, object]) -> int:
    """Return the wire size of a payload, matching the handler's encoder."""
    return len(json.dumps(dict(data), ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def write_proc(
    directory: Path,
    *,
    meminfo: str | None = None,
    uptime: str | None = None,
    stat: str | None = None,
) -> Path:
    """Create a fake procfs directory containing the non-``None`` files."""
    directory.mkdir(parents=True, exist_ok=True)
    contents = {"meminfo": meminfo, "uptime": uptime, "stat": stat}
    for name, text in contents.items():
        if text is not None:
            (directory / name).write_text(text, encoding="utf-8")
    return directory


def validate_returns(tool: Mapping[str, Any], data: Mapping[str, object]) -> None:
    """Check a payload against the tool's declared ``returns`` schema."""
    schema = tool["returns"]
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(data)


def build_catalog(root: Path) -> Catalog:
    """Build a two-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = []
    document["tools"] = [
        json.loads(json.dumps(MEMORY_USAGE_TOOL)),
        json.loads(json.dumps(LOAD_AVERAGE_TOOL)),
    ]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=2)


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
    sandbox = tmp_path / "metrics"
    sandbox.mkdir()
    return sandbox


@pytest.fixture()
def recorded_proc(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Point the fixed procfs root at copies of the recorded fixtures.

    The committed files carry a ``.golden`` suffix so they are never confused
    with live procfs content; the handler reads the kernel's exact names.
    """
    proc = tmp_path / "recorded_proc"
    proc.mkdir()
    for name in ("meminfo", "uptime", "stat"):
        (proc / name).write_text(
            (PROC_DIR / f"{name}.golden").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))
    return proc


# ---------------------------------------------------------------------------
# Module contract
# ---------------------------------------------------------------------------


def test_handler_ids_and_mapping_are_the_catalog_contract() -> None:
    """The logical ids are dotted and the module maps every metrics tool."""
    assert MEMORY_USAGE_HANDLER_ID == "system.memory_usage"
    assert LOAD_AVERAGE_HANDLER_ID == "system.load_average"
    assert set(HANDLERS) == {
        DISK_USAGE_HANDLER_ID,
        MEMORY_USAGE_HANDLER_ID,
        LOAD_AVERAGE_HANDLER_ID,
        LIST_PROCESSES_HANDLER_ID,
    }
    assert HANDLERS[MEMORY_USAGE_HANDLER_ID] is memory_usage
    assert HANDLERS[LOAD_AVERAGE_HANDLER_ID] is load_average


def test_payloads_match_the_declared_returns(
    root: Path,
    recorded_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Strict-returns mode validates both handlers against these schemas."""
    memory = run_memory(root)
    load = run_load(root, monkeypatch=monkeypatch)

    assert set(memory.data) == MEMORY_DATA_KEYS
    assert set(load.data) == LOAD_DATA_KEYS
    validate_returns(MEMORY_USAGE_TOOL, memory.data)
    validate_returns(LOAD_AVERAGE_TOOL, load.data)


# ---------------------------------------------------------------------------
# memory_usage: recorded fixture and derivation
# ---------------------------------------------------------------------------


def test_recorded_meminfo_is_converted_to_bytes_and_percentages(
    root: Path,
    recorded_proc: Path,
) -> None:
    """Every named field is parsed once and converted with 1024 bytes per kB."""
    result = run_memory(root)

    data = result.data
    assert data == {
        "total_bytes": 16384000 * KIB_BYTES,
        "used_bytes": (16384000 - 12288000) * KIB_BYTES,
        "available_bytes": 12288000 * KIB_BYTES,
        "free_bytes": 8192000 * KIB_BYTES,
        "used_percent": 25.0,
        "available_percent": 75.0,
        "free_percent": 50.0,
        "swap_total_bytes": 4096000 * KIB_BYTES,
        "swap_used_bytes": 0,
        "swap_free_bytes": 4096000 * KIB_BYTES,
        "swap_used_percent": 0.0,
        "cached_bytes": 4096000 * KIB_BYTES,
        "buffers_bytes": 512000 * KIB_BYTES,
    }
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)
    assert result.bytes_out == encoded_size(result.data)


def test_used_is_total_minus_available_not_total_minus_free(
    root: Path,
    recorded_proc: Path,
) -> None:
    """Reclaimable cache makes available the honest complement of used."""
    data = run_memory(root).data

    assert data["used_bytes"] == data["total_bytes"] - data["available_bytes"]
    assert data["used_bytes"] != data["total_bytes"] - data["free_bytes"]
    assert data["available_bytes"] > data["free_bytes"]


def test_percentages_round_to_one_decimal(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A repeating percentage is rounded, not truncated or left as a long float."""
    proc = write_proc(
        tmp_path / "proc",
        meminfo=(
            "MemTotal: 3 kB\n"
            "MemAvailable: 1 kB\n"
            "MemFree: 1 kB\n"
            "SwapTotal: 3 kB\n"
            "SwapFree: 1 kB\n"
            "Cached: 1 kB\n"
            "Buffers: 1 kB\n"
        ),
    )
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    data = run_memory(root).data

    assert data["used_bytes"] == 2 * KIB_BYTES
    assert data["used_percent"] == 66.7
    assert data["available_percent"] == 33.3
    assert data["free_percent"] == 33.3
    assert data["swap_used_percent"] == 66.7


def test_zero_total_reports_zero_percentages(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A zero total cannot divide by zero; every percentage is zero."""
    proc = write_proc(
        tmp_path / "proc",
        meminfo=(
            "MemTotal: 0 kB\n"
            "MemAvailable: 0 kB\n"
            "MemFree: 0 kB\n"
            "SwapTotal: 0 kB\n"
            "SwapFree: 0 kB\n"
            "Cached: 0 kB\n"
            "Buffers: 0 kB\n"
        ),
    )
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    data = run_memory(root).data

    assert data["total_bytes"] == 0
    assert data["swap_used_percent"] == 0.0
    assert data["used_percent"] == data["available_percent"] == data["free_percent"] == 0.0


def test_units_other_than_kb_are_refused(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A megabyte-valued meminfo cannot be silently read as kibibytes."""
    proc = write_proc(
        tmp_path / "proc",
        meminfo=MEMINFO_TEXT.replace("MemTotal:       16384000 kB", "MemTotal: 16 MB"),
    )
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    error = error_of(lambda: run_memory(root))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "unexpected_meminfo_unit"
    assert error.detail == "MemTotal"


def test_a_missing_unit_is_accepted_as_kibibytes(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The unit token is conventional; its absence still means the same kB value."""
    proc = write_proc(
        tmp_path / "proc",
        meminfo=MEMINFO_TEXT.replace("MemTotal:       16384000 kB", "MemTotal: 16384000"),
    )
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    assert run_memory(root).data["total_bytes"] == 16384000 * KIB_BYTES


def test_unrelated_and_malformed_lines_are_ignored(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the seven named fields matter; other meminfo families are skipped."""
    proc = write_proc(
        tmp_path / "proc",
        meminfo=("Not a field\n\nHugePages_Total: 0\nDirectMap4k: 1234 kB\n" + MEMINFO_TEXT),
    )
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    assert run_memory(root).data["total_bytes"] == 16384000 * KIB_BYTES


@pytest.mark.parametrize(
    ("replacement", "reason", "detail"),
    [
        ("MemTotal:\n", "invalid_meminfo_value", "MemTotal"),
        ("MemTotal: many kB\n", "invalid_meminfo_value", "MemTotal"),
        ("MemTotal: -1 kB\n", "invalid_meminfo_value", "MemTotal"),
        ("MemTotal: 1 kB\nMemTotal: 2 kB\n", "duplicate_meminfo_field", "MemTotal"),
    ],
)
def test_malformed_meminfo_field_is_a_parse_failure(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    replacement: str,
    reason: str,
    detail: str,
) -> None:
    """A bad named field fails closed with the field's name, never a zero."""
    meminfo = "\n".join(
        line for line in MEMINFO_TEXT.splitlines() if not line.startswith("MemTotal:")
    )
    proc = write_proc(tmp_path / "proc", meminfo=replacement + meminfo + "\n")
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    error = error_of(lambda: run_memory(root))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == reason
    assert error.detail == detail


def test_missing_meminfo_field_is_a_parse_failure(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An incomplete document cannot report free memory it never measured."""
    meminfo = "\n".join(
        line for line in MEMINFO_TEXT.splitlines() if not line.startswith("Buffers:")
    )
    proc = write_proc(tmp_path / "proc", meminfo=meminfo + "\n")
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    error = error_of(lambda: run_memory(root))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "missing_meminfo_field"
    assert error.details == {"missing": ["Buffers"]}


@pytest.mark.parametrize(
    ("field", "override"),
    [
        ("MemAvailable", "MemAvailable: 99999999 kB"),
        ("MemFree", "MemFree: 99999999 kB"),
        ("SwapFree", "SwapFree: 99999999 kB"),
    ],
)
def test_inconsistent_meminfo_is_a_parse_failure(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    override: str,
) -> None:
    """A component larger than its total is impossible; do not report it."""
    lines = [line for line in MEMINFO_TEXT.splitlines() if line.split(":", 1)[0] != field]
    proc = write_proc(tmp_path / "proc", meminfo="\n".join([*lines, override]) + "\n")
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    error = error_of(lambda: run_memory(root))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "inconsistent_meminfo"


# ---------------------------------------------------------------------------
# load_average: recorded fixtures and derivation
# ---------------------------------------------------------------------------


def test_recorded_uptime_and_btime_are_returned(
    root: Path,
    recorded_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Load averages come from the syscall, uptime and btime from procfs."""
    result = run_load(root, monkeypatch=monkeypatch)

    assert result.data == {
        "load1": 0.5,
        "load5": 0.25,
        "load15": 0.125,
        "uptime_seconds": 12345.67,
        "btime": 1723456789,
    }
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)
    assert result.bytes_out == encoded_size(result.data)


def test_uptime_ignores_the_idle_field(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the first ``/proc/uptime`` value is uptime; the second is idle time."""
    proc = write_proc(tmp_path / "proc", uptime="42.5 999.0\n", stat=STAT_TEXT)
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    assert run_load(root, monkeypatch=monkeypatch).data["uptime_seconds"] == 42.5


def test_btime_is_the_first_matching_stat_line(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stat document with unrelated lines still finds its boot epoch."""
    proc = write_proc(
        tmp_path / "proc",
        uptime=UPTIME_TEXT,
        stat="cpu 1 2 3 4\nbtime 1700000000\nbtime 1\n",
    )
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    assert run_load(root, monkeypatch=monkeypatch).data["btime"] == 1700000000


@pytest.mark.parametrize("uptime", ["", "\n", "abc 12\n", "-1.5 2\n", "nan 2\n", "inf 2\n"])
def test_invalid_uptime_is_a_parse_failure(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    uptime: str,
) -> None:
    """Only finite, non-negative seconds count as uptime."""
    proc = write_proc(tmp_path / "proc", uptime=uptime, stat=STAT_TEXT)
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    error = error_of(lambda: run_load(root, monkeypatch=monkeypatch))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == "invalid_uptime"


@pytest.mark.parametrize(
    ("stat", "reason"),
    [
        ("cpu 1 2 3 4\n", "missing_btime"),
        ("btime\n", "missing_btime"),
        ("btime -1\n", "invalid_btime"),
        ("btime abc\n", "invalid_btime"),
        ("btime 1_000\n", "invalid_btime"),
    ],
)
def test_invalid_btime_is_a_parse_failure(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stat: str,
    reason: str,
) -> None:
    """A missing or non-numeric boot epoch is not silently zero."""
    proc = write_proc(tmp_path / "proc", uptime=UPTIME_TEXT, stat=stat)
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    error = error_of(lambda: run_load(root, monkeypatch=monkeypatch))

    assert error.code is ErrorCode.E_PARSE_FAILED
    assert error.reason == reason


def test_missing_load_average_is_unsupported(
    root: Path,
    recorded_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A platform without ``getloadavg`` reports the platform, not a traceback."""

    def unavailable() -> tuple[float, float, float]:
        raise OSError("load average unavailable")

    monkeypatch.setattr(os, "getloadavg", unavailable)

    error = error_of(
        lambda: load_average(
            build_context(
                "load_average",
                LOAD_AVERAGE_HANDLER_ID,
                policy=make_policy(root),
            )
        )
    )

    assert error.code is ErrorCode.E_UNSUPPORTED_PLATFORM
    assert error.reason == "load_average_unavailable"


@pytest.mark.parametrize(
    "averages",
    [
        (float("nan"), 0.0, 0.0),
        (-1.0, 0.0, 0.0),
        (0.0, float("inf"), 0.0),
        (0.0, 0.0),
    ],
)
def test_implausible_load_average_is_unsupported(
    root: Path,
    recorded_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
    averages: tuple[float, ...],
) -> None:
    """NaN, negative, infinite or short tuples are not wire-representable."""
    error = error_of(lambda: run_load(root, monkeypatch=monkeypatch, averages=averages))

    assert error.code is ErrorCode.E_UNSUPPORTED_PLATFORM
    assert error.reason == "load_average_unavailable"


# ---------------------------------------------------------------------------
# Procfs reading: fixed paths, symlinks, caps and deadlines
# ---------------------------------------------------------------------------


def test_missing_procfs_is_unsupported(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing fixed /proc file is a platform condition, not a path refusal."""
    monkeypatch.setattr(metrics, "PROC_ROOT", str(tmp_path / "absent"))

    error = error_of(lambda: run_memory(root))

    assert error.code is ErrorCode.E_UNSUPPORTED_PLATFORM
    assert error.reason == "procfs_unavailable"
    assert error.detail == "meminfo"


def test_symlinked_procfs_entry_is_refused(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``O_NOFOLLOW`` closes the door on a procfs entry replaced by a symlink."""
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "meminfo").symlink_to(PROC_DIR / "meminfo.golden")
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    error = error_of(lambda: run_memory(root))

    assert error.code is ErrorCode.E_PATH_REFUSED
    assert error.reason == "symlink_component"


def test_non_regular_procfs_entry_is_refused(
    root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A directory where the kernel file belongs is not read as content."""
    proc = tmp_path / "proc"
    (proc / "meminfo").mkdir(parents=True)
    monkeypatch.setattr(metrics, "PROC_ROOT", str(proc))

    error = error_of(lambda: run_memory(root))

    assert error.code is ErrorCode.E_NOT_REGULAR_FILE
    assert error.reason == "not_regular_file"


def test_input_at_the_cap_is_read_completely(
    root: Path,
    recorded_proc: Path,
) -> None:
    """A file exactly at ``max_input_bytes`` is complete, not truncated."""
    cap = len(MEMINFO_TEXT.encode("utf-8"))

    data = run_memory(root, limits={"max_input_bytes": cap}).data

    assert data["total_bytes"] == 16384000 * KIB_BYTES


def test_input_over_the_cap_is_too_large(
    root: Path,
    recorded_proc: Path,
) -> None:
    """A procfs document over the cap cannot be parsed honestly."""
    error = error_of(lambda: run_memory(root, limits={"max_input_bytes": 8}))

    assert error.code is ErrorCode.E_TOO_LARGE
    assert error.reason == "input_cap_exceeded"


def test_default_proc_root_is_the_kernel_path() -> None:
    """The module default is ``/proc``; tests are what replace it."""
    assert PROC_ROOT == "/proc"


@pytest.mark.parametrize("handler", ["memory_usage", "load_average"])
def test_expired_deadline_stops_before_reading(
    root: Path,
    recorded_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
    handler: str,
) -> None:
    """The cooperative deadline is checked before any procfs read or syscall."""
    monkeypatch.setattr(
        os,
        "open",
        lambda *_args, **_kwargs: pytest.fail("deadline checked after open"),
    )
    monkeypatch.setattr(
        os,
        "getloadavg",
        lambda: pytest.fail("deadline checked after getloadavg"),
    )

    call = run_memory if handler == "memory_usage" else run_load
    kwargs: dict[str, Any] = {"deadline": Deadline(0)}
    if handler == "load_average":
        kwargs["monkeypatch"] = monkeypatch
    error = error_of(lambda: call(root, **kwargs))

    assert error.code is ErrorCode.E_DEADLINE_EXCEEDED


@pytest.mark.parametrize(
    ("tool", "runner"),
    [
        ("memory_usage", "memory"),
        ("load_average", "load"),
    ],
)
def test_output_payload_over_the_cap_is_too_large(
    root: Path,
    recorded_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    runner: str,
) -> None:
    """Both payloads honour ``max_output_bytes`` instead of flooding the caller."""

    def call() -> HandlerResult:
        if runner == "memory":
            return run_memory(root, limits={"max_output_bytes": 5})
        return run_load(root, monkeypatch=monkeypatch, limits={"max_output_bytes": 5})

    error = error_of(call)

    assert error.code is ErrorCode.E_TOO_LARGE
    assert error.reason == "output_cap_exceeded"


# ---------------------------------------------------------------------------
# Executor wiring
# ---------------------------------------------------------------------------


def test_catalog_declares_no_parameters(root: Path) -> None:
    """Both tools take no input, so there is no argument surface at all."""
    catalog = build_catalog(root)

    for name in ("memory_usage", "load_average"):
        tool = catalog.tool(name)
        assert tool is not None
        assert tool.parameters["properties"] == {}


def test_executor_dispatches_memory_usage(
    root: Path,
    recorded_proc: Path,
) -> None:
    """The real executor reaches the handler and returns the declared shape."""
    executor = build_executor(root)

    envelope = executor.dispatch("memory_usage", {})

    assert envelope.ok is True
    assert envelope.data is not None
    assert set(envelope.data) == MEMORY_DATA_KEYS
    assert envelope.data["total_bytes"] == 16384000 * KIB_BYTES
    validate_returns(MEMORY_USAGE_TOOL, envelope.data)


def test_executor_dispatches_load_average(
    root: Path,
    recorded_proc: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real executor reaches the handler and returns the declared shape."""
    monkeypatch.setattr(os, "getloadavg", lambda: LOAD_AVERAGES)
    executor = build_executor(root)

    envelope = executor.dispatch("load_average", {})

    assert envelope.ok is True
    assert envelope.data is not None
    assert set(envelope.data) == LOAD_DATA_KEYS
    assert envelope.data["btime"] == 1723456789
    validate_returns(LOAD_AVERAGE_TOOL, envelope.data)


@pytest.mark.parametrize("name", ["memory_usage", "load_average"])
def test_executor_rejects_any_argument(
    root: Path,
    recorded_proc: Path,
    name: str,
) -> None:
    """An unknown key is a structural rejection before the handler runs."""
    executor = build_executor(root)

    envelope = executor.dispatch(name, {"path": "/proc/meminfo"})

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
    executor = build_executor(root)

    envelope = executor.dispatch("memory_usage", {})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_UNSUPPORTED_PLATFORM


# ---------------------------------------------------------------------------
# Live smoke
# ---------------------------------------------------------------------------


@pytest.mark.slow
def test_live_procfs_smoke(root: Path) -> None:
    """One live read keeps the parsers honest against the host's real procfs."""
    memory = run_memory(root).data
    assert memory["total_bytes"] > 0
    assert memory["used_bytes"] == memory["total_bytes"] - memory["available_bytes"]
    for key in ("used_percent", "available_percent", "free_percent", "swap_used_percent"):
        assert 0.0 <= memory[key] <= 100.0

    load = load_average(
        build_context(
            "load_average",
            LOAD_AVERAGE_HANDLER_ID,
            policy=make_policy(root),
        )
    ).data
    assert load["load1"] >= 0.0
    assert load["load5"] >= 0.0
    assert load["load15"] >= 0.0
    assert load["uptime_seconds"] >= 0.0
    assert load["btime"] > 0
