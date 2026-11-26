"""Native system-metrics handlers (plan section 6, family 4).

Row 20 implements ``disk_usage``; row 21 adds ``memory_usage`` and
``load_average``; row 22 adds ``list_processes``. All four contribute to
:data:`HANDLERS`.

``disk_usage`` answers "how much space is left here?" with :func:`os.statvfs`
and never spawns ``df`` (plan section 6): a child process would need an
allowlist entry, a fixed argv and a bounded reader for a number the kernel
exposes to a single syscall. The probe path is the requested ``path``, whose
default is ``{cwd}`` — not ``/``, which the v1 prototype used but which is under
no allowed root and was therefore unreachable (finding M30).

Reported quantities are derived from the ``statvfs`` block counts, so they are
integers in bytes and consistent with each other:

* ``total_bytes = f_blocks * f_frsize``
* ``free_bytes = f_bfree * f_frsize`` — free blocks, including the reserve
* ``used_bytes = total_bytes - free_bytes``
* ``available_bytes = f_bavail * f_frsize`` — what an unprivileged process may
  still allocate; never larger than ``free_bytes`` in a consistent snapshot
* the same four values for inodes, from ``f_files``/``f_ffree``/``f_favail``

``f_frsize`` is the fundamental block size the counts are expressed in. A host
that reports ``0`` there (the field exists but the filesystem left it unset) is
read through ``f_bsize`` instead, so a zero cannot turn a real filesystem into a
0-byte answer.

``memory_usage`` answers "how much memory is in use?" by parsing
``/proc/meminfo`` in process — never ``free`` (plan section 6, principle P1).
The handler tracks the same seven fields the plan names (``MemTotal``,
``MemAvailable``, ``MemFree``, ``SwapTotal``, ``SwapFree``, ``Cached``,
``Buffers``), converts the kernel's kibibyte values to bytes with
:data:`KIB_BYTES`, and derives percentages **by us** at the output stage. Used
memory is ``total - available``: ``MemAvailable`` is the kernel's estimate of
what a new workload can claim (reclaimable cache included), so it is the
honest complement of used, while ``MemFree`` is reported separately. Swap used
is ``swap_total - swap_free``. A meminfo document that is missing a named
field, repeats one, carries a non-numeric value or a non-``kB`` unit, or
reports a component larger than its total is ``E_PARSE_FAILED`` rather than a
plausible-looking number.

``load_average`` answers "how busy is the machine?" with
:func:`os.getloadavg` plus the uptime and boot time recorded in
``/proc/uptime`` and ``/proc/stat`` — never ``uptime`` (plan section 6). The
two procfs reads are bounded by ``max_input_bytes`` and the cooperative
deadline, and a missing ``/proc`` is ``E_UNSUPPORTED_PLATFORM`` because the
fixed path is not caller-controlled. ``btime`` is the raw boot epoch in
seconds; no timezone conversion is applied, so the value is reproducible.

``list_processes`` answers "what is running?" by walking ``/proc`` in process —
never ``ps`` (plan section 6). Only numeric directories that are not symlinks
are candidate processes; kernel bookkeeping entries (``self``,
``thread-self``, ``net``, ``mounts``, ``sys`` …) are ignored because they are
not processes and therefore not lost data.

``/proc/<pid>/stat`` is parsed from the **last** ``)``, not the first, so a
``comm`` containing spaces or parentheses cannot shift the field positions
(finding M9): the kernel writes ``pid (comm) state ppid …`` and only the final
``)`` is guaranteed to close the name. A stat line whose leading pid does not
match the directory, whose ``comm`` is empty, or whose numeric fields are
missing or non-numeric is ``E_PARSE_FAILED`` rather than a plausible-looking
record.

A numeric pid that disappears between ``scandir`` and its ``stat`` read, or one
whose directory cannot be read (``hidepid``, ``EACCES``), is counted in
``meta.skipped`` and never aborts the listing (finding M23). The result is a
sortable snapshot: ``cpu`` orders by cumulative CPU seconds
(``utime + stime``, divided by ``SC_CLK_TCK``), ``mem`` by resident set size
(pages times ``SC_PAGE_SIZE``), ``pid`` numerically; ties always break on ``pid``
in the requested direction, so the same procfs state produces the same order.
No instantaneous CPU percentage is fabricated, because that needs two samples
over a time window this single-shot tool does not own.

User and group names are resolved only when ``resolve_names`` is ``true``
(default ``false``), which is the T15 guard against an NSS/LDAP lookup acting
as a covert network call or hang. The numeric owner comes from the pid
directory's own ``lstat``; an unknown id or an NSS failure leaves the name
``null`` instead of failing the call. Residual risk (plan section 7.4): an NSS
lookup can outlive ``deadline_seconds`` because it is not interruptible.

The human-readable strings (``total_human`` and friends) are computed **by us**,
not asked of a binary: binary units, one decimal above 1024 bytes. Formatting is
deterministic and locale-independent, so the same filesystem state always
produces the same payload.

The handler re-validates the path through :meth:`~read_tools.policy.Policy`\
`.validate_path` even though the executor already ran the ``sandboxed-path``
validator. That is a wiring guard, not duplication: a handler reached without
the pipeline must still refuse a symlink component, a denied glob or a path
outside the allowed roots, and it must resolve a relative path against
``{cwd}``. All refusals collapse to ``E_PATH_REFUSED`` with the precise cause
kept auditable.

Residual risk (plan section 7.4): ``statvfs`` is a single syscall and cannot be
interrupted. On a hung NFS/CIFS mount it blocks past ``deadline_seconds``; the
cooperative deadline is checked before the probe and bounds nothing inside it.
"""

from __future__ import annotations

import errno
import grp
import json
import math
import os
import pwd
import stat
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Final

from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.policy import PathRefused
from read_tools.registry import Handler

__all__ = [
    "DEFAULT_MAX_INPUT_BYTES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_PROCESS_LIMIT",
    "DISK_USAGE_HANDLER_ID",
    "HANDLERS",
    "KIB_BYTES",
    "LIST_PROCESSES_HANDLER_ID",
    "LOAD_AVERAGE_HANDLER_ID",
    "MAX_PROCESS_LIMIT",
    "MEMINFO_FIELDS",
    "MEMORY_USAGE_HANDLER_ID",
    "PROCESS_FIELDS",
    "PROC_ROOT",
    "disk_usage",
    "human_bytes",
    "list_processes",
    "load_average",
    "memory_usage",
]

#: Logical handler ids of the catalog's metrics tools (plan section 5.1: a
#: logical identifier, never an import path).
DISK_USAGE_HANDLER_ID: Final = "system.disk_usage"
MEMORY_USAGE_HANDLER_ID: Final = "system.memory_usage"
LOAD_AVERAGE_HANDLER_ID: Final = "system.load_average"
LIST_PROCESSES_HANDLER_ID: Final = "system.list_processes"

#: Fallback used when a context carries no merged ``max_output_bytes`` limit.
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144

#: Fallback used when a context carries no merged ``max_input_bytes`` limit.
DEFAULT_MAX_INPUT_BYTES: Final = 1048576

#: Fallback used when a context carries no merged ``max_visited`` budget.
DEFAULT_MAX_VISITED: Final = 50000

#: Plan section 6: ``list_processes.limit`` is capped at 200; the default
#: returns every process on an ordinary host in one snapshot.
MAX_PROCESS_LIMIT: Final = 200
DEFAULT_PROCESS_LIMIT: Final = 200

#: The closed set of process-record fields (plan section 6: the ``fields``
#: parameter is a closed subset of this tuple). Output keeps this order.
PROCESS_FIELDS: Final[tuple[str, ...]] = (
    "pid",
    "comm",
    "state",
    "ppid",
    "cpu_seconds",
    "rss_bytes",
    "vsize_bytes",
    "threads",
    "user",
    "group",
)

#: Closed sort/order enums, and the record attribute each ``sort`` names.
_PROCESS_SORTS: Final[tuple[str, ...]] = ("cpu", "mem", "pid")
_PROCESS_ORDERS: Final[tuple[str, ...]] = ("asc", "desc")
_SORT_ATTRIBUTES: Final[Mapping[str, str]] = {
    "cpu": "cpu_seconds",
    "mem": "rss_bytes",
    "pid": "pid",
}

#: ``/proc/<pid>/stat`` has 52 fields; fields 3..24 are the ones we need and
#: index 21 (``rss``) is the last. Anything shorter is a truncated document.
_STAT_FIELDS_REQUIRED: Final = 22

#: Fallbacks for a host where ``os.sysconf`` cannot answer. The values are the
#: POSIX defaults Linux uses in practice; they are only reached in a broken
#: libc, where failing the whole listing would be less useful than the jiffies
#: and page units the kernel normally reports.
_FALLBACK_CLK_TCK: Final = 100
_FALLBACK_PAGE_BYTES: Final = 4096

#: Procfs is a fixed, caller-independent source. Tests monkeypatch this to a
#: fixture directory so every parsing branch runs against recorded bytes.
PROC_ROOT: Final = "/proc"

#: ``/proc/meminfo`` reports these in kibibytes; one unit is 1024 bytes.
KIB_BYTES: Final = 1024

#: The closed set of meminfo fields the plan names (section 6, family 4).
MEMINFO_FIELDS: Final[tuple[str, ...]] = (
    "MemTotal",
    "MemAvailable",
    "MemFree",
    "SwapTotal",
    "SwapFree",
    "Cached",
    "Buffers",
)

_MEMINFO_FILE: Final = "meminfo"
_UPTIME_FILE: Final = "uptime"
_STAT_FILE: Final = "stat"
_PROC_CHUNK_BYTES: Final = 65536

#: Binary unit ladder for the human-readable strings. ``B`` is exact; the rest
#: are scaled by 1024 and printed with one decimal.
_UNITS: Final = ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB")


@dataclass(frozen=True, slots=True)
class _ProcessRecord:
    """One parsed ``/proc/<pid>/stat`` record.

    The dataclass keeps the record typed while it is sorted and projected, so
    the ``fields`` subset never turns into stringly-typed dictionary access.
    ``user``/``group`` are ``None`` unless ``resolve_names`` asked for NSS.
    """

    pid: int
    comm: str
    state: str
    ppid: int
    cpu_seconds: float
    rss_bytes: int
    vsize_bytes: int
    threads: int
    user: str | None = None
    group: str | None = None

    def as_mapping(self, fields: frozenset[str]) -> dict[str, object]:
        """Return the requested fields in the canonical :data:`PROCESS_FIELDS` order."""
        return {name: getattr(self, name) for name in PROCESS_FIELDS if name in fields}


def disk_usage(context: DispatchContext) -> HandlerResult:
    """Return byte and inode totals for the filesystem holding ``path``.

    ``path`` is optional at the handler boundary even though the catalog marks
    it required with a default: the executor applies ``{cwd}`` before dispatch,
    and a direct caller that omits the key still gets the plan's default rather
    than a ``statvfs`` on the process's real working directory.

    A ``statvfs`` failure (``ENOENT``, ``EACCES``, ``ENOTDIR`` …) propagates as
    the original :class:`OSError` so the executor can map it through the closed
    errno table; a path the sandbox refuses fails earlier with
    ``E_PATH_REFUSED``. Nothing is written and no child process is created.

    Residual risk (plan section 7.4): the probe is one uninterruptible syscall.
    """
    _check_deadline(context.deadline)
    path = _path_argument(context)
    _check_deadline(context.deadline)

    info = os.statvfs(path)
    block_size = _block_size(info)
    total_bytes = info.f_blocks * block_size
    free_bytes = info.f_bfree * block_size
    used_bytes = total_bytes - free_bytes
    available_bytes = info.f_bavail * block_size

    total_inodes = info.f_files
    free_inodes = info.f_ffree
    used_inodes = total_inodes - free_inodes
    available_inodes = info.f_favail

    data: dict[str, object] = {
        "path": path,
        "total_bytes": total_bytes,
        "used_bytes": used_bytes,
        "free_bytes": free_bytes,
        "available_bytes": available_bytes,
        "total_inodes": total_inodes,
        "used_inodes": used_inodes,
        "free_inodes": free_inodes,
        "available_inodes": available_inodes,
        "total_human": human_bytes(total_bytes),
        "used_human": human_bytes(used_bytes),
        "free_human": human_bytes(free_bytes),
        "available_human": human_bytes(available_bytes),
    }
    return HandlerResult(
        data=data,
        bytes_out=_encoded_size(
            data,
            max_output_bytes=_positive_limit(
                context.limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES
            ),
        ),
    )


def memory_usage(context: DispatchContext) -> HandlerResult:
    """Return memory and swap totals from ``/proc/meminfo`` in bytes.

    The tool takes no parameters (plan section 6, family 4), so the only input
    is the fixed procfs path. Values are converted from the kernel's kibibytes
    with :data:`KIB_BYTES`; percentages are derived here, not asked of a
    binary. Used memory is ``total - available`` and swap used is
    ``swap_total - swap_free``; see the module docstring for why available is
    the complement of used rather than free.

    A malformed or incomplete meminfo document raises ``E_PARSE_FAILED``; a
    missing procfs is ``E_UNSUPPORTED_PLATFORM``. Nothing is written and no
    child process is created.
    """
    _check_deadline(context.deadline)
    values = _parse_meminfo(_read_proc_text(_MEMINFO_FILE, context))
    _check_deadline(context.deadline)

    total_bytes = values["MemTotal"] * KIB_BYTES
    available_bytes = values["MemAvailable"] * KIB_BYTES
    free_bytes = values["MemFree"] * KIB_BYTES
    swap_total_bytes = values["SwapTotal"] * KIB_BYTES
    swap_free_bytes = values["SwapFree"] * KIB_BYTES
    if available_bytes > total_bytes or free_bytes > total_bytes:
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="inconsistent_meminfo")
    if swap_free_bytes > swap_total_bytes:
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="inconsistent_meminfo")
    used_bytes = total_bytes - available_bytes
    swap_used_bytes = swap_total_bytes - swap_free_bytes

    data: dict[str, object] = {
        "total_bytes": total_bytes,
        "used_bytes": used_bytes,
        "available_bytes": available_bytes,
        "free_bytes": free_bytes,
        "used_percent": _percent(used_bytes, total_bytes),
        "available_percent": _percent(available_bytes, total_bytes),
        "free_percent": _percent(free_bytes, total_bytes),
        "swap_total_bytes": swap_total_bytes,
        "swap_used_bytes": swap_used_bytes,
        "swap_free_bytes": swap_free_bytes,
        "swap_used_percent": _percent(swap_used_bytes, swap_total_bytes),
        "cached_bytes": values["Cached"] * KIB_BYTES,
        "buffers_bytes": values["Buffers"] * KIB_BYTES,
    }
    return HandlerResult(
        data=data,
        bytes_out=_encoded_size(
            data,
            max_output_bytes=_positive_limit(
                context.limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES
            ),
        ),
    )


def load_average(context: DispatchContext) -> HandlerResult:
    """Return the three load averages, uptime and boot time.

    ``os.getloadavg`` supplies the 1/5/15-minute averages. Uptime is the first
    field of ``/proc/uptime`` and ``btime`` is the boot epoch from
    ``/proc/stat``. Both procfs files are read through the same bounded helper
    as ``/proc/meminfo``; no binary is spawned and ``/proc`` is never written.

    A host without a usable load average is ``E_UNSUPPORTED_PLATFORM``, and a
    malformed uptime/stat file is ``E_PARSE_FAILED``. The cooperative deadline
    is checked before the syscall and between procfs reads.
    """
    _check_deadline(context.deadline)
    try:
        averages = os.getloadavg()
    except OSError:
        raise ExecutionError(
            ErrorCode.E_UNSUPPORTED_PLATFORM, reason="load_average_unavailable"
        ) from None
    if len(averages) != 3 or any(not math.isfinite(value) or value < 0 for value in averages):
        raise ExecutionError(ErrorCode.E_UNSUPPORTED_PLATFORM, reason="load_average_unavailable")
    _check_deadline(context.deadline)
    uptime_seconds = _parse_uptime(_read_proc_text(_UPTIME_FILE, context))
    _check_deadline(context.deadline)
    btime = _parse_btime(_read_proc_text(_STAT_FILE, context))

    data: dict[str, object] = {
        "load1": float(averages[0]),
        "load5": float(averages[1]),
        "load15": float(averages[2]),
        "uptime_seconds": uptime_seconds,
        "btime": btime,
    }
    return HandlerResult(
        data=data,
        bytes_out=_encoded_size(
            data,
            max_output_bytes=_positive_limit(
                context.limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES
            ),
        ),
    )


def list_processes(context: DispatchContext) -> HandlerResult:
    """Return a sorted snapshot of the processes visible in ``/proc``.

    The tool takes no path: ``/proc`` is a fixed, caller-independent source, so
    a missing procfs is ``E_UNSUPPORTED_PLATFORM``, not a path refusal. Only
    numeric, non-symlink directories are read; a pid that vanishes or becomes
    unreadable is counted in ``meta.skipped`` (finding M23) and never aborts
    the listing.

    ``sort``/``order``/``limit`` and the closed ``fields`` subset are
    re-validated here as a wiring guard, because a handler reached without the
    executor must still refuse a value outside the plan's enums. Ties break on
    ``pid`` in the requested direction, so the payload is reproducible.

    ``resolve_names`` defaults to ``false`` and makes no name-service call; see
    the module docstring for the T15 rationale.
    """
    arguments = context.arguments
    sort_key = _enum_argument(arguments, "sort", "pid", _PROCESS_SORTS)
    order = _enum_argument(arguments, "order", "asc", _PROCESS_ORDERS)
    limit = _bounded_int_argument(
        arguments,
        "limit",
        DEFAULT_PROCESS_LIMIT,
        minimum=1,
        maximum=MAX_PROCESS_LIMIT,
    )
    fields = _fields_argument(arguments)
    resolve_names = _bool_argument(arguments, "resolve_names", False)
    _check_deadline(context.deadline)

    records, skipped, truncated = _scan_processes(context, resolve_names=resolve_names)
    _check_deadline(context.deadline)

    attribute = _SORT_ATTRIBUTES[sort_key]
    records.sort(
        key=lambda record: (getattr(record, attribute), record.pid),
        reverse=order == "desc",
    )
    if len(records) > limit:
        records = records[:limit]
        truncated = True

    selected = [record.as_mapping(fields) for record in records]
    data: dict[str, object] = {
        "processes": selected,
        "count": len(selected),
        "truncated": truncated,
    }
    return HandlerResult(
        data=data,
        truncated=truncated,
        skipped=skipped,
        bytes_out=_encoded_size(
            data,
            max_output_bytes=_positive_limit(
                context.limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES
            ),
        ),
    )


def human_bytes(count: int) -> str:
    """Format a non-negative byte count with binary units.

    ``B`` is printed exactly (``"0 B"``, ``"1023 B"``); larger values are
    scaled by 1024 and printed with one decimal (``"1.0 KiB"``, ``"1.5 GiB"``).
    The result is locale-independent, so a payload is reproducible on any host.
    """
    if isinstance(count, bool) or not isinstance(count, int):
        raise TypeError("human_bytes expects an integer byte count")
    if count < 0:
        raise ValueError("human_bytes expects a non-negative byte count")
    if count < 1024:
        return f"{count} B"
    value = float(count)
    for unit in _UNITS[1:-1]:
        value /= 1024.0
        if value < 1024.0:
            return f"{value:.1f} {unit}"
    value /= 1024.0
    return f"{value:.1f} {_UNITS[-1]}"


# ---------------------------------------------------------------------------
# Procfs reading and parsing
# ---------------------------------------------------------------------------


def _read_proc_text(name: str, context: DispatchContext) -> str:
    """Read one fixed procfs file, bounded and symlink-safe.

    ``O_NOFOLLOW`` refuses a procfs entry replaced by a symlink and
    ``fstat`` refuses a non-regular file before any content is returned. The
    read is chunked, honours ``max_input_bytes`` and checks the cooperative
    deadline between chunks; a file that needs more than the cap is
    ``E_TOO_LARGE`` because a truncated procfs document cannot be parsed
    honestly. A missing ``/proc`` is ``E_UNSUPPORTED_PLATFORM`` since the path
    is not caller-controlled.
    """
    path = os.path.join(PROC_ROOT, name)
    try:
        fd = _open_proc_file(path)
    except FileNotFoundError:
        raise ExecutionError(
            ErrorCode.E_UNSUPPORTED_PLATFORM, reason="procfs_unavailable", detail=name
        ) from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ExecutionError(
                ErrorCode.E_PATH_REFUSED, reason="symlink_component", detail=name
            ) from None
        raise
    try:
        return _read_regular_fd(fd, name, context)
    finally:
        os.close(fd)


def _open_proc_file(path: str) -> int:
    """Open a procfs file read-only, non-blocking and without following a link."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    return os.open(path, flags)


def _read_regular_fd(fd: int, label: str, context: DispatchContext) -> str:
    """Read an open procfs fd within ``max_input_bytes`` and the deadline."""
    max_input_bytes = _positive_limit(context.limits, "max_input_bytes", DEFAULT_MAX_INPUT_BYTES)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise ExecutionError(ErrorCode.E_NOT_REGULAR_FILE, reason="not_regular_file", detail=label)
    chunks: list[bytes] = []
    bytes_read = 0
    while True:
        _check_deadline(context.deadline)
        remaining = max_input_bytes - bytes_read
        if remaining <= 0:
            if os.read(fd, 1):
                raise ExecutionError(
                    ErrorCode.E_TOO_LARGE,
                    reason="input_cap_exceeded",
                    detail=label,
                )
            break
        chunk = os.read(fd, min(_PROC_CHUNK_BYTES, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        bytes_read += len(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _parse_meminfo(text: str) -> dict[str, int]:
    """Parse the seven named ``/proc/meminfo`` fields, in kibibytes.

    Unrelated meminfo fields are ignored; the named ones must appear exactly
    once with a non-negative integer value and, when a unit is present, ``kB``.
    A missing field is a parse failure, not a zero, so an incomplete document
    cannot silently report more free memory than the host has.
    """
    values: dict[str, int] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or ":" not in stripped:
            continue
        key, _, remainder = stripped.partition(":")
        key = key.strip()
        if key not in MEMINFO_FIELDS:
            continue
        tokens = remainder.split()
        if not tokens:
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED, reason="invalid_meminfo_value", detail=key
            )
        if key in values:
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED, reason="duplicate_meminfo_field", detail=key
            )
        amount = _nonnegative_int(tokens[0])
        if amount is None:
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED, reason="invalid_meminfo_value", detail=key
            )
        if len(tokens) > 1 and tokens[1] != "kB":
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED, reason="unexpected_meminfo_unit", detail=key
            )
        values[key] = amount
    missing = [field for field in MEMINFO_FIELDS if field not in values]
    if missing:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="missing_meminfo_field",
            details={"missing": missing},
        )
    return values


def _parse_uptime(text: str) -> float:
    """Return the first field of ``/proc/uptime`` as finite non-negative seconds."""
    tokens = text.split()
    if not tokens:
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="invalid_uptime")
    try:
        value = float(tokens[0])
    except ValueError:
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="invalid_uptime") from None
    if not math.isfinite(value) or value < 0:
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="invalid_uptime")
    return value


def _parse_btime(text: str) -> int:
    """Return the ``btime`` epoch from ``/proc/stat``."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "btime":
            value = _nonnegative_int(parts[1])
            if value is None:
                raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="invalid_btime")
            return value
    raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="missing_btime")


def _scan_processes(
    context: DispatchContext,
    *,
    resolve_names: bool,
) -> tuple[list[_ProcessRecord], int, bool]:
    """Walk ``/proc`` once and return ``(records, skipped, truncated)``.

    Discovery is sorted by entry name so a ``max_visited`` cutoff is
    deterministic. Non-numeric names and symlinked entries are not processes and
    are ignored; a numeric pid whose directory or ``stat`` file disappears, or
    that the kernel refuses to expose, increments ``skipped`` (finding M23).
    ``truncated`` reports that the scan budget, not the caller's ``limit``, ended
    the walk; the caller ORs in its own limit truncation.
    """
    max_visited = _positive_limit(context.limits, "max_visited", DEFAULT_MAX_VISITED)
    records: list[_ProcessRecord] = []
    skipped = 0
    visited = 0
    truncated = False
    try:
        with os.scandir(PROC_ROOT) as iterator:
            entries = sorted(iterator, key=lambda entry: entry.name)
    except FileNotFoundError:
        raise ExecutionError(
            ErrorCode.E_UNSUPPORTED_PLATFORM, reason="procfs_unavailable"
        ) from None

    for entry in entries:
        _check_deadline(context.deadline)
        name = entry.name
        if not name.isascii() or not name.isdigit():
            continue
        visited += 1
        if visited > max_visited:
            truncated = True
            break
        pid = int(name, 10)
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
            info = entry.stat(follow_symlinks=False)
        except OSError:
            skipped += 1
            continue
        text = _read_process_stat(pid, context)
        if text is None:
            skipped += 1
            continue
        record = _parse_process_stat(text, pid=pid)
        if resolve_names:
            user, group = _resolve_process_owner(info.st_uid, info.st_gid)
            record = replace(record, user=user, group=group)
        records.append(record)
    _check_deadline(context.deadline)
    return records, skipped, truncated


def _read_process_stat(pid: int, context: DispatchContext) -> str | None:
    """Read one ``/proc/<pid>/stat``, or return ``None`` when the pid vanished.

    The pid directory was required to be a real directory before this call, and
    ``O_NOFOLLOW`` still refuses a final symlink. ``ENOENT``, ``ESRCH``,
    ``ENOTDIR`` and ``EACCES`` mean the process is gone or invisible; they are
    reported as a skip, not as a failure of the whole listing (finding M23).
    A malformed read (non-regular file, over-cap input, expired deadline) keeps
    the strict error codes the other procfs readers use.
    """
    label = f"{pid}/{_STAT_FILE}"
    path = os.path.join(PROC_ROOT, str(pid), _STAT_FILE)
    try:
        fd = _open_proc_file(path)
    except FileNotFoundError:
        return None
    except PermissionError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ESRCH):
            return None
        raise
    try:
        return _read_regular_fd(fd, label, context)
    finally:
        os.close(fd)


def _parse_process_stat(text: str, *, pid: int) -> _ProcessRecord:
    """Parse a ``/proc/<pid>/stat`` line into a :class:`_ProcessRecord`.

    The ``comm`` field is delimited by the **last** ``)`` (finding M9), so names
    with spaces, ``(`` or ``)`` keep every following field at its documented
    index. The leading pid must match the directory the file was read from; a
    mismatch, an empty name, a shifted state column or a non-numeric numeric
    field is ``E_PARSE_FAILED``.
    """
    open_paren = text.find("(")
    close_paren = text.rfind(")")
    if open_paren < 0 or close_paren <= open_paren:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED, reason="invalid_process_stat", detail=str(pid)
        )
    if _nonnegative_int(text[:open_paren].strip()) != pid:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="process_stat_pid_mismatch",
            detail=str(pid),
        )
    comm = text[open_paren + 1 : close_paren]
    if not comm or "\x00" in comm:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED, reason="invalid_process_stat", detail=str(pid)
        )
    tokens = text[close_paren + 1 :].split()
    if len(tokens) < _STAT_FIELDS_REQUIRED:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED, reason="truncated_process_stat", detail=str(pid)
        )
    state = tokens[0]
    if len(state) != 1:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED, reason="invalid_process_stat", detail=str(pid)
        )
    ppid = _stat_int(tokens, 1, pid=pid)
    utime = _stat_int(tokens, 11, pid=pid)
    stime = _stat_int(tokens, 12, pid=pid)
    threads = _stat_int(tokens, 17, pid=pid)
    vsize = _stat_int(tokens, 20, pid=pid)
    rss_pages = _stat_int(tokens, 21, pid=pid)
    return _ProcessRecord(
        pid=pid,
        comm=comm,
        state=state,
        ppid=ppid,
        cpu_seconds=round((utime + stime) / _clock_ticks(), 2),
        rss_bytes=rss_pages * _page_bytes(),
        vsize_bytes=vsize,
        threads=threads,
    )


def _stat_int(tokens: list[str], index: int, *, pid: int) -> int:
    """Return the non-negative integer at ``index``, or ``E_PARSE_FAILED``."""
    value = _nonnegative_int(tokens[index])
    if value is None:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED, reason="invalid_process_stat", detail=str(pid)
        )
    return value


def _resolve_process_owner(uid: int, gid: int) -> tuple[str | None, str | None]:
    """Resolve a process owner's ids, returning ``None`` when NSS cannot.

    Only called when ``resolve_names`` is true (T15). A missing entry or an NSS
    backend failure is not fatal: the numeric ids stay in the pid directory's
    ``lstat`` and are always available to a caller that wants them.
    """
    try:
        user = pwd.getpwuid(uid).pw_name
    except (KeyError, OSError):
        user = None
    try:
        group = grp.getgrgid(gid).gr_name
    except (KeyError, OSError):
        group = None
    return user, group


def _nonnegative_int(token: str) -> int | None:
    """Parse an ASCII digit string, or return ``None`` for anything else."""
    if not token.isascii() or not token.isdigit():
        return None
    return int(token, 10)


def _percent(part: int, whole: int) -> float:
    """Return ``part`` as a percentage of ``whole``, one decimal, bounded."""
    if whole <= 0:
        return 0.0
    return round(part * 100.0 / whole, 1)


# ---------------------------------------------------------------------------
# Argument handling
# ---------------------------------------------------------------------------


def _enum_argument(
    arguments: Mapping[str, object],
    name: str,
    fallback: str,
    allowed: tuple[str, ...],
) -> str:
    """Return a closed-set string argument, or ``fallback`` when absent."""
    value = arguments.get(name)
    if value is None:
        return fallback
    if not isinstance(value, str) or value not in allowed:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_in_enum", detail=name
        )
    return value


def _bool_argument(arguments: Mapping[str, object], name: str, fallback: bool) -> bool:
    """Return a boolean argument, or ``fallback`` when absent."""
    value = arguments.get(name)
    if value is None:
        return fallback
    if not isinstance(value, bool):
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_a_bool", detail=name
        )
    return value


def _bounded_int_argument(
    arguments: Mapping[str, object],
    name: str,
    fallback: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    """Return an integer argument inside ``[minimum, maximum]``, or ``fallback``."""
    value = arguments.get(name)
    if value is None:
        return fallback
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_out_of_range",
            detail=name,
        )
    return value


def _fields_argument(arguments: Mapping[str, object]) -> frozenset[str]:
    """Return the requested process-field subset (all fields when absent).

    The catalog expresses the closed subset as ``items.enum``; this guard makes
    a directly invoked handler enforce the same rule: a non-list, an empty
    list, an unknown or non-string name, and a duplicate are
    ``E_INVALID_ARGUMENT``. Output order is canonical regardless of input order.
    """
    value = arguments.get("fields")
    if value is None:
        return frozenset(PROCESS_FIELDS)
    if not isinstance(value, list) or not value:
        raise ExecutionError(ErrorCode.E_INVALID_ARGUMENT, reason="invalid_fields", detail="fields")
    selected: set[str] = set()
    for name in value:
        if not isinstance(name, str) or name not in PROCESS_FIELDS:
            raise ExecutionError(
                ErrorCode.E_INVALID_ARGUMENT,
                reason="invalid_process_field",
                detail="fields",
            )
        if name in selected:
            raise ExecutionError(
                ErrorCode.E_INVALID_ARGUMENT,
                reason="duplicate_process_field",
                detail="fields",
            )
        selected.add(name)
    return frozenset(selected)


def _path_argument(context: DispatchContext) -> str:
    """Return the validated probe path, defaulting to ``{cwd}``.

    The executor hands over an absolute, normalized, symlink-free path when the
    crawl ran end to end. Re-validating it here keeps a directly invoked
    handler inside the same sandbox: ``validate_path`` performs the component
    ``lstat`` walk (`~` and relative resolution included) and re-applies the
    deny globs. A refusal becomes the plan's single path code; the auditable
    reason is preserved and the requested string is never echoed.
    """
    value = context.arguments.get("path")
    if value is None:
        value = context.policy.cwd
    elif not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_a_string", detail="path"
        )
    try:
        return context.policy.validate_path(value)
    except PathRefused as exc:
        raise ExecutionError(
            ErrorCode.E_PATH_REFUSED,
            reason=exc.reason.value,
            detail=exc.detail,
        ) from None


def _block_size(info: os.statvfs_result) -> int:
    """Return the fundamental block size the counts are expressed in.

    ``f_frsize`` is the correct field; ``f_bsize`` is the documented fallback
    for a filesystem that leaves ``f_frsize`` at zero. A result where both are
    zero carries no usable byte counts, so it is reported as
    ``E_UNSUPPORTED_PLATFORM`` rather than as a truthful-looking zero.
    """
    size = info.f_frsize or info.f_bsize
    if size <= 0:
        raise ExecutionError(
            ErrorCode.E_UNSUPPORTED_PLATFORM,
            reason="statvfs_without_block_size",
        )
    return size


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _check_deadline(deadline: Deadline | None) -> None:
    """Raise the plan's deadline error when the cooperative budget is spent."""
    if deadline is not None:
        deadline.check()


def _positive_limit(limits: Mapping[str, int], key: str, fallback: int) -> int:
    """Return a positive merged limit, or ``fallback`` when absent."""
    value = limits.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return fallback


def _clock_ticks() -> int:
    """Return ``SC_CLK_TCK``, the jiffies-per-second unit of ``stat``."""
    return _sysconf("SC_CLK_TCK", _FALLBACK_CLK_TCK)


def _page_bytes() -> int:
    """Return ``SC_PAGE_SIZE``, the unit of the ``rss`` stat field."""
    return _sysconf("SC_PAGE_SIZE", _FALLBACK_PAGE_BYTES)


def _sysconf(name: str, fallback: int) -> int:
    """Return a positive ``os.sysconf`` value, or ``fallback`` when unavailable."""
    try:
        value = os.sysconf(name)
    except (OSError, ValueError):
        return fallback
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        return fallback
    return value


def _encoded_size(payload: Mapping[str, object], *, max_output_bytes: int) -> int:
    """Return the encoded payload size, or raise ``E_TOO_LARGE`` above the cap.

    ``ensure_ascii=False`` matches the executor's audit sizing, so
    ``meta.limits_applied.max_output_bytes`` means the same thing here as it
    does in the envelope. The payload is tiny, but the cap is still enforced so
    every handler honours one contract.
    """
    encoded = json.dumps(
        dict(payload),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    if len(encoded) > max_output_bytes:
        raise ExecutionError(ErrorCode.E_TOO_LARGE, reason="output_cap_exceeded")
    return len(encoded)


#: Handlers this module contributes, keyed by logical catalog id. A host
#: registers the mapping with a ``HandlerRegistry``.
HANDLERS: Final[Mapping[str, Handler]] = {
    DISK_USAGE_HANDLER_ID: disk_usage,
    MEMORY_USAGE_HANDLER_ID: memory_usage,
    LOAD_AVERAGE_HANDLER_ID: load_average,
    LIST_PROCESSES_HANDLER_ID: list_processes,
}
