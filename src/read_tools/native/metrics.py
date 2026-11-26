"""Native system-metrics handlers (plan section 6, family 4).

Row 20 implements ``disk_usage`` and contributes it to :data:`HANDLERS`. Later
rows add ``memory_usage``/``load_average`` (row 21) and ``list_processes`` (row
22) to this module.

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

import json
import os
from collections.abc import Mapping
from typing import Final

from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.policy import PathRefused
from read_tools.registry import Handler

__all__ = [
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DISK_USAGE_HANDLER_ID",
    "HANDLERS",
    "disk_usage",
    "human_bytes",
]

#: Logical handler id of the catalog's disk tool (plan section 5.1: a logical
#: identifier, never an import path).
DISK_USAGE_HANDLER_ID: Final = "system.disk_usage"

#: Fallback used when a context carries no merged ``max_output_bytes`` limit.
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144

#: Binary unit ladder for the human-readable strings. ``B`` is exact; the rest
#: are scaled by 1024 and printed with one decimal.
_UNITS: Final = ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB")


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
# Argument handling
# ---------------------------------------------------------------------------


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
}
