"""Native filesystem handlers (plan section 6, family 1).

Row 11 implements ``read_file``; rows 12-14 add ``list_directory``,
``stat_path`` and ``hash_file`` to this module and extend :data:`HANDLERS`.

The read-only contract is enforced here as well as in the executor:

* the file is opened with ``O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK``
  and closed in a ``finally`` block. ``O_NOFOLLOW`` closes the window between
  the policy's ``lstat`` walk and the open; ``O_NONBLOCK`` means a FIFO cannot
  hang the process while it is being identified as a non-regular file;
* nothing is written — no cache, no temp file, no log line;
* size decisions never come from ``st_size`` (finding M7). Procfs and sysfs
  report zero bytes for files that yield kilobytes of text, so the handler
  reads and counts actual bytes. A ten-megabyte file is simply read until the
  ``max_input_bytes`` cap, never refused on its reported size.

Binary detection is magic-byte based (plan R8), not ratio based. The first
``min(max_input_bytes, 8 KiB)`` window is classified against the plan's
signature list; a NUL byte in that window is also a binary refusal. The
classification travels in ``error.details.detected`` and in the audit record's
``detail`` field; the fixed wire message never changes.

Line semantics: text is split on ``\\n`` only. A trailing ``\\r`` is preserved
(the handler does not rewrite content), and a final line without a terminating
newline counts as a line. ``truncated`` means the window requested by
``offset``/``limit`` was cut short by ``max_lines``, ``max_output_bytes`` or
``max_input_bytes``; lines deliberately skipped before ``offset`` are not
counted as truncation. When the input cap is hit, ``total_lines`` is ``null``
and a trailing partial line is discarded, because its completeness cannot be
known.
"""

from __future__ import annotations

import codecs
import os
import stat
from collections.abc import Mapping
from typing import Final

from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.registry import Handler

__all__ = [
    "BINARY_MAGIC",
    "DEFAULT_MAX_INPUT_BYTES",
    "DEFAULT_MAX_LINES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "HANDLERS",
    "MAGIC_WINDOW_BYTES",
    "READ_CHUNK_BYTES",
    "classify_binary",
    "read_file",
]

#: Logical handler id of the catalog's ``read_file`` tool (plan section 5.1).
HANDLER_ID: Final = "filesystem.read_file"

#: Plan section 6: classify at most this many leading bytes for magic values.
MAGIC_WINDOW_BYTES: Final = 8192

#: Size of one incremental ``os.read`` chunk after the magic window.
READ_CHUNK_BYTES: Final = 65536

#: Fallbacks used when a context carries no merged limit for a key.
DEFAULT_MAX_INPUT_BYTES: Final = 1048576
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144
DEFAULT_MAX_LINES: Final = 2000

#: ``(classification, signature, offset)`` in the plan's order. The plan lists
#: "gzip" and "GZ" separately; they are the same two-byte signature, so one
#: entry named ``gzip`` covers both spellings. ``MP4`` is a brand box at offset
#: 4, ``WASM`` starts with a NUL, so magic is checked before the NUL rule.
BINARY_MAGIC: Final[tuple[tuple[str, bytes, int], ...]] = (
    ("ELF", b"\x7fELF", 0),
    ("PNG", b"\x89PNG\r\n\x1a\n", 0),
    ("JPEG", b"\xff\xd8\xff", 0),
    ("gzip", b"\x1f\x8b", 0),
    ("ZIP", b"PK\x03\x04", 0),
    ("ZIP", b"PK\x05\x06", 0),
    ("ZIP", b"PK\x07\x08", 0),
    ("PDF", b"%PDF-", 0),
    ("SQLite", b"SQLite format 3\x00", 0),
    ("BZ2", b"BZh", 0),
    ("XZ", b"\xfd7zXZ\x00", 0),
    ("7z", b"7z\xbc\xaf\x27\x1c", 0),
    ("MP4", b"ftyp", 4),
    ("Ogg", b"OggS", 0),
    ("WASM", b"\x00asm", 0),
    ("PE", b"MZ", 0),
)

#: ``stat.S_IFMT`` values rendered as auditable, non-leaking names.
_FILE_TYPE_NAMES: Final[Mapping[int, str]] = {
    stat.S_IFREG: "regular",
    stat.S_IFDIR: "directory",
    stat.S_IFLNK: "symlink",
    stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
    stat.S_IFCHR: "character_device",
    stat.S_IFBLK: "block_device",
}


def classify_binary(window: bytes) -> str | None:
    """Return the plan's magic classification for ``window``, or ``None``.

    ``window`` is the leading slice of the file (at most
    :data:`MAGIC_WINDOW_BYTES`). Magic signatures are checked first so an ELF
    header's NUL bytes are reported as ``ELF`` rather than ``NUL``. A window
    with no signature and no NUL byte is treated as text.
    """
    for name, signature, offset in BINARY_MAGIC:
        if window[offset : offset + len(signature)] == signature:
            return name
    if b"\x00" in window:
        return "NUL"
    return None


def read_file(context: DispatchContext) -> HandlerResult:
    """Return at most ``limit`` lines of a UTF-8 text file from ``offset``.

    The arguments arrive already validated: ``path`` is the normalized,
    symlink-free absolute path produced by the sandboxed-path validator, and
    ``offset``/``limit`` are positive integers with defaults applied. The
    handler re-checks the argument types only as a wiring guard, then opens the
    file and streams it.

    A non-regular file (FIFO, directory, socket, device) is refused with
    ``E_NOT_REGULAR_FILE`` after ``fstat``; a magic-byte or NUL match is
    refused with ``E_BINARY_FILE`` and ``details["detected"]``. Both decisions
    are taken without reading the whole file.
    """
    arguments = context.arguments
    path = _string_argument(arguments, "path")
    offset = _positive_int_argument(arguments, "offset", 1)
    limit = _positive_int_argument(arguments, "limit", 200)

    limits = context.limits
    max_input_bytes = _positive_limit(limits, "max_input_bytes", DEFAULT_MAX_INPUT_BYTES)
    max_output_bytes = _positive_limit(limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)
    max_lines = _positive_limit(limits, "max_lines", DEFAULT_MAX_LINES)

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExecutionError(
                ErrorCode.E_NOT_REGULAR_FILE,
                reason="not_regular_file",
                detail=_file_type(info.st_mode),
            )
        return _read_regular_file(
            fd,
            path=path,
            offset=offset,
            line_limit=min(limit, max_lines),
            max_input_bytes=max_input_bytes,
            max_output_bytes=max_output_bytes,
            deadline=context.deadline,
        )
    finally:
        os.close(fd)


def _read_regular_file(
    fd: int,
    *,
    path: str,
    offset: int,
    line_limit: int,
    max_input_bytes: int,
    max_output_bytes: int,
    deadline: Deadline | None,
) -> HandlerResult:
    """Stream ``fd`` and build the ``read_file`` result mapping.

    The first read is capped at the magic window so classification never needs
    a second pass; later reads are :data:`READ_CHUNK_BYTES` chunks. The decoder
    is incremental, so a multi-byte UTF-8 sequence split across a chunk
    boundary is decoded correctly instead of becoming a replacement character.
    """
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    collector = _LineCollector(
        offset=offset,
        line_limit=line_limit,
        max_output_bytes=max_output_bytes,
    )
    bytes_read = 0
    first = True
    cap_hit = False

    while True:
        if deadline is not None:
            deadline.check()
        remaining = max_input_bytes - bytes_read
        if remaining <= 0:
            # One byte distinguishes "exactly at the cap" from "more follows"
            # without ever exceeding the documented read budget by more than
            # that single byte. The byte is discarded, never reported.
            cap_hit = os.read(fd, 1) != b""
            break
        size = min(MAGIC_WINDOW_BYTES if first else READ_CHUNK_BYTES, remaining)
        chunk = os.read(fd, size)
        if not chunk:
            break
        if first:
            detected = classify_binary(chunk)
            if detected is not None:
                raise ExecutionError(
                    ErrorCode.E_BINARY_FILE,
                    reason="binary_content",
                    detail=detected,
                    details={"detected": detected},
                )
            first = False
        bytes_read += len(chunk)
        collector.feed(decoder.decode(chunk))

    if cap_hit:
        # A trailing fragment at the input cap may be a partial line; its
        # completeness is unknowable, so it is neither counted nor emitted.
        decoder.decode(b"", final=True)
    else:
        collector.feed(decoder.decode(b"", final=True))
        collector.finish()

    content = "\n".join(collector.lines)
    total_lines: int | None = None if cap_hit else collector.total_lines
    available = 0 if total_lines is None else max(0, total_lines - offset + 1)
    truncated = cap_hit or len(collector.lines) < available

    return HandlerResult(
        data={
            "path": path,
            "lines": len(collector.lines),
            "total_lines": total_lines,
            "truncated": truncated,
            "content": content,
        },
        truncated=truncated,
        bytes_out=len(content.encode("utf-8")),
    )


class _LineCollector:
    """Incrementally split decoded text into lines and select the window.

    Keeping the splitter separate from the file loop makes the offset/limit
    arithmetic testable without touching the filesystem. The collector counts
    every complete line, but only materialises lines in ``[offset, offset +
    line_limit)`` and only while the encoded output stays within
    ``max_output_bytes``.
    """

    __slots__ = (
        "_collecting",
        "_pending",
        "bytes",
        "line_limit",
        "lines",
        "max_output_bytes",
        "offset",
        "total_lines",
    )

    def __init__(
        self,
        *,
        offset: int,
        line_limit: int,
        max_output_bytes: int,
    ) -> None:
        """Record the window and start with no lines and no pending text."""
        self.offset = offset
        self.line_limit = line_limit
        self.max_output_bytes = max_output_bytes
        self.total_lines = 0
        self.lines: list[str] = []
        self.bytes = 0
        self._pending = ""
        self._collecting = True

    def feed(self, text: str) -> None:
        """Consume decoded text, emitting every complete line it contains."""
        if not text:
            return
        parts = (self._pending + text).split("\n")
        self._pending = parts.pop()
        for line in parts:
            self._accept(line)

    def finish(self) -> None:
        """Emit a final line that had no terminating newline."""
        if self._pending:
            self._accept(self._pending)
            self._pending = ""

    def _accept(self, line: str) -> None:
        """Count one line and materialise it when it falls inside the window."""
        self.total_lines += 1
        if not self._collecting or self.total_lines < self.offset:
            return
        if len(self.lines) >= self.line_limit:
            self._collecting = False
            return
        size = len(line.encode("utf-8")) + (1 if self.lines else 0)
        if self.bytes + size > self.max_output_bytes:
            self._collecting = False
            return
        self.lines.append(line)
        self.bytes += size


def _file_type(mode: int) -> str:
    """Return a fixed, non-leaking name for a ``stat.S_IFMT`` value."""
    return _FILE_TYPE_NAMES.get(stat.S_IFMT(mode), "other")


def _string_argument(arguments: Mapping[str, object], name: str) -> str:
    """Return a string argument or fail through the closed error enum."""
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_a_string", detail=name
        )
    return value


def _positive_int_argument(arguments: Mapping[str, object], name: str, fallback: int) -> int:
    """Return a positive integer argument, or ``fallback`` when absent."""
    value = arguments.get(name)
    if value is None:
        return fallback
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_positive", detail=name
        )
    return value


def _positive_limit(limits: Mapping[str, int], key: str, fallback: int) -> int:
    """Return a positive merged limit, or ``fallback`` when absent."""
    value = limits.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return fallback


#: Handlers this module contributes, keyed by logical catalog id. Rows 12-14
#: extend the mapping; a host registers it with a ``HandlerRegistry``.
HANDLERS: Final[Mapping[str, Handler]] = {HANDLER_ID: read_file}
