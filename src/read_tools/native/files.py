"""Native filesystem handlers (plan section 6, family 1).

Rows 11-12 implement ``read_file`` and ``list_directory``; row 13 adds
``stat_path`` and row 14 adds ``hash_file``; each extends :data:`HANDLERS`.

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

``list_directory`` is the second family-1 handler. It walks breadth-first with
``os.scandir`` and ``lstat`` (never ``realpath``), sorts every directory's
entries before the entry limit is applied, reports symlinks without descending
them, and omits denied entries while counting them in ``meta.skipped``. Its
``data`` shape is ``{path, entries, count, truncated}``; each entry carries
``name``, absolute ``path``, ``type``, ``size``, ``mtime`` and raw ``mode``.
``depth`` counts the root's direct children as level 1, so ``depth=1`` is a
plain single-directory listing. Hidden names start with ``.`` and are skipped
unless ``include_hidden`` is true. Denied paths are checked before the hidden
filter so a denied hidden entry is still visible in ``meta.skipped``.

``stat_path`` is the third family-1 handler. It is ``lstat``-based and never
follows a symlink: the sandboxed-path validator has already refused every
symlink component, and the handler re-checks the final component as a wiring
guard, so a symlink is reported with ``E_PATH_REFUSED`` rather than its
target's metadata (plan section 6, R5). The result carries raw ``mode``, owner
ids, size, ``mtime``/``ctime``/``atime`` and the ``is_*`` flags. User and group
*names* are resolved only when ``resolve_names`` is true (default ``false``):
the default path must not perform an NSS lookup, which can block or reach the
network (T15, plan section 7.4).

``hash_file`` is the fourth family-1 handler. It streams a regular file in
:data:`READ_CHUNK_BYTES` chunks into a ``hashlib`` object and reports the hex
digest, the number of bytes hashed, and a ``complete`` flag. Unlike
``read_file``, a bounded read is not a failure here: when ``max_input_bytes``
or the cooperative deadline stops the stream early, the digest of what was
actually read is returned with ``complete: false`` (plan section 6).
``E_TOO_LARGE`` is never raised, and ``st_size`` is never consulted, so a
procfs file that reports zero bytes is still hashed correctly (finding M7).
"""

from __future__ import annotations

import codecs
import grp
import hashlib
import json
import os
import pwd
import stat
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.policy import Policy
from read_tools.registry import Handler

__all__ = [
    "BINARY_MAGIC",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_INPUT_BYTES",
    "DEFAULT_MAX_LINES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_MAX_VISITED",
    "HANDLERS",
    "HASH_ALGORITHMS",
    "HASH_FILE_HANDLER_ID",
    "LIST_DIRECTORY_HANDLER_ID",
    "MAGIC_WINDOW_BYTES",
    "READ_CHUNK_BYTES",
    "STAT_PATH_HANDLER_ID",
    "classify_binary",
    "hash_file",
    "list_directory",
    "read_file",
    "stat_path",
]

#: Logical handler id of the catalog's ``read_file`` tool (plan section 5.1).
HANDLER_ID: Final = "filesystem.read_file"

#: Logical handler id of the catalog's ``list_directory`` tool.
LIST_DIRECTORY_HANDLER_ID: Final = "filesystem.list_directory"

#: Logical handler id of the catalog's ``stat_path`` tool.
STAT_PATH_HANDLER_ID: Final = "filesystem.stat_path"

#: Logical handler id of the catalog's ``hash_file`` tool.
HASH_FILE_HANDLER_ID: Final = "filesystem.hash_file"

#: Plan section 6: the closed algorithm enum and its default.
HASH_ALGORITHMS: Final[tuple[str, ...]] = ("sha256", "sha1", "md5")
DEFAULT_HASH_ALGORITHM: Final = "sha256"

#: Plan section 6: classify at most this many leading bytes for magic values.
MAGIC_WINDOW_BYTES: Final = 8192

#: Size of one incremental ``os.read`` chunk after the magic window.
READ_CHUNK_BYTES: Final = 65536

#: Fallbacks used when a context carries no merged limit for a key.
DEFAULT_MAX_INPUT_BYTES: Final = 1048576
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144
DEFAULT_MAX_LINES: Final = 2000
DEFAULT_MAX_ENTRIES: Final = 1000
DEFAULT_MAX_DEPTH: Final = 8
DEFAULT_MAX_VISITED: Final = 50000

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

#: The plan's closed entry-type vocabulary for ``list_directory`` (section 6).
_ENTRY_TYPE_NAMES: Final[Mapping[int, str]] = {
    stat.S_IFREG: "file",
    stat.S_IFDIR: "dir",
    stat.S_IFLNK: "symlink",
    stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
    stat.S_IFCHR: "device",
    stat.S_IFBLK: "device",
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


# ---------------------------------------------------------------------------
# list_directory (row 12)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Listing:
    """One directory entry after ``lstat`` and deny filtering."""

    name: str
    path: str
    kind: str
    size: int
    mtime: float
    mode: int
    is_dir: bool

    def to_data(self) -> dict[str, object]:
        """Return the plan's entry projection, with an absolute path added."""
        return {
            "name": self.name,
            "path": self.path,
            "type": self.kind,
            "size": self.size,
            "mtime": self.mtime,
            "mode": self.mode,
        }


def list_directory(context: DispatchContext) -> HandlerResult:
    """List a directory breadth-first with deterministic ordering and bounds.

    The ``path`` argument has already passed the sandboxed-path validator, so
    it is absolute, normalized and symlink-free. Every *entry* is ``lstat``-ed
    through :meth:`os.DirEntry.stat` with ``follow_symlinks=False``: a symlink
    is reported as ``type: "symlink"`` but never queued for traversal.

    Denied entries are omitted and counted in ``skipped``; a denied directory
    is never opened, so its descendants are not visited at all. Hidden entries
    (leading ``.``) are omitted unless ``include_hidden`` is true. The deny
    check runs first, so a denied hidden entry is still counted as skipped.

    ``depth`` is clipped by the merged ``max_depth`` limit; ``limit`` by
    ``max_entries``. Work is additionally bounded by ``max_visited`` (entries
    examined) and ``max_output_bytes`` (encoded entry payload). Each directory
    is sorted before emission, and the raw ``scandir`` list is name-sorted
    before a ``max_visited`` cut, so a budgeted result is still reproducible.

    An unreadable nested directory increments ``errors`` instead of aborting
    the listing; an unreadable *root* propagates the ``OSError`` so the
    executor can map ``ENOTDIR``/``EACCES`` to the plan's error codes.
    """
    arguments = context.arguments
    path = _string_argument(arguments, "path")
    depth = _positive_int_argument(arguments, "depth", 1)
    include_hidden = _bool_argument(arguments, "include_hidden", False)
    limit = _positive_int_argument(arguments, "limit", DEFAULT_MAX_ENTRIES)
    sort_key = _enum_argument(arguments, "sort", "name", ("name", "mtime", "size"))
    order = _enum_argument(arguments, "order", "asc", ("asc", "desc"))

    limits = context.limits
    max_entries = _positive_limit(limits, "max_entries", DEFAULT_MAX_ENTRIES)
    max_depth = _positive_limit(limits, "max_depth", DEFAULT_MAX_DEPTH)
    max_visited = _positive_limit(limits, "max_visited", DEFAULT_MAX_VISITED)
    max_output_bytes = _positive_limit(limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)

    entries, skipped, errors, truncated, bytes_out = _walk_directory(
        path,
        depth=min(depth, max_depth),
        include_hidden=include_hidden,
        limit=min(limit, max_entries),
        max_visited=max_visited,
        max_output_bytes=max_output_bytes,
        sort_key=sort_key,
        order=order,
        policy=context.policy,
        deadline=context.deadline,
    )

    return HandlerResult(
        data={
            "path": path,
            "entries": [entry.to_data() for entry in entries],
            "count": len(entries),
            "truncated": truncated,
        },
        truncated=truncated,
        skipped=skipped,
        errors=errors,
        bytes_out=bytes_out,
    )


def _walk_directory(
    root: str,
    *,
    depth: int,
    include_hidden: bool,
    limit: int,
    max_visited: int,
    max_output_bytes: int,
    sort_key: str,
    order: str,
    policy: Policy,
    deadline: Deadline | None,
) -> tuple[list[_Listing], int, int, bool, int]:
    """Breadth-first walk used by :func:`list_directory`.

    Returns ``(entries, skipped, errors, truncated, bytes_out)``.
    """
    entries: list[_Listing] = []
    skipped = 0
    errors = 0
    truncated = False
    bytes_out = 0
    visited = 0
    stop = False
    first_directory = True
    queue: deque[tuple[str, int]] = deque([(root, 1)])

    while queue and not stop:
        if deadline is not None:
            deadline.check()
        if len(entries) >= limit:
            truncated = True
            break
        if visited >= max_visited:
            truncated = True
            break

        directory, level = queue.popleft()
        try:
            with os.scandir(directory) as scanner:
                # Name order before the visited budget makes a cut reproducible.
                raw = sorted(scanner, key=lambda item: item.name)
        except OSError:
            if first_directory:
                raise
            errors += 1
            continue
        first_directory = False

        candidates: list[_Listing] = []
        position = 0
        while position < len(raw):
            if visited >= max_visited:
                truncated = True
                stop = True
                break
            item = raw[position]
            position += 1
            visited += 1
            if deadline is not None:
                deadline.check()

            name = item.name
            full_path = os.path.join(directory, name)
            if policy.denies(full_path):
                skipped += 1
                continue
            if not include_hidden and name.startswith("."):
                continue
            try:
                info = item.stat(follow_symlinks=False)
            except OSError:
                errors += 1
                continue
            candidates.append(_listing_from(item.name, full_path, info))

        candidates.sort(
            key=lambda entry: (_listing_sort_value(entry, sort_key), entry.name),
            reverse=order == "desc",
        )
        for candidate in candidates:
            if len(entries) >= limit:
                truncated = True
                stop = True
                break
            data = candidate.to_data()
            payload_bytes = len(
                json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )
            if bytes_out + payload_bytes > max_output_bytes:
                truncated = True
                stop = True
                break
            entries.append(candidate)
            bytes_out += payload_bytes
            if candidate.is_dir and level < depth:
                queue.append((candidate.path, level + 1))

    return entries, skipped, errors, truncated, bytes_out


def _listing_from(name: str, path: str, info: os.stat_result) -> _Listing:
    """Build a :class:`_Listing` from one ``lstat`` result."""
    mode = info.st_mode
    return _Listing(
        name=name,
        path=path,
        kind=_entry_type(mode),
        size=info.st_size,
        mtime=info.st_mtime,
        mode=mode,
        is_dir=stat.S_ISDIR(mode),
    )


def _entry_type(mode: int) -> str:
    """Return the plan's entry-type name for an ``lstat`` mode."""
    return _ENTRY_TYPE_NAMES.get(stat.S_IFMT(mode), "other")


def _listing_sort_value(entry: _Listing, sort_key: str) -> str | int | float:
    """Return the primary sort value for ``sort_key`` (name is the fallback)."""
    if sort_key == "mtime":
        return entry.mtime
    if sort_key == "size":
        return entry.size
    return entry.name


# ---------------------------------------------------------------------------
# stat_path (row 13)
# ---------------------------------------------------------------------------


def stat_path(context: DispatchContext) -> HandlerResult:
    """Return ``lstat`` metadata for ``path`` without following any symlink.

    The ``path`` argument has already passed the sandboxed-path validator, so
    it is absolute, normalized and symlink-free. ``lstat`` is used regardless:
    a dangling link, an in-root link and an escaping link all describe *the
    link itself*, which is not something this tool reports. A final-component
    symlink is therefore refused with ``E_PATH_REFUSED`` and the auditable
    reason ``symlink_component``; the caller can use ``list_directory`` on the
    parent directory to see symlink entries (plan section 6, R5).

    ``resolve_names`` defaults to ``false`` and no name-service call is made on
    that path. When it is ``true``, ``pwd``/``grp`` are consulted and an
    unknown id or an NSS failure leaves the name ``null`` instead of failing
    the call. Residual risk (plan section 7.4, T15): an NSS lookup can block
    past ``deadline_seconds``, because a single syscall is not interruptible.

    An ``lstat`` failure (``ENOENT``, ``EACCES``, ``ENOTDIR``) propagates so the
    executor can map it through the closed errno table (plan section 7.3).
    """
    arguments = context.arguments
    path = _string_argument(arguments, "path")
    resolve_names = _bool_argument(arguments, "resolve_names", False)
    if context.deadline is not None:
        context.deadline.check()

    info = os.lstat(path)
    mode = info.st_mode
    if stat.S_ISLNK(mode):
        raise ExecutionError(
            ErrorCode.E_PATH_REFUSED,
            reason="symlink_component",
            detail="final_component",
        )

    data: dict[str, object] = {
        "path": path,
        "type": _entry_type(mode),
        "mode": mode,
        "size": info.st_size,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "user": None,
        "group": None,
        "mtime": info.st_mtime,
        "ctime": info.st_ctime,
        "atime": info.st_atime,
        "is_file": stat.S_ISREG(mode),
        "is_dir": stat.S_ISDIR(mode),
        "is_symlink": stat.S_ISLNK(mode),
        "is_fifo": stat.S_ISFIFO(mode),
        "is_socket": stat.S_ISSOCK(mode),
        "is_device": stat.S_ISCHR(mode) or stat.S_ISBLK(mode),
    }
    if resolve_names:
        data["user"], data["group"] = _resolve_owner_names(info.st_uid, info.st_gid)

    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return HandlerResult(data=data, bytes_out=len(payload))


def _resolve_owner_names(uid: int, gid: int) -> tuple[str | None, str | None]:
    """Resolve ``uid``/``gid`` to names, returning ``None`` when unavailable.

    Only called when ``resolve_names`` is true. A missing entry (``KeyError``)
    or an NSS backend failure (``OSError``) is not fatal: the numeric ids are
    always present, so the caller still has the answer it needs.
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


# ---------------------------------------------------------------------------
# hash_file (row 14)
# ---------------------------------------------------------------------------


def hash_file(context: DispatchContext) -> HandlerResult:
    """Return a hex digest of ``path``, plus how much of it was hashed.

    ``path`` has already passed the sandboxed-path validator, so it is
    absolute, normalized and symlink-free; ``O_NOFOLLOW`` on the open closes
    the validator/open window as a wiring guard. ``algorithm`` is one of
    :data:`HASH_ALGORITHMS` and defaults to ``sha256``. The handler re-checks
    argument types only as a guard against a wiring bug.

    The file is streamed in :data:`READ_CHUNK_BYTES` chunks with a deadline
    check between chunks. Reaching ``max_input_bytes`` or exhausting the
    cooperative deadline is **not** an error: the digest covers the bytes that
    were read and ``complete`` is ``false`` (plan section 6, finding M7). Only
    a non-regular file or an OS failure raises. ``st_size`` is never consulted,
    so a procfs file reporting zero bytes is hashed correctly.

    Residual risk (plan section 7.4): a single blocking ``os.read`` cannot be
    interrupted, so a hung filesystem can outlive the deadline.
    """
    arguments = context.arguments
    path = _string_argument(arguments, "path")
    algorithm = _enum_argument(arguments, "algorithm", DEFAULT_HASH_ALGORITHM, HASH_ALGORITHMS)

    limits = context.limits
    max_input_bytes = _positive_limit(limits, "max_input_bytes", DEFAULT_MAX_INPUT_BYTES)

    hasher = hashlib.new(algorithm)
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
        bytes_hashed, complete = _hash_stream(
            fd,
            hasher,
            max_input_bytes=max_input_bytes,
            deadline=context.deadline,
        )
    finally:
        os.close(fd)

    data: dict[str, object] = {
        "path": path,
        "algorithm": algorithm,
        "digest": hasher.hexdigest(),
        "bytes_hashed": bytes_hashed,
        "complete": complete,
    }
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return HandlerResult(data=data, truncated=not complete, bytes_out=len(payload))


def _hash_stream(
    fd: int,
    hasher: hashlib._Hash,
    *,
    max_input_bytes: int,
    deadline: Deadline | None,
) -> tuple[int, bool]:
    """Feed ``fd`` into ``hasher`` until EOF, the cap, or the deadline.

    Returns ``(bytes_hashed, complete)``. The deadline is checked *before* each
    chunk, so an expired budget yields the digest of everything read so far
    rather than an exception. At the byte cap one extra byte is probed (and
    discarded) solely to distinguish "exactly at the cap" from "more follows";
    that byte is never hashed or reported.
    """
    bytes_hashed = 0
    while True:
        if deadline is not None and deadline.expired:
            return bytes_hashed, False
        remaining = max_input_bytes - bytes_hashed
        if remaining <= 0:
            return bytes_hashed, os.read(fd, 1) == b""
        chunk = os.read(fd, min(READ_CHUNK_BYTES, remaining))
        if not chunk:
            return bytes_hashed, True
        hasher.update(chunk)
        bytes_hashed += len(chunk)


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


def _positive_limit(limits: Mapping[str, int], key: str, fallback: int) -> int:
    """Return a positive merged limit, or ``fallback`` when absent."""
    value = limits.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return fallback


#: Handlers this module contributes, keyed by logical catalog id. Rows 13-14
#: extend the mapping; a host registers it with a ``HandlerRegistry``.
HANDLERS: Final[Mapping[str, Handler]] = {
    HANDLER_ID: read_file,
    LIST_DIRECTORY_HANDLER_ID: list_directory,
    STAT_PATH_HANDLER_ID: stat_path,
    HASH_FILE_HANDLER_ID: hash_file,
}
