"""Native search handlers (plan section 6, family 2).

Row 15 implements ``find_paths`` and the shared directory walker; row 16 adds
``search_text`` on the same walker and row 17 adds ``command_available``, each
extending :data:`HANDLERS`.

``search_text`` walks with the same pruning rules as ``find_paths``, keeps only
regular files whose basename matches ``files_pattern``, reads each one up to
``max_input_bytes`` (and 64 MiB across the whole call), and reports every hit
with its 1-based line and column plus optional surrounding context. Literal
mode compiles ``re.escape(query)``; regex mode compiles the query as written
with ``re.IGNORECASE`` unless ``case_sensitive`` is true. A query is never
placed in argv (plan T3), and an invalid regex is ``E_INVALID_ARGUMENT`` rather
than a traceback.

Unlike ``find_paths``, an exhausted deadline is not an error for
``search_text``: the walk, the per-file read loop and the per-line search all
check the budget, and expiry returns the hits collected so far with
``truncated: true`` (plan section 6). The catastrophic-backtracking guard is
pattern length (<= 256 code points) plus those cooperative checks; a single
``re`` match call cannot be interrupted, so a pathological pattern can still
run past the deadline (plan section 7.4).

Glob expansion happens **here**, never in a shell or a binary (plan T3). The
caller's pattern is validated with the project's one pattern grammar
(:func:`read_tools.policy.validate_pattern`), matched by the pure lexical
matcher in :mod:`read_tools.policy`, and applied to names the walker read with
``scandir``. ``find``, ``fd``, ``glob`` and ``fnmatch`` are not used: the first
two would put a pattern into an argv slot, and the last two have different
semantics (an implicit ``**/``, and ``fnmatch``'s ``*`` crossing ``/``).

The walker honours the same read-only and sandbox rules as the family-1
handlers:

* entries are ``lstat``-ed through :meth:`os.DirEntry.stat` with
  ``follow_symlinks=False``, so a symlink is reported as a ``symlink`` entry
  and **never descended** — no ``realpath`` exists in this module;
* denied paths are pruned before they are opened or descended and counted in
  ``meta.skipped`` (finding M2), so the contents of a denied directory are
  never visited;
* every budget stops work instead of letting a large tree run unbounded
  (finding M9/T9): ``max_depth``, ``max_visited`` (nodes examined, whatever
  the verdict), ``max_entries`` (items returned), ``max_output_bytes``
  (encoded result payload) and the cooperative ``deadline_seconds``;
* nothing is written — no index, no cache, no temp file.

Ordering is deterministic, which finding M10 requires and which a budget cut
depends on: the walk is breadth-first with each directory's entries sorted by
name before the visited budget is applied and before the entry limit is
checked. A ``max_visited`` cut therefore always yields a reproducible prefix
of the same order, never a random subset.

Glob semantics (identical to the deny-list matcher of
``docs/research/denied-path-glob-semantics.md``, minus absolute-path
anchoring): ``*`` and ``?`` stay inside one path segment, a segment that is
exactly ``**`` spans zero or more whole segments, and character classes are
inclusive code-point ranges. ``name_pattern`` is applied to the entry's
basename only; ``path_pattern`` is applied to the ``/``-joined path relative to
``root`` (the root's direct children are ``name``, deeper entries are
``sub/name``). A ``name_pattern`` containing ``/`` can never match a basename
and therefore matches nothing; ``path_pattern`` is the parameter for paths.

Residual risk (plan section 7.4): the deadline bounds the loop, not a single
syscall. A ``scandir`` or ``lstat`` on a hung filesystem can block past
``deadline_seconds``.
"""

from __future__ import annotations

import codecs
import json
import os
import re
import stat
from collections import deque
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.policy import InvalidPattern, Policy, match, validate_pattern
from read_tools.registry import Handler

__all__ = [
    "DEFAULT_CONTEXT_LINES",
    "DEFAULT_FILES_PATTERN",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_INPUT_BYTES",
    "DEFAULT_MAX_MATCHES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_MAX_TOTAL_INPUT_BYTES",
    "DEFAULT_MAX_VISITED",
    "FIND_KINDS",
    "FIND_PATHS_HANDLER_ID",
    "HANDLERS",
    "MAX_CONTEXT_LINES",
    "MAX_QUERY_PATTERN_LENGTH",
    "SEARCH_CHUNK_BYTES",
    "SEARCH_TEXT_HANDLER_ID",
    "WalkEntry",
    "WalkStats",
    "find_paths",
    "search_text",
    "walk_tree",
]

#: Logical handler id of the catalog's ``find_paths`` tool (plan section 5.1).
FIND_PATHS_HANDLER_ID: Final = "filesystem.find_paths"

#: Logical handler id of the catalog's ``search_text`` tool.
SEARCH_TEXT_HANDLER_ID: Final = "filesystem.search_text"

#: Plan section 6: the closed ``kind`` enum and its default.
FIND_KINDS: Final[tuple[str, ...]] = ("file", "dir", "symlink", "any")
DEFAULT_KIND: Final = "any"

#: Fallbacks used when a context carries no merged limit for a key. The values
#: mirror plan section 5.4's ``limits_defaults``.
DEFAULT_MAX_ENTRIES: Final = 1000
DEFAULT_MAX_VISITED: Final = 50000
DEFAULT_MAX_DEPTH: Final = 8
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144
DEFAULT_MAX_INPUT_BYTES: Final = 1048576
DEFAULT_MAX_MATCHES: Final = 500

#: Plan section 6: ``search_text`` reads at most 1 MiB per file and 64 MiB in
#: total. The total is a module constant because plan section 5.4's closed limit
#: vocabulary has no key for it; ``max_input_bytes`` still bounds each file.
DEFAULT_MAX_TOTAL_INPUT_BYTES: Final = 64 * 1024 * 1024

#: Chunk size for the per-file read loop (plan section 7.4's "between chunks").
SEARCH_CHUNK_BYTES: Final = 65536

#: ``query-string`` allows up to 1024 code points, but ``search_text`` caps the
#: pattern at 256 as its catastrophic-backtracking guard (plan section 6).
MAX_QUERY_PATTERN_LENGTH: Final = 256

#: Plan section 6: ``context_lines`` is bounded at 5 and defaults to none.
DEFAULT_CONTEXT_LINES: Final = 0
MAX_CONTEXT_LINES: Final = 5

#: The default ``name_pattern``. A bare ``*`` accepts every basename, so an
#: omitted pattern narrows nothing and the other parameters still apply.
DEFAULT_NAME_PATTERN: Final = "*"

#: The default ``files_pattern`` for ``search_text``, with the same meaning.
DEFAULT_FILES_PATTERN: Final = "*"

#: ``stat.S_IFMT`` values rendered as the plan's closed entry-type vocabulary,
#: the same words ``list_directory`` emits (plan section 6).
_ENTRY_TYPE_NAMES: Final[Mapping[int, str]] = {
    stat.S_IFREG: "file",
    stat.S_IFDIR: "dir",
    stat.S_IFLNK: "symlink",
    stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
    stat.S_IFCHR: "device",
    stat.S_IFBLK: "device",
}


@dataclass(frozen=True, slots=True)
class WalkEntry:
    """One directory entry described by ``lstat``, with no symlink followed.

    ``relative_path`` is the ``/``-joined path from the walk's root and is the
    string ``path_pattern`` is matched against; ``path`` is the absolute path
    the host could pass to another tool. ``kind`` is the plan's entry-type word
    (``file``, ``dir``, ``symlink``, ``fifo``, ``socket``, ``device``).
    """

    name: str
    path: str
    relative_path: str
    kind: str
    size: int
    mtime: float
    mode: int
    is_dir: bool

    def to_data(self) -> dict[str, object]:
        """Return the plan's projection of this entry."""
        return {
            "name": self.name,
            "path": self.path,
            "relative_path": self.relative_path,
            "type": self.kind,
            "size": self.size,
            "mtime": self.mtime,
            "mode": self.mode,
        }


@dataclass(slots=True)
class WalkStats:
    """Counters a walker fills in while a caller consumes its entries.

    ``visited`` counts every entry examined, whatever the verdict (finding
    M10: the budget is on work, not on matches). ``skipped`` counts denied
    entries and ``errors`` counts per-directory failures that were survived.
    ``truncated`` is set when the ``max_visited`` budget stopped the walk
    before the tree was exhausted.
    """

    visited: int = 0
    skipped: int = 0
    errors: int = 0
    truncated: bool = False


def walk_tree(
    root: str,
    *,
    max_depth: int,
    include_hidden: bool,
    max_visited: int,
    policy: Policy,
    stats: WalkStats | None = None,
    deadline: Deadline | None = None,
) -> Iterator[WalkEntry]:
    """Yield the entries under ``root`` breadth-first, deterministically.

    ``root`` must be the absolute, normalized, symlink-free path produced by
    the sandboxed-path validator; it is never resolved here and the root itself
    is not yielded. Children of the root are level 1, matching
    ``list_directory``'s ``depth``.

    Each directory's ``scandir`` result is name-sorted before the visited
    budget is applied, so cutting the walk at any ``max_visited`` yields a
    reproducible prefix. Entries are yielded in that order; only directories
    that are inside ``max_depth`` are queued, and only after their parent's
    entries have all been yielded.

    Denied entries are pruned before ``stat`` and counted in ``stats.skipped``;
    a denied directory is therefore never opened. Hidden entries (a leading
    ``.``) are omitted unless ``include_hidden`` is true, and the deny check
    runs first so a denied hidden entry is still visible in ``stats.skipped``.
    A symlink is never followed or descended, whatever it points at.

    A failed ``scandir`` on the root propagates as the original ``OSError`` so
    the executor can map ``ENOTDIR``/``EACCES`` through the closed errno table;
    the same failure below the root increments ``stats.errors`` and the walk
    continues. ``E_DEADLINE_EXCEEDED`` is raised as soon as the cooperative
    deadline expires; partial results are then discarded by the executor
    (plan section 7.4).

    The caller may stop iterating early; the generator does no work after the
    last ``yield`` and holds no file descriptor open between yields.
    """
    counters = stats if stats is not None else WalkStats()
    queue: deque[tuple[str, str, int]] = deque([(root, "", 1)])
    first_directory = True

    while queue:
        directory, relative_directory, level = queue.popleft()
        try:
            with os.scandir(directory) as scanner:
                raw = sorted(scanner, key=lambda item: item.name)
        except OSError:
            if first_directory:
                raise
            counters.errors += 1
            continue
        first_directory = False

        children: list[tuple[str, str, int]] = []
        for item in raw:
            if counters.visited >= max_visited:
                counters.truncated = True
                return
            counters.visited += 1
            if deadline is not None:
                deadline.check()

            name = item.name
            path = os.path.join(directory, name)
            if policy.denies(path):
                counters.skipped += 1
                continue
            if not include_hidden and name.startswith("."):
                continue
            try:
                info = item.stat(follow_symlinks=False)
            except OSError:
                counters.errors += 1
                continue

            relative = f"{relative_directory}/{name}" if relative_directory else name
            entry = _walk_entry(name, path, relative, info)
            yield entry
            if entry.is_dir and level < max_depth:
                children.append((entry.path, entry.relative_path, level + 1))

        queue.extend(children)


def find_paths(context: DispatchContext) -> HandlerResult:
    """Return the entries under ``root`` whose name, path and kind match.

    ``root`` has already passed the sandboxed-path validator, so it is
    absolute, normalized and symlink-free. ``name_pattern`` is matched against
    each entry's basename, ``path_pattern`` (when present) against the
    ``/``-joined path relative to ``root``, and ``kind`` against the entry type
    (``file``, ``dir``, ``symlink`` or ``any``). Both patterns are validated
    again here as a wiring guard: an invalid pattern must fail with
    ``E_INVALID_ARGUMENT`` rather than reach the matcher, which fails closed by
    matching everything.

    The result is ``{root, entries, count, truncated}``; only matches are
    emitted, while ``meta.skipped`` and ``meta.errors`` report work the walker
    pruned or could not read. ``truncated`` is true when a match was dropped
    because of ``limit``/``max_entries``, when the payload reached
    ``max_output_bytes``, or when ``max_visited`` stopped the walk before the
    tree was exhausted — the caller can then narrow the request rather than
    assume the answer is complete.
    """
    arguments = context.arguments
    root = _string_argument(arguments, "root")
    name_pattern = _pattern_argument(arguments, "name_pattern", DEFAULT_NAME_PATTERN)
    path_pattern = _optional_pattern_argument(arguments, "path_pattern")
    kind = _enum_argument(arguments, "kind", DEFAULT_KIND, FIND_KINDS)
    requested_depth = _positive_int_argument(arguments, "max_depth", DEFAULT_MAX_DEPTH)
    include_hidden = _bool_argument(arguments, "include_hidden", False)
    requested_limit = _positive_int_argument(arguments, "limit", DEFAULT_MAX_ENTRIES)

    limits = context.limits
    max_depth = min(requested_depth, _positive_limit(limits, "max_depth", DEFAULT_MAX_DEPTH))
    limit = min(requested_limit, _positive_limit(limits, "max_entries", DEFAULT_MAX_ENTRIES))
    max_visited = _positive_limit(limits, "max_visited", DEFAULT_MAX_VISITED)
    max_output_bytes = _positive_limit(limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)

    if context.deadline is not None:
        context.deadline.check()

    stats = WalkStats()
    entries: list[dict[str, object]] = []
    bytes_out = 0
    over_limit = False

    for entry in walk_tree(
        root,
        max_depth=max_depth,
        include_hidden=include_hidden,
        max_visited=max_visited,
        policy=context.policy,
        stats=stats,
        deadline=context.deadline,
    ):
        if not _matches(entry, name_pattern, path_pattern, kind):
            continue
        if len(entries) >= limit:
            over_limit = True
            break
        payload = entry.to_data()
        payload_bytes = _encoded_size(payload)
        if bytes_out + payload_bytes > max_output_bytes:
            over_limit = True
            break
        entries.append(payload)
        bytes_out += payload_bytes

    truncated = over_limit or stats.truncated
    return HandlerResult(
        data={
            "root": root,
            "entries": entries,
            "count": len(entries),
            "truncated": truncated,
        },
        truncated=truncated,
        skipped=stats.skipped,
        errors=stats.errors,
        bytes_out=bytes_out,
    )


# ---------------------------------------------------------------------------
# search_text (row 16)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _FileText:
    """One regular file decoded to lines, plus how much of it was read.

    ``incomplete`` means the input cap or the deadline stopped the read before
    EOF, so a hit after the cut was never seen. ``deadline_hit`` distinguishes
    "the whole budget is gone" (stop the call) from "this file was larger than
    its per-file cap" (keep searching other files).
    """

    lines: list[str]
    bytes_read: int
    incomplete: bool
    deadline_hit: bool


def search_text(context: DispatchContext) -> HandlerResult:
    """Return every line under ``root`` that matches ``query``.

    ``root`` has already passed the sandboxed-path validator, so it is
    absolute, normalized and symlink-free. The walk is the one ``find_paths``
    uses: breadth-first, deterministic, denied paths pruned (and counted in
    ``skipped``), symlinks reported but never followed, hidden entries omitted.
    Only regular files whose basename matches ``files_pattern`` are opened, and
    each is read with ``O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`` and
    ``fstat``-checked as a wiring guard against a raced replacement.

    ``regex`` selects between the query as a regular expression and
    ``re.escape(query)``; ``case_sensitive`` removes ``re.IGNORECASE``. The
    pattern is length-capped at :data:`MAX_QUERY_PATTERN_LENGTH` and an
    uncompilable regex is ``E_INVALID_ARGUMENT`` — never a raw ``re.error``.

    The result is ``{root, query, regex, case_sensitive, matches, count,
    files_searched, truncated}``; each match carries absolute ``path``,
    ``relative_path``, 1-based ``line`` and ``column``, the matched ``match``
    text, the whole ``text`` line, and up to ``context_lines`` neighbouring
    lines in ``before``/``after``.

    ``truncated`` is true when any budget stopped the answer: ``max_matches``,
    ``max_output_bytes``, ``max_visited``, the per-file ``max_input_bytes``,
    the 64 MiB total input budget, or the cooperative deadline. An expired
    deadline returns the hits collected so far instead of raising (plan section
    6), which is the one deliberate difference from ``find_paths``.
    """
    arguments = context.arguments
    root = _string_argument(arguments, "root")
    files_pattern = _pattern_argument(arguments, "files_pattern", DEFAULT_FILES_PATTERN)
    query = _query_argument(arguments, "query")
    regex = _bool_argument(arguments, "regex", False)
    case_sensitive = _bool_argument(arguments, "case_sensitive", False)
    context_lines = _bounded_int_argument(
        arguments,
        "context_lines",
        DEFAULT_CONTEXT_LINES,
        minimum=0,
        maximum=MAX_CONTEXT_LINES,
    )
    requested_matches = _positive_int_argument(arguments, "max_matches", DEFAULT_MAX_MATCHES)

    limits = context.limits
    max_matches = min(
        requested_matches,
        _positive_limit(limits, "max_matches", DEFAULT_MAX_MATCHES),
    )
    max_input_bytes = _positive_limit(limits, "max_input_bytes", DEFAULT_MAX_INPUT_BYTES)
    max_visited = _positive_limit(limits, "max_visited", DEFAULT_MAX_VISITED)
    max_depth = _positive_limit(limits, "max_depth", DEFAULT_MAX_DEPTH)
    max_output_bytes = _positive_limit(limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)

    pattern = _compile_query(query, regex=regex, case_sensitive=case_sensitive)
    deadline = context.deadline

    stats = WalkStats()
    matches: list[dict[str, object]] = []
    bytes_out = 0
    bytes_scanned = 0
    files_searched = 0
    truncated = False

    for entry in walk_tree(
        root,
        max_depth=max_depth,
        include_hidden=False,
        max_visited=max_visited,
        policy=context.policy,
        stats=stats,
        # The deadline is checked here, not inside the walker, because an
        # expired budget must return partial hits instead of raising.
        deadline=None,
    ):
        if _expired(deadline):
            truncated = True
            break
        if entry.kind != "file" or not match(files_pattern, entry.name):
            continue

        remaining_total = DEFAULT_MAX_TOTAL_INPUT_BYTES - bytes_scanned
        if remaining_total <= 0:
            truncated = True
            break
        budget = min(max_input_bytes, remaining_total)
        try:
            content = _read_text(entry.path, max_bytes=budget, deadline=deadline)
        except OSError:
            # A file that vanished or became unreadable between ``lstat`` and
            # ``open`` is counted, never silently dropped (finding M23).
            stats.errors += 1
            continue
        if content is None:
            # The fd was not a regular file: a raced replacement (FIFO, device).
            stats.errors += 1
            continue

        files_searched += 1
        bytes_scanned += content.bytes_read
        if content.incomplete:
            truncated = True

        stop = False
        for index, line in enumerate(content.lines):
            if _expired(deadline):
                truncated = True
                stop = True
                break
            for found in pattern.finditer(line):
                if len(matches) >= max_matches:
                    truncated = True
                    stop = True
                    break
                payload: dict[str, object] = {
                    "path": entry.path,
                    "relative_path": entry.relative_path,
                    "line": index + 1,
                    "column": found.start() + 1,
                    "match": found.group(0),
                    "text": line,
                    "before": content.lines[max(0, index - context_lines) : index],
                    "after": content.lines[index + 1 : index + 1 + context_lines],
                }
                payload_bytes = _encoded_size(payload)
                if bytes_out + payload_bytes > max_output_bytes:
                    truncated = True
                    stop = True
                    break
                matches.append(payload)
                bytes_out += payload_bytes
            if stop:
                break
        if stop or content.deadline_hit:
            break

    if stats.truncated:
        truncated = True
    return HandlerResult(
        data={
            "root": root,
            "query": query,
            "regex": regex,
            "case_sensitive": case_sensitive,
            "matches": matches,
            "count": len(matches),
            "files_searched": files_searched,
            "truncated": truncated,
        },
        truncated=truncated,
        skipped=stats.skipped,
        errors=stats.errors,
        bytes_out=bytes_out,
    )


def _read_text(
    path: str,
    *,
    max_bytes: int,
    deadline: Deadline | None,
) -> _FileText | None:
    """Read ``path`` lossily as UTF-8 and split it into lines.

    Returns ``None`` when the opened fd is not a regular file (a raced
    replacement). Reads at most ``max_bytes``; one extra byte is probed to tell
    "exactly at the cap" from "more follows", and that byte is discarded. The
    deadline is checked before each chunk; expiry stops the read and is
    reported through ``deadline_hit`` so the caller can return partial results
    with ``truncated: true`` (plan section 6).

    Line splitting follows ``read_file``: ``\\n`` only, a trailing ``\\r`` is
    kept, and a final line without a newline counts. When the read stopped
    before EOF, a trailing partial line is dropped because its completeness is
    unknowable.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        pieces: list[str] = []
        bytes_read = 0
        more_follows = False
        deadline_hit = False

        while bytes_read < max_bytes:
            if _expired(deadline):
                deadline_hit = True
                break
            chunk = os.read(fd, min(SEARCH_CHUNK_BYTES, max_bytes - bytes_read))
            if not chunk:
                break
            pieces.append(decoder.decode(chunk))
            bytes_read += len(chunk)
        else:
            # The loop ended because the byte budget was reached, not at EOF.
            more_follows = os.read(fd, 1) != b""
        if not more_follows and not deadline_hit:
            pieces.append(decoder.decode(b"", final=True))
    finally:
        os.close(fd)

    lines = "".join(pieces).split("\n")
    # Drop the empty tail of a trailing newline, or a partial line cut by the
    # byte cap / deadline whose completeness cannot be known.
    if lines and (lines[-1] == "" or more_follows or deadline_hit):
        lines.pop()
    return _FileText(
        lines=lines,
        bytes_read=bytes_read,
        incomplete=more_follows or deadline_hit,
        deadline_hit=deadline_hit,
    )


def _compile_query(query: str, *, regex: bool, case_sensitive: bool) -> re.Pattern[str]:
    """Compile the query in-process, turning ``re.error`` into a plan code.

    Literal mode escapes the query, so regex metacharacters are data. The
    compiled pattern is only ever applied to strings we decoded ourselves; it
    never reaches argv (plan T3).
    """
    source = query if regex else re.escape(query)
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        return re.compile(source, flags)
    except re.error:
        # The pattern itself is not echoed: detail names the argument instead.
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="invalid_regex",
            detail="query",
        ) from None


def _query_argument(arguments: Mapping[str, object], name: str) -> str:
    """Return a non-empty query no longer than the backtracking guard."""
    value = _string_argument(arguments, name)
    if len(value) > MAX_QUERY_PATTERN_LENGTH:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="query_too_long",
            detail=name,
        )
    return value


def _expired(deadline: Deadline | None) -> bool:
    """Return whether the cooperative budget is exhausted (``None`` never is)."""
    return deadline is not None and deadline.expired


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


def _matches(
    entry: WalkEntry,
    name_pattern: str,
    path_pattern: str | None,
    kind: str,
) -> bool:
    """Return whether ``entry`` satisfies the name, path and kind filters."""
    if kind != "any" and entry.kind != kind:
        return False
    if not match(name_pattern, entry.name):
        return False
    return path_pattern is None or match(path_pattern, entry.relative_path)


def _walk_entry(name: str, path: str, relative: str, info: os.stat_result) -> WalkEntry:
    """Build a :class:`WalkEntry` from one ``lstat`` result."""
    mode = info.st_mode
    return WalkEntry(
        name=name,
        path=path,
        relative_path=relative,
        kind=_ENTRY_TYPE_NAMES.get(stat.S_IFMT(mode), "other"),
        size=info.st_size,
        mtime=info.st_mtime,
        mode=mode,
        is_dir=stat.S_ISDIR(mode),
    )


def _encoded_size(payload: Mapping[str, object]) -> int:
    """Return the UTF-8 byte length of ``payload`` as the wire encoder writes it."""
    return len(json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _string_argument(arguments: Mapping[str, object], name: str) -> str:
    """Return a string argument or fail through the closed error enum."""
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_a_string", detail=name
        )
    return value


def _pattern_argument(
    arguments: Mapping[str, object],
    name: str,
    fallback: str,
) -> str:
    """Return a validated glob argument, or ``fallback`` when absent."""
    value = arguments.get(name)
    if value is None:
        return fallback
    return _check_pattern(value, name)


def _optional_pattern_argument(arguments: Mapping[str, object], name: str) -> str | None:
    """Return a validated glob argument, or ``None`` when absent."""
    value = arguments.get(name)
    if value is None:
        return None
    return _check_pattern(value, name)


def _check_pattern(value: object, name: str) -> str:
    """Validate one glob argument, keeping the rejection auditable.

    The policy matcher fails closed (it matches everything) when it sees an
    invalid pattern, which for a search filter would mean returning the whole
    tree. Re-validating here turns a wiring bug into ``E_INVALID_ARGUMENT``
    instead of an over-broad answer (glob spec section 3.2).
    """
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_a_string", detail=name
        )
    try:
        validate_pattern(value)
    except InvalidPattern:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="invalid_pattern", detail=name
        ) from None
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


#: Handlers this module contributes, keyed by logical catalog id. Row 17
#: extends the mapping; a host registers it with a ``HandlerRegistry``.
HANDLERS: Final[Mapping[str, Handler]] = {
    FIND_PATHS_HANDLER_ID: find_paths,
    SEARCH_TEXT_HANDLER_ID: search_text,
}
