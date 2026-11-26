"""Native search handlers (plan section 6, family 2).

Row 15 implements ``find_paths`` and the shared directory walker; row 16 adds
``search_text`` on the same walker and row 17 adds ``command_available``, each
extending :data:`HANDLERS`.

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

import json
import os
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
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_MAX_VISITED",
    "FIND_KINDS",
    "FIND_PATHS_HANDLER_ID",
    "HANDLERS",
    "WalkEntry",
    "WalkStats",
    "find_paths",
    "walk_tree",
]

#: Logical handler id of the catalog's ``find_paths`` tool (plan section 5.1).
FIND_PATHS_HANDLER_ID: Final = "filesystem.find_paths"

#: Plan section 6: the closed ``kind`` enum and its default.
FIND_KINDS: Final[tuple[str, ...]] = ("file", "dir", "symlink", "any")
DEFAULT_KIND: Final = "any"

#: Fallbacks used when a context carries no merged limit for a key. The values
#: mirror plan section 5.4's ``limits_defaults``.
DEFAULT_MAX_ENTRIES: Final = 1000
DEFAULT_MAX_VISITED: Final = 50000
DEFAULT_MAX_DEPTH: Final = 8
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144

#: The default ``name_pattern``. A bare ``*`` accepts every basename, so an
#: omitted pattern narrows nothing and the other parameters still apply.
DEFAULT_NAME_PATTERN: Final = "*"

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


#: Handlers this module contributes, keyed by logical catalog id. Rows 16-17
#: extend the mapping; a host registers it with a ``HandlerRegistry``.
HANDLERS: Final[Mapping[str, Handler]] = {
    FIND_PATHS_HANDLER_ID: find_paths,
}
