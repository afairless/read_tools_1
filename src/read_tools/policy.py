"""Sandboxed path policy and denied-path glob matcher (plan sections 5.3, 7.2, 15).

This module owns the two lexical layers that every filesystem tool goes
through:

* the deny-list matcher specified by
  ``docs/research/denied-path-glob-semantics.md`` — a hand-written, iterative
  segment matcher. ``fnmatch``, ``glob``, ``pathlib`` and shell expansion are
  deliberately not used: their semantics differ (``*`` crossing ``/``, an
  implicit ``**/``, case folding), so the matcher is implemented from the
  specification rather than borrowed;
* the core of the ``sandboxed-path`` validator — ``~`` expansion, joining a
  relative path to ``{cwd}``, lexical normalization with ``normpath`` (never
  ``realpath``), a component-wise ``lstat`` walk that refuses *every* symlink,
  allowed-root containment, and deny matching on both the requested string and
  its normalized form.

Every refusal collapses to ``E_PATH_REFUSED`` at the envelope boundary (plan
R12). The precise cause travels in :attr:`PathRefused.reason` for the audit
record and ``cli --explain``; it never becomes the wire message.

The matcher is pure: no I/O, no resolution, no subprocess. The walk is the only
part that touches the filesystem, and it only calls ``lstat``.
"""

from __future__ import annotations

import errno
import logging
import os
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from string import ascii_letters, digits
from types import MappingProxyType

__all__ = [
    "MAX_PATH_LENGTH",
    "MAX_PATTERN_LENGTH",
    "DenyMatch",
    "InvalidPattern",
    "PathRefused",
    "Policy",
    "RefusalReason",
    "denies",
    "first_deny",
    "is_valid_pattern",
    "match",
    "validate_pattern",
]

#: Plan section 7.2 caps the requested path at 4096 characters.
MAX_PATH_LENGTH = 4096

#: The glob specification caps a pattern at 256 characters.
MAX_PATTERN_LENGTH = 256

_LOGGER = logging.getLogger(__name__)

#: Characters allowed in a pattern segment outside a character class. ``!`` is
#: absent on purpose: it is only a class-negation marker and has no literal
#: spelling (glob spec section 3.1).
_SEGMENT_CHARS = frozenset(ascii_letters + digits + "._*/?[]-,")

#: Characters allowed as a class member or range endpoint. Excludes ``/``,
#: ``]``, ``-`` and ``!`` (glob spec section 3.2); ``[`` is an ordinary member
#: inside a class and does not nest.
_CLASS_CHARS = frozenset(ascii_letters + digits + "._*?[,")


class InvalidPattern(ValueError):
    """A deny/glob pattern violates the specification in section 3.2."""


class RefusalReason(StrEnum):
    """The auditable cause of a :class:`PathRefused`.

    This is a closed set: the executor maps every member to the single wire
    code ``E_PATH_REFUSED`` and keeps the member for the audit record and
    ``cli --explain`` (plan R12).
    """

    EMPTY = "empty"
    TOO_LONG = "too_long"
    CONTROL_CHARACTER = "control_character"
    PARENT_SEGMENT = "parent_segment"
    NOT_FOUND = "not_found"
    PERMISSION_DENIED = "permission_denied"
    NOT_A_DIRECTORY = "not_a_directory"
    SYMLINK_COMPONENT = "symlink_component"
    LSTAT_FAILED = "lstat_failed"
    OUTSIDE_ALLOWED_ROOTS = "outside_allowed_roots"
    DENIED_PATTERN = "denied_pattern"


class PathRefused(ValueError):
    """A path failed the sandbox policy.

    ``reason`` is machine-readable and safe to audit. The exception text is
    deliberately short and never interpolates the path itself.
    """

    def __init__(self, reason: RefusalReason, *, detail: str | None = None) -> None:
        self.reason = reason
        self.detail = detail
        message = f"path refused: {reason.value}"
        if detail is not None:
            message = f"{message} ({detail})"
        super().__init__(message)


# ---------------------------------------------------------------------------
# Pattern validation (glob spec section 3.2, performed at catalog load)
# ---------------------------------------------------------------------------


def validate_pattern(pattern: str) -> str:
    """Return ``pattern`` unchanged if it is valid, else raise :class:`InvalidPattern`.

    Validation is lexical only and is shared by the deny list and the
    ``glob-pattern`` validator (plan section 7.2), so both speak exactly one
    pattern language.
    """
    if not isinstance(pattern, str):
        raise InvalidPattern("pattern must be a string")
    if not pattern:
        raise InvalidPattern("pattern is empty")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise InvalidPattern(f"pattern exceeds {MAX_PATTERN_LENGTH} characters")
    if pattern.startswith("-"):
        raise InvalidPattern("pattern must not start with '-'")

    # The leading '/' is optional and has no effect on anchoring (section 4).
    body = pattern[1:] if pattern.startswith("/") else pattern
    segments = body.split("/")
    if any(segment == "" for segment in segments):
        raise InvalidPattern("pattern contains an empty segment")
    for segment in segments:
        if segment == "..":
            raise InvalidPattern("pattern contains a '..' segment")
        _validate_segment(segment)
    return pattern


def is_valid_pattern(pattern: str) -> bool:
    """Return whether ``pattern`` satisfies the glob specification."""
    try:
        validate_pattern(pattern)
    except InvalidPattern:
        return False
    return True


def _validate_segment(segment: str) -> None:
    """Validate one ``/``-delimited pattern segment."""
    index = 0
    while index < len(segment):
        char = segment[index]
        if char == "!":
            raise InvalidPattern("'!' is only valid as the first character of a class")
        if char == "[":
            close = segment.find("]", index + 1)
            if close == -1:
                raise InvalidPattern("unclosed character class")
            _validate_class(segment[index + 1 : close])
            index = close + 1
            continue
        if char not in _SEGMENT_CHARS:
            raise InvalidPattern(f"character {char!r} is not allowed in a pattern")
        index += 1


def _validate_class(body: str) -> None:
    """Validate the text between ``[`` and the closing ``]``."""
    if not body:
        raise InvalidPattern("empty character class")
    if body.startswith("!"):
        body = body[1:]
        if not body:
            raise InvalidPattern("negated character class has no members")

    index = 0
    while index < len(body):
        char = body[index]
        if index + 1 < len(body) and body[index + 1] == "-":
            if index + 2 >= len(body):
                raise InvalidPattern("character class ends with a range dash")
            high = body[index + 2]
            if char not in _CLASS_CHARS or high not in _CLASS_CHARS:
                raise InvalidPattern("invalid character class range endpoint")
            if char > high:
                raise InvalidPattern("character class range is descending")
            index += 3
        else:
            if char not in _CLASS_CHARS:
                raise InvalidPattern(f"character {char!r} is not allowed in a class")
            index += 1


# ---------------------------------------------------------------------------
# Matcher (glob spec section 5, iterative and table-driven)
# ---------------------------------------------------------------------------


class _TokenKind(StrEnum):
    """The four token kinds of a pattern segment."""

    LITERAL = "literal"
    ANY = "any"
    STAR = "star"
    CLASS = "class"


@dataclass(frozen=True, slots=True)
class _ClassPattern:
    """One parsed character class."""

    negated: bool
    chars: frozenset[str]
    ranges: tuple[tuple[str, str], ...]

    def matches(self, char: str) -> bool:
        """Return whether ``char`` is in (or, when negated, out of) the class."""
        found = char in self.chars
        if not found:
            for low, high in self.ranges:
                if low <= char <= high:
                    found = True
                    break
        return found != self.negated


_EMPTY_CLASS = _ClassPattern(False, frozenset(), ())


@dataclass(frozen=True, slots=True)
class _Token:
    """One parsed token of a pattern segment."""

    kind: _TokenKind
    char: str = ""
    klass: _ClassPattern = _EMPTY_CLASS


def _parse_class(body: str) -> _ClassPattern:
    """Parse a validated class body into a :class:`_ClassPattern`."""
    negated = body.startswith("!")
    if negated:
        body = body[1:]
    chars: set[str] = set()
    ranges: list[tuple[str, str]] = []
    index = 0
    while index < len(body):
        if index + 1 < len(body) and body[index + 1] == "-":
            ranges.append((body[index], body[index + 2]))
            index += 3
        else:
            chars.add(body[index])
            index += 1
    return _ClassPattern(negated, frozenset(chars), tuple(ranges))


def _parse_segment(segment: str) -> tuple[_Token, ...]:
    """Parse a validated segment; ``**`` is handled by the caller as a segment."""
    tokens: list[_Token] = []
    index = 0
    while index < len(segment):
        char = segment[index]
        if char == "*":
            tokens.append(_Token(_TokenKind.STAR))
            index += 1
        elif char == "?":
            tokens.append(_Token(_TokenKind.ANY))
            index += 1
        elif char == "[":
            close = segment.find("]", index + 1)
            klass = _parse_class(segment[index + 1 : close])
            tokens.append(_Token(_TokenKind.CLASS, klass=klass))
            index = close + 1
        else:
            tokens.append(_Token(_TokenKind.LITERAL, char=char))
            index += 1
    return tuple(tokens)


def _token_matches(token: _Token, char: str) -> bool:
    """Return whether one non-star token consumes ``char``."""
    if token.kind is _TokenKind.LITERAL:
        return char == token.char
    if token.kind is _TokenKind.ANY:
        return True
    if token.kind is _TokenKind.CLASS:
        return token.klass.matches(char)
    return False  # pragma: no cover - STAR is handled by the caller


def _segment_matches(pattern: str, text: str) -> bool:
    """Match one pattern segment against one path segment.

    Iterative with a single backtrack point for ``*`` (glob spec section 5.4);
    no recursion, no I/O, no exceptions for any string.
    """
    tokens = _parse_segment(pattern)
    token_index = 0
    text_index = 0
    star_index = -1
    star_text_index = 0

    while text_index < len(text):
        if (
            token_index < len(tokens)
            and tokens[token_index].kind is not _TokenKind.STAR
            and _token_matches(tokens[token_index], text[text_index])
        ):
            token_index += 1
            text_index += 1
            continue
        if token_index < len(tokens) and tokens[token_index].kind is _TokenKind.STAR:
            star_index = token_index
            star_text_index = text_index
            token_index += 1
            continue
        if star_index >= 0:
            star_text_index += 1
            text_index = star_text_index
            token_index = star_index + 1
            continue
        return False

    while token_index < len(tokens) and tokens[token_index].kind is _TokenKind.STAR:
        token_index += 1
    return token_index == len(tokens)


def _tokenize(path: str) -> tuple[str, ...]:
    """Tokenize a path or pattern per glob spec section 5.3.

    One optional leading ``/`` is removed, the string is split on ``/``, and
    empty segments are discarded. ``.`` is kept as a literal segment; ``..``
    never reaches the matcher from a validated path.
    """
    body = path[1:] if path.startswith("/") else path
    return tuple(segment for segment in body.split("/") if segment)


def _match_segments(pattern_segments: tuple[str, ...], path_segments: tuple[str, ...]) -> bool:
    """Table-driven match with ``**`` spanning zero or more whole segments."""
    width = len(pattern_segments)
    previous = [False] * (width + 1)
    previous[0] = True
    for column in range(1, width + 1):
        previous[column] = previous[column - 1] and pattern_segments[column - 1] == "**"

    for path_segment in path_segments:
        current = [False] * (width + 1)
        for column in range(1, width + 1):
            pattern_segment = pattern_segments[column - 1]
            if pattern_segment == "**":
                current[column] = current[column - 1] or previous[column]
            else:
                current[column] = previous[column - 1] and _segment_matches(
                    pattern_segment, path_segment
                )
        previous = current
    return previous[width]


def match(pattern: str, path: str) -> bool:
    """Return whether ``pattern`` accepts the whole ``path`` string.

    A single string is matched; the two-string rule (requested and normalized)
    lives in :func:`first_deny` / :func:`denies`. An invalid pattern fails
    closed: it matches everything and logs an internal error, because the
    catalog loader rejects invalid patterns before they can reach dispatch
    (glob spec section 3.2).
    """
    try:
        validate_pattern(pattern)
    except InvalidPattern:
        _LOGGER.error("invalid deny pattern at match time; failing closed")
        return True
    return _match_segments(_tokenize(pattern), _tokenize(path))


# ---------------------------------------------------------------------------
# Deny list (glob spec section 5.5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DenyMatch:
    """Diagnostics for the first pattern that denied a path.

    ``form`` is ``"raw"`` or ``"normalized"`` and only affects ``--explain``
    output; the verdict is the same either way.
    """

    index: int
    pattern: str
    form: str


def first_deny(path: str, patterns: Iterable[str]) -> DenyMatch | None:
    """Return the first denying pattern, or ``None`` if the path is allowed.

    Patterns are tried in list order and, for each pattern, the requested
    string is tried before its ``normpath`` form, so diagnostics are
    deterministic (glob spec section 5.5). The list is a union: any hit denies.
    """
    normalized = os.path.normpath(path)
    for index, pattern in enumerate(patterns):
        if match(pattern, path):
            return DenyMatch(index, pattern, "raw")
        if normalized != path and match(pattern, normalized):
            return DenyMatch(index, pattern, "normalized")
    return None


def denies(path: str, patterns: Iterable[str]) -> bool:
    """Return whether any pattern in ``patterns`` denies ``path``."""
    return first_deny(path, patterns) is not None


# ---------------------------------------------------------------------------
# Policy object and component-wise path validation (plan section 7.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Policy:
    """The sandbox policy a catalog contributes to every dispatch.

    ``allowed_roots`` and ``cwd`` are normalized lexically at construction;
    ``denied_paths`` is validated with :func:`validate_pattern`, so an invalid
    catalog pattern cannot silently become a never-matching rule. ``cwd`` is
    the resolved ``{cwd}`` placeholder: relative requests join it, and it is
    normally one of the allowed roots.

    ``child_env`` is the catalog's explicit child environment (plan section
    5.3). It lives here rather than on the executor because it is part of the
    policy a handler must obey: ``command_available`` searches
    ``child_env["PATH"]`` and nothing else, so the host's own ``PATH`` can
    never widen what a call sees. The loader already rejects ``/bin``,
    ``/sbin`` and ``/lib`` in that value; the mapping is frozen here so a
    handler cannot mutate the policy it was given.

    ``denied_env_patterns`` is the catalog's best-effort environment-name
    filter (plan section 5.3). It lives on the policy for the same reason as
    ``child_env``: ``list_env_names`` and ``read_env_var`` must filter names
    with exactly the patterns the catalog declared, and a handler must not
    reach back into a catalog document to look them up. Patterns are kept in
    declaration order because ``match`` fails closed on an invalid pattern
    and the first hit is what diagnostics report.
    """

    allowed_roots: tuple[str, ...]
    denied_paths: tuple[str, ...] = ()
    cwd: str = field(default_factory=os.getcwd)
    child_env: Mapping[str, str] = field(default_factory=dict)
    denied_env_patterns: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Normalize roots/cwd and reject unsafe or invalid policy data."""
        roots = tuple(_normalize_root(root) for root in self.allowed_roots)
        if not roots:
            raise ValueError("policy requires at least one allowed root")
        patterns = tuple(self.denied_paths)
        for pattern in patterns:
            validate_pattern(pattern)
        env_patterns = tuple(self.denied_env_patterns)
        if any(not isinstance(pattern, str) for pattern in env_patterns):
            raise ValueError("denied_env_patterns must contain strings")
        object.__setattr__(self, "allowed_roots", roots)
        object.__setattr__(self, "denied_paths", patterns)
        object.__setattr__(self, "cwd", _normalize_cwd(self.cwd))
        object.__setattr__(self, "child_env", _normalize_child_env(self.child_env))
        object.__setattr__(self, "denied_env_patterns", env_patterns)

    def denies(self, path: str) -> bool:
        """Return whether this policy's deny list refuses ``path``."""
        return denies(path, self.denied_paths)

    def first_deny(self, path: str) -> DenyMatch | None:
        """Return the first deny-list match for ``path``, if any."""
        return first_deny(path, self.denied_paths)

    def validate_path(self, path: str) -> str:
        """Validate ``path`` and return the normalized, symlink-free string.

        The returned string is what a handler opens: it is absolute,
        ``normpath``-normalized, and every component was ``lstat``-checked as a
        non-symlink. ``realpath`` is never called (plan R5/P8).
        """
        if not isinstance(path, str):
            raise TypeError("path must be a string")
        if not path:
            raise PathRefused(RefusalReason.EMPTY)
        if len(path) > MAX_PATH_LENGTH:
            raise PathRefused(RefusalReason.TOO_LONG)
        for char in path:
            if ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F:
                raise PathRefused(RefusalReason.CONTROL_CHARACTER)
        if ".." in path.split("/"):
            raise PathRefused(RefusalReason.PARENT_SEGMENT)

        expanded = os.path.expanduser(path)
        raw = expanded if os.path.isabs(expanded) else os.path.join(self.cwd, expanded)
        normalized = _collapse_leading_slashes(os.path.normpath(raw))

        self._walk_components(normalized)
        if not self._within_allowed_root(normalized):
            raise PathRefused(RefusalReason.OUTSIDE_ALLOWED_ROOTS)

        denial = first_deny(raw, self.denied_paths)
        if denial is not None:
            raise PathRefused(
                RefusalReason.DENIED_PATTERN,
                detail=f"pattern[{denial.index}]",
            )
        return normalized

    def _walk_components(self, path: str) -> None:
        """``lstat`` every component from ``/``; refuse any symlink or non-dir."""
        parts = tuple(part for part in path.split("/") if part)
        current = os.sep
        for index, part in enumerate(parts):
            current = os.path.join(current, part)
            try:
                info = os.lstat(current)
            except OSError as exc:
                raise PathRefused(_reason_for_os_error(exc)) from exc
            if stat.S_ISLNK(info.st_mode):
                raise PathRefused(RefusalReason.SYMLINK_COMPONENT)
            if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise PathRefused(RefusalReason.NOT_A_DIRECTORY)

    def _within_allowed_root(self, path: str) -> bool:
        """Return whether ``path`` is contained by any normalized allowed root."""
        return any(os.path.commonpath((path, root)) == root for root in self.allowed_roots)


def _normalize_root(root: str) -> str:
    """Expand and normalize one allowed root without resolving symlinks."""
    if not isinstance(root, str) or not root:
        raise ValueError("allowed root must be a non-empty string")
    expanded = os.path.expanduser(root)
    if not os.path.isabs(expanded):
        raise ValueError("allowed root must be absolute")
    normalized = _collapse_leading_slashes(os.path.normpath(expanded))
    if normalized == os.sep:
        raise ValueError("allowed root must not be the filesystem root")
    return normalized


def _normalize_child_env(child_env: Mapping[str, str]) -> Mapping[str, str]:
    """Return a read-only copy of the catalog's explicit child environment.

    Only string keys and values are accepted; a non-mapping is a catalog bug,
    not something a handler may discover halfway through a search. An empty
    mapping is valid and means "no child environment configured". A read-only
    proxy keeps a handler from mutating the policy it was given.
    """
    if not isinstance(child_env, Mapping):
        raise ValueError("child_env must be a mapping")
    frozen: dict[str, str] = {}
    for key, value in child_env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("child_env keys and values must be strings")
        frozen[key] = value
    return MappingProxyType(frozen)


def _normalize_cwd(cwd: str) -> str:
    """Return an absolute, normalized ``{cwd}`` placeholder value."""
    if not isinstance(cwd, str) or not cwd:
        raise ValueError("cwd must be a non-empty string")
    if not os.path.isabs(cwd):
        cwd = os.path.abspath(cwd)
    return _collapse_leading_slashes(os.path.normpath(cwd))


def _collapse_leading_slashes(path: str) -> str:
    """Collapse a POSIX double-leading-slash to one root slash.

    ``normpath`` preserves exactly two leading slashes on POSIX; the kernel
    treats them like one. Collapsing keeps the returned string identical to the
    string the component walk actually visited.
    """
    if path.startswith("//"):
        return "/" + path.lstrip("/")
    return path


_ERRNO_REASONS: Mapping[int, RefusalReason] = {
    errno.ENOENT: RefusalReason.NOT_FOUND,
    errno.EACCES: RefusalReason.PERMISSION_DENIED,
    errno.EPERM: RefusalReason.PERMISSION_DENIED,
    errno.ENOTDIR: RefusalReason.NOT_A_DIRECTORY,
    errno.ELOOP: RefusalReason.SYMLINK_COMPONENT,
}


def _reason_for_os_error(exc: OSError) -> RefusalReason:
    """Map an ``lstat`` failure to an auditable refusal reason."""
    if exc.errno is None:
        return RefusalReason.LSTAT_FAILED
    return _ERRNO_REASONS.get(exc.errno, RefusalReason.LSTAT_FAILED)
