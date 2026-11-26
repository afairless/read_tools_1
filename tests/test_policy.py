"""Tests for ``read_tools.policy`` (plan sections 5.3, 7.2, 15, TODO row 6).

The tests are organised around the three contracts the module owns:

* the 20-row decision table of ``docs/research/denied-path-glob-semantics.md``,
  copied verbatim and evaluated as ``match(pattern, S_raw) or
  match(pattern, normpath(S_raw))``;
* the pattern-validation rules of that document's section 3.2, including the
  fail-closed behaviour of a matcher handed an invalid pattern;
* the component-wise ``lstat`` walk of plan section 7.2: no ``realpath``, no
  symlink component, no path outside an allowed root, and deny matching on both
  the requested and the normalized string.

The fixture tree under ``tests/fixtures/sandbox/`` is the symlink corpus. Its
links are committed on purpose: ``link_in_root``, ``link_escape``,
``link_dangling``, ``linked_dir``, ``link_dir_escape``, ``link_to_env`` and
``link_chain`` cover in-root, escaping, dangling, directory and chained links.
"""

from __future__ import annotations

import errno
import logging
import os
import re
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import cast

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from read_tools.policy import (
    MAX_PATH_LENGTH,
    MAX_PATTERN_LENGTH,
    DenyMatch,
    InvalidPattern,
    PathRefused,
    Policy,
    RefusalReason,
    denies,
    first_deny,
    is_valid_pattern,
    match,
    validate_pattern,
)

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "sandbox"
ROOT = FIXTURE_DIR / "root"
OUTSIDE = FIXTURE_DIR / "outside"
POLICY_SOURCE = Path(__file__).resolve().parent.parent / "src" / "read_tools" / "policy.py"

#: The normative 20-row table of the glob specification, copied verbatim.
#: ``True`` means DENY (the pattern matches), ``False`` means ALLOW.
DENIED_PATH_GLOB_CASES = [
    ("**/.ssh/**", "/home/alice/.ssh/id_ed25519", True),
    ("**/.ssh/**", "/home/alice/.ssh", True),
    ("**/.ssh/**", "/home/alice/.ssh_backup/key", False),
    ("/etc/shadow*", "/etc/shadow", True),
    ("/etc/shadow*", "/etc/shadow/backup", False),
    ("/etc/shadow*", "/home/alice/etc/shadow", False),
    ("**/*.pem", "/etc/ssl/certs/site.pem", True),
    ("/proc/**/environ", "/proc/environ", True),
    ("/proc/**/environ", "/proc/1/task/2/environ", True),
    ("/proc/**/environ", "/proc/1/myenviron", False),
    ("/dev/**", "/dev", True),
    ("/dev/**", "/dev/disk/by-id/ata-X", True),
    ("**/*env", "/srv/app/.env", True),
    ("**/.git-credentials", "/home/alice/.GIT-CREDENTIALS", False),
    ("/etc/sudoers.d/**", "/etc/./sudoers.d/extra", True),
    ("/etc/shadow*", "/etc/shadow/", True),
    ("**/id_r[s-z]a", "/home/alice/keys/id_rsa", True),
    ("/etc/passw?", "/etc/passwd", True),
    ("/etc/passw?", "/etc/passwdd", False),
    ("**/file[!0-9].log", "/srv/a/filex.log", True),
]

VALID_PATTERNS = (
    "**",
    "/**",
    "*",
    "/etc/shadow",
    "etc/shadow",
    "/etc/*.conf",
    "/etc/?.conf",
    "/etc/[a-z]*",
    "/etc/[!0-9].conf",
    "/etc/[a-z0-9._]",
    "/etc/[!a-c]",
    "/etc/[a-a]",
    "/etc/[[]",
    "/etc/[?]",
    "/etc/[*]",
    "/etc/[a[b]",
    "/etc/a]b",
    "/etc/a-b",
    "/etc/a,b",
    "/etc/.",
    "/etc/./shadow",
    "**/.ssh/**",
    "/proc/**/environ",
    "/dev/**",
    "a" * MAX_PATTERN_LENGTH,
)

INVALID_PATTERNS = (
    "",
    "/",
    "/etc/",
    "/etc//shadow",
    "//etc",
    "/etc/[a",
    "/etc/[",
    "/etc/[]",
    "/etc/[z-a]",
    "/etc/[a-b-c]",
    "/etc/[a-]",
    "/etc/[-a]",
    "/etc/[a--b]",
    "/etc/[a!]",
    "/etc/[a/b]",
    "/etc/[!]",
    "[]]",
    "[!]]",
    "/etc/..",
    "~/.ssh/**",
    "/etc/{shadow,gshadow}",
    "/etc/\\*",
    "-rf",
    "**!",
    "!",
    "a!b",
    "/etc/a b",
    "/etc/a\tb",
    "/etc/a\nb",
    "/etc/a\x00b",
    "/etc/é",
    "/etc/a;b",
    "/etc/a$b",
    "/etc/a`b",
    "/etc/a|b",
    "/etc/a&b",
    "/etc/a>b",
    "/etc/a<b",
    "/etc/a(b",
    "/etc/a)b",
    "/etc/a{b",
    "/etc/a}b",
    "/etc/a^b",
    "/etc/a:b",
    "/etc/a=b",
    "a" * (MAX_PATTERN_LENGTH + 1),
)

_LITERAL_SEGMENT = st.text(alphabet="abcXYZ019_-", min_size=1, max_size=6)
_WILDCARD_SEGMENT = st.sampled_from(
    (
        "*",
        "?",
        "**",
        "[a-z]",
        "[!0-9]",
        "*.log",
        "a*b",
        "file[0-9].txt",
        "[[]",
        "[?]",
        "[*]",
    )
)
_VALID_PATTERN = st.lists(
    st.one_of(_LITERAL_SEGMENT, _WILDCARD_SEGMENT), min_size=1, max_size=5
).map(lambda segments: "/" + "/".join(segments))
_PATH_SEGMENT = st.text(alphabet="abcXYZ019_.-", min_size=1, max_size=5)


def make_policy(*patterns: str, root: Path = ROOT, cwd: Path | None = None) -> Policy:
    """Build a policy rooted at ``root`` with the given deny patterns."""
    return Policy(
        allowed_roots=(str(root),),
        denied_paths=patterns,
        cwd=str(cwd if cwd is not None else root),
    )


# ---------------------------------------------------------------------------
# Glob specification section 7: the 20-row decision table
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("pattern", "path", "expected"), DENIED_PATH_GLOB_CASES)
def test_denied_path_glob_decision_table(pattern: str, path: str, expected: bool) -> None:
    """Every normative row is reproduced exactly, as the spec requires."""
    verdict = match(pattern, path) or match(pattern, os.path.normpath(path))
    assert verdict is expected
    assert denies(path, (pattern,)) is expected


def test_decision_table_has_exactly_twenty_rows() -> None:
    """Adding a row means changing the specification version."""
    assert len(DENIED_PATH_GLOB_CASES) == 20


# ---------------------------------------------------------------------------
# Pattern validation (glob spec section 3.2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pattern", VALID_PATTERNS)
def test_valid_patterns_are_accepted(pattern: str) -> None:
    """The grammar's accepted forms round-trip unchanged."""
    assert validate_pattern(pattern) == pattern
    assert is_valid_pattern(pattern) is True
    assert isinstance(match(pattern, "/a/b/c"), bool)


@pytest.mark.parametrize("pattern", INVALID_PATTERNS)
def test_invalid_patterns_are_rejected(pattern: str) -> None:
    """Every invalid spelling from the spec's negative list is rejected."""
    assert is_valid_pattern(pattern) is False
    with pytest.raises(InvalidPattern):
        validate_pattern(pattern)


def test_non_string_pattern_is_rejected() -> None:
    """The validator is total over its declared input, not over objects."""
    with pytest.raises(InvalidPattern):
        validate_pattern(cast(str, 123))


def test_pattern_length_boundary() -> None:
    """Exactly 256 characters is valid; 257 is not."""
    assert is_valid_pattern("a" * MAX_PATTERN_LENGTH) is True
    assert is_valid_pattern("a" * (MAX_PATTERN_LENGTH + 1)) is False


# ---------------------------------------------------------------------------
# Matcher semantics (glob spec section 5)
# ---------------------------------------------------------------------------


def test_anchoring_is_at_the_filesystem_root() -> None:
    """A leading slash is optional, but there is no implicit ``**/`` prefix."""
    assert match("etc/shadow", "/etc/shadow") is True
    assert match("/etc/shadow", "/etc/shadow") is True
    assert match("etc/shadow", "/home/alice/etc/shadow") is False
    assert match("**/etc/shadow", "/home/alice/etc/shadow") is True


def test_star_matches_empty_runs_and_dotfiles_but_not_slashes() -> None:
    """``*`` is segment-scoped, may match nothing, and has no dotfile exception."""
    assert match("/etc/shadow*", "/etc/shadow") is True
    assert match("/etc/*shadow", "/etc/shadow") is True
    assert match("/srv/app/*", "/srv/app/.env") is True
    assert match("/etc/*", "/etc/ssl/x") is False


def test_double_star_matches_zero_or_more_whole_segments() -> None:
    """A standalone ``**`` segment is a Kleene star over path segments."""
    assert match("/proc/**/environ", "/proc/environ") is True
    assert match("/proc/**/environ", "/proc/1/environ") is True
    assert match("/proc/**/environ", "/proc/1/task/2/environ") is True
    assert match("/dev/**", "/dev") is True
    assert match("/dev/**", "/dev/") is True
    assert match("/dev/**", "/dev/disk/by-id/ata-X") is True
    assert match("/dev/**", "/devx") is False
    assert match("**", "/") is True
    assert match("**", "") is True
    assert match("/**", "/") is True
    assert match("*", "/") is False


def test_double_star_consumes_whole_segments_only() -> None:
    """``**`` never matches part of a segment."""
    assert match("/proc/**/environ", "/proc/1/myenviron") is False
    assert match("/proc/**/environ", "/proc/myenviron") is False


def test_adjacent_double_star_segments_are_valid() -> None:
    """Two adjacent ``**`` segments are redundant but legal."""
    assert match("/a/**/**/b", "/a/b") is True
    assert match("/a/**/**/b", "/a/x/y/b") is True


def test_double_star_inside_a_segment_is_an_ordinary_star() -> None:
    """Only an entire ``**`` segment is special."""
    assert match("/a/***", "/a/xyz") is True
    assert match("/a/***", "/a/x/y") is False
    assert match("/a/**foo", "/a/xxfoo") is True
    assert match("/a/a**b", "/a/axxb") is True


def test_question_mark_consumes_exactly_one_code_point() -> None:
    """``?`` is one Python code point, not one byte."""
    assert match("/etc/passw?", "/etc/passwd") is True
    assert match("/etc/passw?", "/etc/passw") is False
    assert match("/etc/passw?", "/etc/passwdd") is False
    assert match("/tmp/?", "/tmp/é") is True
    assert match("/tmp/??", "/tmp/éé") is True
    assert match("/tmp/?", "/tmp/ab") is False


def test_question_mark_does_not_cross_a_segment_boundary() -> None:
    """``/`` is structural and is never consumed by ``?``."""
    assert match("/a?b", "/a/b") is False


def test_character_classes_sets_ranges_and_negation() -> None:
    """Classes match exactly one character and support ranges and negation."""
    assert match("/etc/[a-c]", "/etc/b") is True
    assert match("/etc/[a-c]", "/etc/d") is False
    assert match("/etc/[!a-c]", "/etc/d") is True
    assert match("/etc/[!a-c]", "/etc/b") is False
    assert match("/etc/[[]", "/etc/[") is True
    assert match("/etc/[?]", "/etc/?") is True
    assert match("/etc/[?]", "/etc/x") is False
    assert match("/etc/[*]", "/etc/*") is True
    assert match("/etc/[a[b]", "/etc/[") is True


def test_class_never_matches_a_slash() -> None:
    """Class matching is segment-scoped, so a slash cannot be a member."""
    assert match("/a[!x]b", "/a/b") is False


def test_literal_hyphen_and_closing_bracket_outside_a_class() -> None:
    """``-`` and ``]`` are ordinary literals outside a class."""
    assert match("/etc/a-b", "/etc/a-b") is True
    assert match("/etc/a]b", "/etc/a]b") is True


def test_dot_segments_in_patterns_are_literal() -> None:
    """Patterns are never normalized, so a ``.`` segment must be written in the path."""
    assert match("/etc/./shadow", "/etc/./shadow") is True
    assert match("/etc/./shadow", "/etc/shadow") is False


def test_matching_is_case_sensitive() -> None:
    """No ``normcase`` and no case folding is applied."""
    assert match("**/.git-credentials", "/home/alice/.GIT-CREDENTIALS") is False
    assert match("/etc/shadow", "/ETC/shadow") is False


def test_matching_is_code_point_exact() -> None:
    """No Unicode normalization is applied to either side."""
    assert match("/tmp/e", "/tmp/é") is False
    assert match("/tmp/*", "/tmp/" + unicodedata.normalize("NFD", "café")) is True


def test_star_backtracking_finds_a_later_match() -> None:
    """The iterative matcher backtracks a star when a later token needs the text."""
    assert match("/a*b*c", "/aXbYc") is True
    assert match("/a*b*c", "/abc") is True
    assert match("/a*b*c", "/aXbY") is False
    assert match("/a*b*c", "/ac") is False
    assert match("/a*b", "/a") is False
    assert match("/a*b", "/ab") is True
    assert match("/a*", "/a") is True
    assert match("/a*", "/abc") is True


def test_invalid_pattern_fails_closed(caplog: pytest.LogCaptureFixture) -> None:
    """Defence in depth: an invalid pattern denies rather than never-matching."""
    with caplog.at_level(logging.ERROR, logger="read_tools.policy"):
        assert match("/etc/[a", "/etc/shadow") is True
        assert match("", "/etc/shadow") is True
    assert "failing closed" in caplog.text


# ---------------------------------------------------------------------------
# Deny-list evaluation (glob spec section 5.5)
# ---------------------------------------------------------------------------


def test_deny_list_is_a_union() -> None:
    """Any matching pattern denies; there are no allow rules."""
    patterns = ("**/.ssh/**", "**/*.pem")
    assert denies("/home/alice/.ssh/id_ed25519", patterns) is True
    assert denies("/etc/ssl/certs/site.pem", patterns) is True
    assert denies("/srv/app/readme.txt", patterns) is False


def test_empty_deny_list_denies_nothing() -> None:
    """An empty deny list is a valid policy input."""
    assert denies("/etc/shadow", ()) is False
    assert first_deny("/etc/shadow", ()) is None


def test_first_deny_reports_index_pattern_and_form() -> None:
    """Diagnostics are deterministic: list order, then raw before normalized."""
    patterns = ("/etc/shadow*", "**/.ssh/**")
    assert first_deny("/etc/shadow", patterns) == DenyMatch(0, "/etc/shadow*", "raw")
    assert first_deny("/etc/./shadow", patterns) == DenyMatch(0, "/etc/shadow*", "normalized")
    assert first_deny("/home/alice/.ssh/id_ed25519", patterns) == DenyMatch(1, "**/.ssh/**", "raw")
    assert first_deny("/srv/app/readme.txt", patterns) is None


def test_denies_short_circuits_on_the_first_match() -> None:
    """A later pattern is not consulted after a hit."""

    class TrackingPatterns:
        def __init__(self, patterns: tuple[str, ...]) -> None:
            self.patterns = patterns
            self.seen: list[str] = []

        def __iter__(self) -> Iterator[str]:
            for pattern in self.patterns:
                self.seen.append(pattern)
                yield pattern

    tracked = TrackingPatterns(("**/.ssh/**", "/etc/shadow*"))
    assert denies("/home/alice/.ssh/id_ed25519", tracked) is True
    assert tracked.seen == ["**/.ssh/**"]


def test_denies_normalizes_leading_double_slash() -> None:
    """Tokenization discards the empty segment produced by a leading ``//``."""
    assert denies("//etc/shadow", ("/etc/shadow",)) is True


# ---------------------------------------------------------------------------
# Policy construction
# ---------------------------------------------------------------------------


def test_policy_normalizes_roots_and_cwd() -> None:
    """Roots and ``{cwd}`` are normalized lexically, without resolving symlinks."""
    policy = Policy(
        allowed_roots=(str(ROOT) + "/./",),
        cwd=str(ROOT / "sub") + "/./",
    )
    assert policy.allowed_roots == (str(ROOT),)
    assert policy.cwd == str(ROOT / "sub")


def test_policy_rejects_empty_allowed_roots() -> None:
    """A policy without a root would allow nothing and is a configuration error."""
    with pytest.raises(ValueError, match="at least one allowed root"):
        Policy(allowed_roots=())


@pytest.mark.parametrize("root", ["", "relative/path", "/", "//"])
def test_policy_rejects_unsafe_allowed_roots(root: str) -> None:
    """Roots must be non-empty, absolute and not the filesystem root."""
    with pytest.raises(ValueError):
        Policy(allowed_roots=(root,))


def test_policy_rejects_non_string_allowed_root() -> None:
    """A non-string root is a configuration error, not a silent skip."""
    with pytest.raises(ValueError):
        Policy(allowed_roots=(cast(str, 123),))


@pytest.mark.parametrize("cwd", ["", cast(str, 123)])
def test_policy_rejects_invalid_cwd(cwd: str) -> None:
    """``{cwd}`` must be a non-empty string."""
    with pytest.raises(ValueError):
        Policy(allowed_roots=(str(ROOT),), cwd=cwd)


def test_policy_makes_relative_cwd_absolute() -> None:
    """A relative ``{cwd}`` is resolved against the process working directory."""
    policy = Policy(allowed_roots=(str(ROOT),), cwd="relative")
    assert policy.cwd == os.path.abspath("relative")


def test_policy_rejects_invalid_deny_pattern() -> None:
    """An invalid deny pattern is a policy error, never a never-matching rule."""
    with pytest.raises(InvalidPattern):
        Policy(allowed_roots=(str(ROOT),), denied_paths=("",))


def test_policy_denies_and_first_deny_delegate_to_the_list() -> None:
    """The policy object exposes the same union semantics as the functions."""
    policy = make_policy("**/.ssh/**")
    assert policy.denies(str(ROOT / ".ssh" / "id_ed25519")) is True
    hit = policy.first_deny(str(ROOT / ".ssh" / "id_ed25519"))
    assert hit == DenyMatch(0, "**/.ssh/**", "raw")
    assert policy.denies(str(ROOT / "public.txt")) is False
    assert policy.first_deny(str(ROOT / "public.txt")) is None


# ---------------------------------------------------------------------------
# Component-wise path validation (plan section 7.2)
# ---------------------------------------------------------------------------


def test_validate_path_accepts_regular_file_directory_and_root() -> None:
    """An existing non-symlink path inside an allowed root is returned normalized."""
    policy = make_policy()
    assert policy.validate_path(str(ROOT / "public.txt")) == str(ROOT / "public.txt")
    assert policy.validate_path(str(ROOT / "empty_dir")) == str(ROOT / "empty_dir")
    assert policy.validate_path(str(ROOT)) == str(ROOT)


def test_validate_path_accepts_a_relative_path() -> None:
    """A relative path joins ``{cwd}`` before normalization."""
    policy = make_policy(cwd=ROOT)
    assert policy.validate_path("sub/nested.txt") == str(ROOT / "sub" / "nested.txt")


def test_validate_path_expands_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """``~`` is expanded before the walk; patterns are never expanded."""
    monkeypatch.setenv("HOME", str(ROOT))
    policy = make_policy(cwd=ROOT)
    assert policy.validate_path("~/public.txt") == str(ROOT / "public.txt")
    assert policy.validate_path("~") == str(ROOT)


def test_validate_path_normalizes_dot_and_redundant_slashes() -> None:
    """``.`` and redundant slashes are normalized lexically, not resolved."""
    policy = make_policy()
    expected = str(ROOT / "public.txt")
    assert policy.validate_path(str(ROOT) + "/./public.txt") == expected
    assert policy.validate_path(str(ROOT) + "//public.txt") == expected
    assert policy.validate_path("//" + str(ROOT).lstrip("/") + "/public.txt") == expected


def test_validate_path_accepts_any_of_several_allowed_roots() -> None:
    """Containment succeeds when any configured root contains the path."""
    policy = Policy(allowed_roots=(str(OUTSIDE), str(ROOT)), cwd=str(ROOT))
    assert policy.validate_path(str(ROOT / "public.txt")) == str(ROOT / "public.txt")


@pytest.mark.parametrize("path", ["", "/" + "a" * MAX_PATH_LENGTH])
def test_validate_path_rejects_empty_and_oversized_paths(path: str) -> None:
    """The requested path must be non-empty and at most 4096 characters."""
    expected = RefusalReason.EMPTY if path == "" else RefusalReason.TOO_LONG
    with pytest.raises(PathRefused) as exc:
        make_policy().validate_path(path)
    assert exc.value.reason is expected


@pytest.mark.parametrize(
    "path", ["/tmp/\x00", "/tmp/a\nb", "/tmp/a\tb", "/tmp/a\x7fb", "/tmp/a\x85b"]
)
def test_validate_path_rejects_control_characters(path: str) -> None:
    """NUL, newline, tab, DEL and C1 controls are refused before any filesystem access."""
    with pytest.raises(PathRefused) as exc:
        make_policy().validate_path(path)
    assert exc.value.reason is RefusalReason.CONTROL_CHARACTER


@pytest.mark.parametrize(
    "path",
    [str(ROOT / ".."), "../etc/passwd", "/etc/../shadow", "/etc/.."],
)
def test_validate_path_rejects_parent_segments_before_resolution(path: str) -> None:
    """``..`` is rejected before ``expanduser``/``normpath`` can hide it."""
    with pytest.raises(PathRefused) as exc:
        make_policy().validate_path(path)
    assert exc.value.reason is RefusalReason.PARENT_SEGMENT


def test_validate_path_rejects_path_outside_allowed_roots() -> None:
    """An existing, symlink-free path outside every root is still refused."""
    with pytest.raises(PathRefused) as exc:
        make_policy().validate_path(str(OUTSIDE / "secret.txt"))
    assert exc.value.reason is RefusalReason.OUTSIDE_ALLOWED_ROOTS


def test_validate_path_rejects_missing_path() -> None:
    """The final component must exist."""
    with pytest.raises(PathRefused) as exc:
        make_policy().validate_path(str(ROOT / "missing.txt"))
    assert exc.value.reason is RefusalReason.NOT_FOUND


def test_validate_path_rejects_non_directory_intermediate_component() -> None:
    """Every component except the last must be a directory."""
    with pytest.raises(PathRefused) as exc:
        make_policy().validate_path(str(ROOT / "public.txt" / "child"))
    assert exc.value.reason is RefusalReason.NOT_A_DIRECTORY


@pytest.mark.parametrize(
    "path",
    [
        str(ROOT / "link_in_root"),
        str(ROOT / "link_escape"),
        str(ROOT / "link_dangling"),
        str(ROOT / "link_to_env"),
        str(ROOT / "link_chain"),
        str(ROOT / "linked_dir" / "nested.txt"),
        str(ROOT / "link_dir_escape" / "secret.txt"),
    ],
)
def test_validate_path_refuses_every_symlink_component(path: str) -> None:
    """In-root, escaping, dangling, directory and chained links are all refused."""
    with pytest.raises(PathRefused) as exc:
        make_policy().validate_path(path)
    assert exc.value.reason is RefusalReason.SYMLINK_COMPONENT


def test_validate_path_refuses_denied_paths() -> None:
    """Deny matching runs on both the requested and normalized strings."""
    policy = make_policy("**/.ssh/**", "**/*.pem")
    for path in (
        str(ROOT / ".ssh"),
        str(ROOT / ".ssh" / "id_ed25519"),
        str(ROOT / "secrets" / "site.pem"),
    ):
        with pytest.raises(PathRefused) as exc:
            policy.validate_path(path)
        assert exc.value.reason is RefusalReason.DENIED_PATTERN
    assert policy.validate_path(str(ROOT / ".ssh_backup" / "key")) == str(
        ROOT / ".ssh_backup" / "key"
    )


def test_validate_path_reports_the_denying_pattern_index() -> None:
    """The audit detail names the first pattern, not the whole deny list."""
    policy = make_policy("**/*.pem", "**/.ssh/**")
    with pytest.raises(PathRefused) as exc:
        policy.validate_path(str(ROOT / ".ssh" / "id_ed25519"))
    assert exc.value.reason is RefusalReason.DENIED_PATTERN
    assert exc.value.detail == "pattern[1]"


def test_validate_path_denies_the_normalized_string() -> None:
    """A literal anchored pattern can match ``S_norm`` while failing ``S_raw``."""
    pattern = f"{ROOT}/sub/**"
    policy = Policy(
        allowed_roots=(str(ROOT),),
        denied_paths=(pattern,),
        cwd=str(ROOT),
    )
    raw = f"{ROOT}/./sub/nested.txt"
    with pytest.raises(PathRefused) as exc:
        policy.validate_path(raw)
    assert exc.value.reason is RefusalReason.DENIED_PATTERN
    assert policy.first_deny(str(ROOT / "sub" / "nested.txt")) == DenyMatch(0, pattern, "raw")


def test_validate_path_rejects_non_string_path() -> None:
    """The public method does not accept arbitrary objects."""
    with pytest.raises(TypeError):
        make_policy().validate_path(cast(str, 123))


@pytest.mark.parametrize(
    ("error_number", "expected"),
    [
        (errno.ENOENT, RefusalReason.NOT_FOUND),
        (errno.EACCES, RefusalReason.PERMISSION_DENIED),
        (errno.EPERM, RefusalReason.PERMISSION_DENIED),
        (errno.ENOTDIR, RefusalReason.NOT_A_DIRECTORY),
        (errno.ELOOP, RefusalReason.SYMLINK_COMPONENT),
        (errno.EIO, RefusalReason.LSTAT_FAILED),
        (None, RefusalReason.LSTAT_FAILED),
    ],
)
def test_validate_path_maps_lstat_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error_number: int | None,
    expected: RefusalReason,
) -> None:
    """Every ``lstat`` failure becomes an auditable refusal reason."""
    root = tmp_path / "root"
    root.mkdir()
    target = root / "file.txt"
    target.write_text("x", encoding="utf-8")
    policy = Policy(allowed_roots=(str(root),), cwd=str(root))
    real_lstat = os.lstat

    def fake_lstat(path: str) -> os.stat_result:
        if path == str(target):
            raise OSError(error_number, "injected")
        return real_lstat(path)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    with pytest.raises(PathRefused) as exc:
        policy.validate_path(str(target))
    assert exc.value.reason is expected


# ---------------------------------------------------------------------------
# Walker pruning and the source-level non-goals
# ---------------------------------------------------------------------------


def _walk_visible(root: Path, policy: Policy) -> list[str]:
    """Walk ``root``, pruning denied directories and omitting denied files."""
    visible: list[str] = []
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(
            name for name in dirnames if not policy.denies(os.path.join(dirpath, name))
        )
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if not policy.denies(path):
                visible.append(os.path.relpath(path, str(root)))
    return visible


def test_denied_directory_pattern_prunes_descendants_in_a_walker() -> None:
    """The ``/**`` form is what makes a walker omit the directory and its children."""
    visible = _walk_visible(ROOT, make_policy("**/.ssh/**"))
    assert ".ssh/id_ed25519" not in visible
    assert ".ssh_backup/key" in visible


def test_bare_directory_pattern_does_not_deny_children() -> None:
    """``**/.ssh`` denies the directory but not ``.ssh/id_ed25519``; that is why
    the catalog writes ``**/.ssh/**``."""
    bare = make_policy("**/.ssh")
    assert bare.denies(str(ROOT / ".ssh")) is True
    assert bare.denies(str(ROOT / ".ssh" / "id_ed25519")) is False
    covered = make_policy("**/.ssh/**")
    assert covered.denies(str(ROOT / ".ssh" / "id_ed25519")) is True


def test_sandbox_fixture_contains_the_symlink_corpus() -> None:
    """The committed fixture really contains every link the tests rely on."""
    for name in (
        "link_in_root",
        "link_escape",
        "link_dangling",
        "linked_dir",
        "link_dir_escape",
        "link_to_env",
        "link_chain",
    ):
        assert (ROOT / name).is_symlink(), name


_IMPORT_RE = re.compile(r"^\s*(?:from|import)\s+([A-Za-z_][\w.]*)", re.MULTILINE)
_FORBIDDEN_MODULES = frozenset({"fnmatch", "glob", "glob2", "pathlib", "subprocess"})


def test_policy_source_imports_no_forbidden_matcher_library() -> None:
    """The glob spec forbids borrowing semantics from a glob/fnmatch library."""
    source = POLICY_SOURCE.read_text(encoding="utf-8")
    modules = {found.group(1).split(".")[0] for found in _IMPORT_RE.finditer(source)}
    assert modules.isdisjoint(_FORBIDDEN_MODULES)
    assert "unicodedata" not in modules


def test_policy_source_never_calls_realpath_or_normcase() -> None:
    """No resolution and no case folding: matching is lexical and code-point exact."""
    source = POLICY_SOURCE.read_text(encoding="utf-8")
    assert re.search(r"\brealpath\s*\(", source) is None
    assert re.search(r"\bnormcase\s*\(", source) is None
    assert re.search(r"\bnormalize\s*\(", source) is None


# ---------------------------------------------------------------------------
# Property-based tests
# ---------------------------------------------------------------------------


@given(pattern=_VALID_PATTERN, path=st.text(max_size=60))
@settings(max_examples=200, deadline=None)
def test_any_valid_pattern_and_path_returns_a_bool(pattern: str, path: str) -> None:
    """The matcher is total over valid patterns and arbitrary ``str`` paths."""
    assert isinstance(match(pattern, path), bool)
    assert isinstance(denies(path, (pattern,)), bool)


@given(
    prefix=st.lists(_LITERAL_SEGMENT, max_size=4),
    middle=st.lists(_PATH_SEGMENT, max_size=4),
    suffix=st.lists(_LITERAL_SEGMENT, max_size=4),
)
@settings(max_examples=200, deadline=None)
def test_double_star_is_a_kleene_star_over_whole_segments(
    prefix: list[str], middle: list[str], suffix: list[str]
) -> None:
    """``pre/**/post`` matches ``pre`` + any number of whole segments + ``post``."""
    pattern = "/" + "/".join([*prefix, "**", *suffix])
    path = "/" + "/".join([*prefix, *middle, *suffix])
    assert match(pattern, path) is True


@given(first=_PATH_SEGMENT, second=_PATH_SEGMENT)
@settings(max_examples=100, deadline=None)
def test_star_is_segment_scoped_for_arbitrary_segments(first: str, second: str) -> None:
    """``*`` accepts one whole segment and never a second one."""
    assert match("/x/*/y", f"/x/{first}/y") is True
    assert match("/x/*/y", f"/x/{first}/{second}/y") is False
