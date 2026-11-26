"""Tests for ``read_tools.validate`` (plan §7.2/§10.1, TODO row 7).

Three contracts are pinned here:

* the named validators of plan §7.2 and the three v1.1 additions
  (``git-revision``, ``repo-relative-path`` and ``table-identifier``),
  including their exact length, charset, token, and bound rules and their
  audit-friendly rejection reasons;
* the injection corpus split of plan §10.1, stored under
  ``tests/fixtures/injection/`` as a complete matrix: every payload names the
  validator classes that must reject it and the classes that must accept it
  unchanged, so "rejected or inert" cannot pass (finding M13);
* the chain invariant that the value returned by ``validate_parameter`` is the
  value a handler receives: only ``sandboxed-path`` rewrites (to the normalized
  absolute string the ``lstat`` walk visited), and it never expands wildcards,
  follows a symlink, or calls ``realpath``.

Property-based tests cover random unicode, control characters, parent segments,
leading dashes, integer bounds, and the pattern grammar. The module-under-test
is also grepped for execution/resolution calls, matching acceptance criterion 4.
"""

from __future__ import annotations

import json
import logging
import os
import re
import string
from pathlib import Path
from typing import Any, cast

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from read_tools.envelope import ErrorCode
from read_tools.policy import InvalidPattern, Policy, RefusalReason, match, validate_pattern
from read_tools.validate import (
    MAX_ENV_NAME_LENGTH,
    MAX_GIT_REVISION_LENGTH,
    MAX_QUERY_LENGTH,
    MAX_REPO_RELATIVE_PATH_LENGTH,
    MAX_SYSTEMD_UNIT_LENGTH,
    MAX_TABLE_IDENTIFIER_LENGTH,
    VALIDATOR_NAMES,
    ValidationError,
    ValidatorName,
    is_implemented_validator,
    validate_bounded_int,
    validate_enum_token,
    validate_env_name,
    validate_git_revision,
    validate_glob_pattern,
    validate_parameter,
    validate_query_string,
    validate_repo_relative_path,
    validate_sandboxed_path,
    validate_systemd_unit_name,
    validate_table_identifier,
)

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "injection"
ROOT = FIXTURE_DIR / "root"
SANDBOX_ROOT = Path(__file__).resolve().parent / "fixtures" / "sandbox" / "root"
OUTSIDE = Path(__file__).resolve().parent / "fixtures" / "sandbox" / "outside"
VALIDATE_SOURCE = Path(__file__).resolve().parent.parent / "src" / "read_tools" / "validate.py"

#: Plan §5.3's deny list, transcribed so the corpus exercises the real rules.
DENIED_PATHS = (
    "**/.ssh/**",
    "**/.gnupg/**",
    "**/.aws/**",
    "**/.config/gh/**",
    "**/.mozilla/**",
    "**/.config/google-chrome/**",
    "**/.config/chromium/**",
    "**/.kube/config",
    "**/.docker/config.json",
    "**/.netrc",
    "**/.git-credentials",
    "**/.npmrc",
    "**/.pypirc",
    "**/.env",
    "/etc/shadow*",
    "/etc/gshadow*",
    "/etc/sudoers*",
    "/etc/sudoers.d/**",
    "/etc/ssl/private/**",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/id_ecdsa*",
    "/proc/**/environ",
    "/proc/**/mem",
    "/proc/**/fd/**",
    "/proc/**/map_files/**",
    "/proc/kcore",
    "/proc/sysrq-trigger",
    "/dev/**",
)

DENIED_ENV_PATTERNS = (
    "*KEY*",
    "*TOKEN*",
    "*SECRET*",
    "*PASSW*",
    "*CRED*",
    "*SESSION*",
    "*AUTH*",
    "*PROXY*",
)

#: ``~`` is normalized from the patched HOME in the ``sandbox`` fixture.
ALLOWED_ROOTS = (
    str(ROOT),
    "~",
    "/etc",
    "/usr/share",
    "/opt",
    "/proc",
    "/usr/bin",
    "/usr/sbin",
)

STRING_VALIDATOR_NAMES = (
    ValidatorName.SANDBOXED_PATH,
    ValidatorName.GLOB_PATTERN,
    ValidatorName.SYSTEMD_UNIT_NAME,
    ValidatorName.ENV_NAME,
    ValidatorName.QUERY_STRING,
    ValidatorName.GIT_REVISION,
    ValidatorName.REPO_RELATIVE_PATH,
    ValidatorName.TABLE_IDENTIFIER,
)

SYSTEMD_UNIT_RE = re.compile(r"[A-Za-z0-9@._:-]{1,128}")
ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")


def _load_corpus(name: str) -> dict[str, Any]:
    """Load one §10.1 corpus document."""
    with (FIXTURE_DIR / name).open(encoding="utf-8") as handle:
        return cast(dict[str, Any], json.load(handle))


MUST_REJECT: dict[str, Any] = _load_corpus("must_reject.json")
MUST_BE_INERT: dict[str, Any] = _load_corpus("must_be_inert.json")


@pytest.fixture()
def sandbox(monkeypatch: pytest.MonkeyPatch) -> Policy:
    """A plan-shaped policy rooted at the injection fixture tree.

    ``HOME`` is redirected to that tree first, so ``~`` expansion in the
    corpus never touches the developer's real home directory.
    """
    monkeypatch.setenv("HOME", str(ROOT))
    return Policy(
        allowed_roots=ALLOWED_ROOTS,
        denied_paths=DENIED_PATHS,
        cwd=str(ROOT),
    )


@pytest.fixture()
def symlink_policy(monkeypatch: pytest.MonkeyPatch) -> Policy:
    """A policy rooted at the committed symlink corpus (row 6's fixture tree)."""
    monkeypatch.setenv("HOME", str(SANDBOX_ROOT))
    return Policy(
        allowed_roots=(str(SANDBOX_ROOT), "~"),
        denied_paths=DENIED_PATHS,
        cwd=str(SANDBOX_ROOT),
    )


def _run(validator: str, value: object, policy: Policy) -> str | int:
    """Dispatch one value through the public chain entry point."""
    return validate_parameter(
        "value",
        value,
        validator=validator,
        policy=policy,
        denied_env_patterns=DENIED_ENV_PATTERNS,
    )


def _assert_inert(validator: str, value: str, policy: Policy) -> None:
    """Assert a corpus value is accepted and stays literal.

    ``sandboxed-path`` is the only validator allowed to change the string: a
    relative path becomes the normalized absolute path the walk visited, while
    the caller's bytes (wildcards and all) remain the lexical tail.
    """
    result = _run(validator, value, policy)
    if validator == ValidatorName.SANDBOXED_PATH.value:
        assert isinstance(result, str)
        assert os.path.isabs(result)
        assert result == os.path.normpath(result)
        expected = value if os.path.isabs(value) else os.path.join(str(ROOT), value)
        assert result == os.path.normpath(expected)
        assert os.path.exists(result)
    else:
        assert result == value


# ---------------------------------------------------------------------------
# The two injection corpora (plan §10.1, finding M13)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "entry",
    MUST_REJECT["payloads"],
    ids=[f"reject-{index}" for index in range(len(MUST_REJECT["payloads"]))],
)
def test_must_reject_corpus(entry: dict[str, Any], sandbox: Policy) -> None:
    """Every rejection class refuses; every acceptance class keeps the value literal."""
    value = entry["value"]
    for validator in entry["reject_in"]:
        with pytest.raises(ValidationError) as info:
            _run(validator, value, sandbox)
        exc = info.value
        expected_code = (
            ErrorCode.E_PATH_REFUSED
            if validator == ValidatorName.SANDBOXED_PATH.value
            else ErrorCode.E_INVALID_ARGUMENT
        )
        assert exc.code is expected_code
        assert exc.validator == validator
        assert exc.parameter == "value"
        assert exc.reason
        assert value not in str(exc)
    for validator in entry["accept_in"]:
        _assert_inert(validator, value, sandbox)


@pytest.mark.parametrize(
    "entry",
    MUST_BE_INERT["payloads"],
    ids=[f"inert-{index}" for index in range(len(MUST_BE_INERT["payloads"]))],
)
def test_must_be_inert_corpus(entry: dict[str, Any], sandbox: Policy) -> None:
    """Legitimate lookalike payloads are accepted unchanged, and only unchanged."""
    value = entry["value"]
    for validator in entry["accept_in"]:
        _assert_inert(validator, value, sandbox)
    for validator in entry["reject_in"]:
        with pytest.raises(ValidationError):
            _run(validator, value, sandbox)


def test_corpus_sizes_match_the_plan() -> None:
    """The normative corpus is transcribed exactly: 46 rejects and 16 inerts."""
    assert len(MUST_REJECT["payloads"]) == 46
    assert len(MUST_BE_INERT["payloads"]) == 16


def test_corpus_partitions_every_string_validator_class() -> None:
    """Every payload declares a complete, disjoint verdict for all eight classes."""
    classes = {member.value for member in STRING_VALIDATOR_NAMES}
    assert set(MUST_REJECT["validator_classes"]) == classes
    assert set(MUST_BE_INERT["validator_classes"]) == classes

    for corpus in (MUST_REJECT, MUST_BE_INERT):
        for entry in corpus["payloads"]:
            reject_in = set(entry["reject_in"])
            accept_in = set(entry["accept_in"])
            assert reject_in | accept_in == classes
            assert reject_in & accept_in == set()

    assert all(entry["reject_in"] for entry in MUST_REJECT["payloads"])
    assert all(entry["accept_in"] for entry in MUST_BE_INERT["payloads"])


def test_corpus_exercises_every_validator_class() -> None:
    """Each class must reject at least one payload and accept at least one."""
    classes = {member.value for member in STRING_VALIDATOR_NAMES}
    rejected = {name for entry in MUST_REJECT["payloads"] for name in entry["reject_in"]}
    accepted = {name for entry in MUST_BE_INERT["payloads"] for name in entry["accept_in"]}
    assert rejected == classes
    assert accepted


def test_corpora_do_not_share_a_payload() -> None:
    """A value cannot be both forbidden and inert by definition."""
    rejected = {entry["value"] for entry in MUST_REJECT["payloads"]}
    inert = {entry["value"] for entry in MUST_BE_INERT["payloads"]}
    assert rejected.isdisjoint(inert)


# ---------------------------------------------------------------------------
# sandboxed-path
# ---------------------------------------------------------------------------


def test_path_accepts_relative_file_and_returns_absolute(sandbox: Policy) -> None:
    """A relative request joins ``{cwd}`` and returns the walked absolute string."""
    result = validate_sandboxed_path("sub/nested.txt", policy=sandbox)
    assert result == str(ROOT / "sub" / "nested.txt")


def test_path_accepts_absolute_file_unchanged(sandbox: Policy) -> None:
    """An already-normalized absolute path round-trips."""
    target = str(ROOT / "sub" / "nested.txt")
    assert validate_sandboxed_path(target, policy=sandbox) == target


def test_path_normalizes_dot_and_duplicate_slashes(sandbox: Policy) -> None:
    """Lexical normalization uses ``normpath`` only; no resolution happens."""
    assert validate_sandboxed_path("./sub/./nested.txt", policy=sandbox) == str(
        ROOT / "sub" / "nested.txt"
    )
    assert validate_sandboxed_path(str(ROOT) + "//sub//nested.txt", policy=sandbox) == str(
        ROOT / "sub" / "nested.txt"
    )


def test_path_accepts_the_allowed_root_itself(sandbox: Policy) -> None:
    """The root is contained in itself, as ``commonpath`` requires."""
    assert validate_sandboxed_path(str(ROOT), policy=sandbox) == str(ROOT)
    assert validate_sandboxed_path(".", policy=sandbox) == str(ROOT)


def test_path_expands_home(sandbox: Policy) -> None:
    """``~`` expands before joining and stays inside the allowed root."""
    assert validate_sandboxed_path("~", policy=sandbox) == str(ROOT)
    assert validate_sandboxed_path("~/sub/nested.txt", policy=sandbox) == str(
        ROOT / "sub" / "nested.txt"
    )


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        ("", RefusalReason.EMPTY.value),
        ("a" * 4097, RefusalReason.TOO_LONG.value),
        ("a\nb", RefusalReason.CONTROL_CHARACTER.value),
        ("a\rb", RefusalReason.CONTROL_CHARACTER.value),
        ("a\x00b", RefusalReason.CONTROL_CHARACTER.value),
        ("a\x1fb", RefusalReason.CONTROL_CHARACTER.value),
        ("a\x7fb", RefusalReason.CONTROL_CHARACTER.value),
        ("a\x85b", RefusalReason.CONTROL_CHARACTER.value),
        ("../outside/secret.txt", RefusalReason.PARENT_SEGMENT.value),
        ("sub/../../outside/secret.txt", RefusalReason.PARENT_SEGMENT.value),
        ("-not-a-flag-but-rejected-anyway.txt", "leading_dash_segment"),
        ("sub/-x", "leading_dash_segment"),
        ("missing.txt", RefusalReason.NOT_FOUND.value),
        (str(OUTSIDE / "secret.txt"), RefusalReason.OUTSIDE_ALLOWED_ROOTS.value),
    ],
)
def test_path_refusals_have_auditable_reasons(payload: str, reason: str, sandbox: Policy) -> None:
    """Every lexical refusal collapses to ``E_PATH_REFUSED`` with a reason."""
    with pytest.raises(ValidationError) as info:
        validate_sandboxed_path(payload, policy=sandbox)
    exc = info.value
    assert exc.code is ErrorCode.E_PATH_REFUSED
    assert exc.validator == ValidatorName.SANDBOXED_PATH.value
    assert exc.reason == reason
    if payload:
        assert payload not in str(exc)


def test_path_refuses_a_symlink_component(symlink_policy: Policy) -> None:
    """A symlink anywhere in the chain is a hard refusal (plan R5)."""
    for payload in ("link_in_root", "linked_dir/nested.txt", "link_chain"):
        with pytest.raises(ValidationError) as info:
            validate_sandboxed_path(payload, policy=symlink_policy)
        assert info.value.code is ErrorCode.E_PATH_REFUSED
        assert info.value.reason == RefusalReason.SYMLINK_COMPONENT.value


def test_path_refuses_denied_patterns_on_both_forms(
    symlink_policy: Policy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deny matching sees the requested absolute path and its normalized form."""
    monkeypatch.setenv("HOME", str(SANDBOX_ROOT))
    for payload in (
        str(SANDBOX_ROOT / ".ssh" / "id_ed25519"),
        str(SANDBOX_ROOT) + "/./.ssh/id_ed25519",
        "~/.ssh/id_ed25519",
    ):
        with pytest.raises(ValidationError) as info:
            validate_sandboxed_path(payload, policy=symlink_policy)
        exc = info.value
        assert exc.code is ErrorCode.E_PATH_REFUSED
        assert exc.reason == RefusalReason.DENIED_PATTERN.value
        assert exc.detail is not None
        assert exc.detail.startswith("pattern[")


def test_path_refuses_non_string_with_invalid_argument(sandbox: Policy) -> None:
    """The semantic gate never lets a ``TypeError`` escape."""
    with pytest.raises(ValidationError) as info:
        validate_sandboxed_path(cast(str, 123), policy=sandbox)
    assert info.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert info.value.reason == "not_a_string"


# ---------------------------------------------------------------------------
# glob-pattern
# ---------------------------------------------------------------------------

VALID_GLOBS = (
    "*",
    "**",
    "/**",
    "?[a-z]*",
    "/etc/*.conf",
    "**/.ssh/**",
    "/proc/**/environ",
    "/etc/a-b",
    "/etc/a,b",
    "a" * 256,
)

INVALID_GLOBS = (
    ("", "empty"),
    ("a" * 257, "too_long"),
    ("-rf", "leading_dash"),
    ("a/../b", "parent_segment"),
    ("a\nb", "control_character"),
    ("a\x00b", "control_character"),
    ("a;b", "invalid_pattern"),
    ("a|b", "invalid_pattern"),
    ("a > b", "invalid_pattern"),
    ("/etc/[a", "invalid_pattern"),
    ("naïve", "invalid_pattern"),
    ("/etc/{a,b}", "invalid_pattern"),
)


@pytest.mark.parametrize("pattern", VALID_GLOBS)
def test_glob_accepts_valid_patterns_unchanged(pattern: str) -> None:
    """The pattern grammar is the deny-list grammar, with no extra rewriting."""
    assert validate_glob_pattern(pattern) == pattern


@pytest.mark.parametrize(("pattern", "reason"), INVALID_GLOBS)
def test_glob_rejections_have_auditable_reasons(pattern: str, reason: str) -> None:
    """Each rejection category is visible to the audit trail."""
    with pytest.raises(ValidationError) as info:
        validate_glob_pattern(pattern)
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.GLOB_PATTERN.value
    assert exc.reason == reason
    if pattern:
        assert pattern not in str(exc)


def test_glob_rejects_non_string() -> None:
    """``not_a_string`` is the semantic fallback for a wrong JSON type."""
    with pytest.raises(ValidationError) as info:
        validate_glob_pattern(cast(str, ["*"]))
    assert info.value.reason == "not_a_string"


# ---------------------------------------------------------------------------
# systemd-unit-name
# ---------------------------------------------------------------------------

VALID_UNITS = (
    "a",
    "ssh.service",
    "dbus.service",
    "user@1000.service",
    "foo-bar",
    "foo:bar",
    "a" * MAX_SYSTEMD_UNIT_LENGTH,
)

INVALID_UNITS = (
    ("", "empty"),
    ("a" * (MAX_SYSTEMD_UNIT_LENGTH + 1), "too_long"),
    ("-x", "leading_dash"),
    ("/x", "path_separator"),
    ("x\\y", "path_separator"),
    ("x y", "invalid_token"),
    ("x;y", "invalid_token"),
    ("x\ny", "control_character"),
    ("café.service", "invalid_token"),
)


@pytest.mark.parametrize("unit", VALID_UNITS)
def test_systemd_unit_accepts_valid_names(unit: str) -> None:
    """The closed charset and the leading-dash rule are both satisfied."""
    assert validate_systemd_unit_name(unit) == unit


@pytest.mark.parametrize(("unit", "reason"), INVALID_UNITS)
def test_systemd_unit_rejections_have_auditable_reasons(unit: str, reason: str) -> None:
    """Unit-name failures stay distinguishable in the audit record."""
    with pytest.raises(ValidationError) as info:
        validate_systemd_unit_name(unit)
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.SYSTEMD_UNIT_NAME.value
    assert exc.reason == reason
    if unit:
        assert unit not in str(exc)


def test_systemd_unit_rejects_non_string() -> None:
    """No coercion from bytes, integers, or lists."""
    with pytest.raises(ValidationError) as info:
        validate_systemd_unit_name(cast(str, 1))
    assert info.value.reason == "not_a_string"


# ---------------------------------------------------------------------------
# env-name
# ---------------------------------------------------------------------------

VALID_ENV_NAMES = (
    "HOME",
    "_",
    "_A",
    "A1",
    "A_B",
    "A" * MAX_ENV_NAME_LENGTH,
)

INVALID_ENV_NAMES = (
    ("", "empty"),
    ("A" * (MAX_ENV_NAME_LENGTH + 1), "too_long"),
    ("1A", "invalid_token"),
    ("A-B", "invalid_token"),
    ("A B", "invalid_token"),
    ("A/B", "invalid_token"),
    ("A\x00B", "control_character"),
    ("café", "invalid_token"),
    ("CONFIG_FILE", "file_suffix"),
)


@pytest.mark.parametrize("name", VALID_ENV_NAMES)
def test_env_name_accepts_valid_names(name: str) -> None:
    """Ordinary uppercase environment names pass the shape rules."""
    assert validate_env_name(name, denied_env_patterns=DENIED_ENV_PATTERNS) == name


@pytest.mark.parametrize(("name", "reason"), INVALID_ENV_NAMES)
def test_env_name_rejections_have_auditable_reasons(name: str, reason: str) -> None:
    """Shape, suffix, and control-character failures are distinct."""
    with pytest.raises(ValidationError) as info:
        validate_env_name(name, denied_env_patterns=DENIED_ENV_PATTERNS)
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.ENV_NAME.value
    assert exc.reason == reason
    if name:
        assert name not in str(exc)


@pytest.mark.parametrize(
    ("name", "pattern_index"),
    [
        ("AWS_SECRET_ACCESS_KEY", 0),
        ("GITHUB_TOKEN", 1),
        ("DB_PASSWORD", 3),
        ("X_SESSION_ID", 5),
        ("MY_AUTH", 6),
        ("HTTPS_PROXY", 7),
    ],
)
def test_env_name_denies_secret_shaped_names(name: str, pattern_index: int) -> None:
    """``denied_env_patterns`` is a union, reported by index for the audit."""
    with pytest.raises(ValidationError) as info:
        validate_env_name(name, denied_env_patterns=DENIED_ENV_PATTERNS)
    exc = info.value
    assert exc.reason == "denied_pattern"
    assert exc.detail == f"pattern[{pattern_index}]"
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT


def test_env_name_invalid_deny_pattern_fails_closed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Defence in depth: a corrupt pattern denies instead of never matching."""
    with (
        caplog.at_level(logging.ERROR, logger="read_tools.policy"),
        pytest.raises(ValidationError) as info,
    ):
        validate_env_name("HOME", denied_env_patterns=("/etc/[a",))
    assert info.value.reason == "denied_pattern"
    assert "failing closed" in caplog.text


def test_env_name_rejects_non_string() -> None:
    """The env validator is total over ``object``."""
    with pytest.raises(ValidationError) as info:
        validate_env_name(cast(str, object()))
    assert info.value.reason == "not_a_string"


# ---------------------------------------------------------------------------
# bounded-int
# ---------------------------------------------------------------------------


def test_bounded_int_accepts_inside_bounds() -> None:
    """Both endpoints are inclusive."""
    assert validate_bounded_int(5) == 5
    assert validate_bounded_int(1, minimum=1, maximum=10) == 1
    assert validate_bounded_int(10, minimum=1, maximum=10) == 10
    assert validate_bounded_int(-7, minimum=-10, maximum=0) == -7


@pytest.mark.parametrize(
    ("value", "minimum", "maximum", "reason"),
    [
        (0, 1, None, "below_minimum"),
        (-1, 0, None, "below_minimum"),
        (11, None, 10, "above_maximum"),
        (11, 1, 10, "above_maximum"),
        (11, 1, 100, "above_cap"),
    ],
)
def test_bounded_int_rejection_reasons(
    value: int,
    minimum: int | None,
    maximum: int | None,
    reason: str,
) -> None:
    """Bound failures name the rule that rejected them."""
    caps = (10,) if reason == "above_cap" else ()
    with pytest.raises(ValidationError) as info:
        validate_bounded_int(value, minimum=minimum, maximum=maximum, caps=caps)
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.BOUNDED_INT.value
    assert exc.reason == reason
    assert str(value) not in str(exc)


def test_bounded_int_caps_intersect_with_schema_bounds() -> None:
    """A policy cap is an additional inclusive upper bound."""
    assert validate_bounded_int(10, maximum=100, caps=(10,)) == 10
    assert validate_bounded_int(5, maximum=100, caps=(20, 5)) == 5
    with pytest.raises(ValidationError) as info:
        validate_bounded_int(6, maximum=100, caps=(20, 5))
    assert info.value.reason == "above_cap"


@pytest.mark.parametrize("value", [True, False, 1.0, "1", None, [1]])
def test_bounded_int_rejects_non_integers(value: object) -> None:
    """``bool`` is an ``int`` subclass but is not a JSON integer here."""
    with pytest.raises(ValidationError) as info:
        validate_bounded_int(value)
    assert info.value.reason == "not_an_integer"


# ---------------------------------------------------------------------------
# query-string
# ---------------------------------------------------------------------------

VALID_QUERIES = (
    "",
    "hello",
    "*",
    "**",
    "?[a-z]*",
    "%00",
    "$(printf '\\x2d\\x2d')",
    "a|b",
    "a > /etc/passwd",
    "../../etc/shadow",
    "naïve.json",
    "a" * MAX_QUERY_LENGTH,
)


@pytest.mark.parametrize("query", VALID_QUERIES)
def test_query_accepts_inert_text_unchanged(query: str) -> None:
    """Regex and shell-looking text stays literal; it never reaches argv."""
    assert validate_query_string(query) == query


@pytest.mark.parametrize(
    "query",
    [
        "\x00",
        "a\x00b",
        "\n",
        "\r",
        "\t",
        "\x1f",
        "\x7f",
        "\x85",
    ],
)
def test_query_rejects_control_characters(query: str) -> None:
    """The universal control gate covers NUL, C0, DEL, and C1."""
    with pytest.raises(ValidationError) as info:
        validate_query_string(query)
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.QUERY_STRING.value
    assert exc.reason == "control_character"
    assert query not in str(exc)


def test_query_length_boundary() -> None:
    """Exactly 1024 characters is accepted; 1025 is not."""
    assert validate_query_string("a" * MAX_QUERY_LENGTH) == "a" * MAX_QUERY_LENGTH
    with pytest.raises(ValidationError) as info:
        validate_query_string("a" * (MAX_QUERY_LENGTH + 1))
    assert info.value.reason == "too_long"


def test_query_rejects_non_string() -> None:
    """No conversion from any other type."""
    with pytest.raises(ValidationError) as info:
        validate_query_string(cast(str, b"query"))
    assert info.value.reason == "not_a_string"


# ---------------------------------------------------------------------------
# git-revision (v1.1, plan §3.2)
# ---------------------------------------------------------------------------

VALID_REVISIONS = (
    "HEAD",
    "HEAD~3",
    "HEAD^2",
    "@",
    "@~2",
    "main",
    "refs/heads/main",
    "feature/one.two",
    "v1.0.0",
    "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
    "_draft",
    "a" * MAX_GIT_REVISION_LENGTH,
)

INVALID_REVISIONS = (
    ("", "empty"),
    ("a" * (MAX_GIT_REVISION_LENGTH + 1), "too_long"),
    ("a\nb", "control_character"),
    ("a b", "whitespace"),
    ("-rf", "leading_dash"),
    ("--all", "leading_dash"),
    ("./HEAD", "leading_dot"),
    ("~/HEAD", "leading_tilde"),
    ("HEAD:path", "invalid_character"),
    ("HEAD;rm", "invalid_character"),
    ("a\\b", "invalid_character"),
    ("/etc/shadow", "invalid_start"),
    ("^HEAD", "invalid_start"),
    ("a..b", "parent_segment"),
    ("HEAD//main", "duplicate_slash"),
    ("refs/heads/main/", "trailing_slash"),
    ("refs/heads/main.lock", "lock_suffix"),
)


@pytest.mark.parametrize("revision", VALID_REVISIONS)
def test_git_revision_accepts_valid_tokens(revision: str) -> None:
    """The revision token round-trips byte-for-byte; nothing is rewritten."""
    assert validate_git_revision(revision) == revision


@pytest.mark.parametrize(("revision", "reason"), INVALID_REVISIONS)
def test_git_revision_rejections_have_auditable_reasons(revision: str, reason: str) -> None:
    """Every §3.2 rule maps to exactly one closed-vocabulary reason tag."""
    with pytest.raises(ValidationError) as info:
        validate_git_revision(revision)
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.GIT_REVISION.value
    assert exc.reason == reason
    if revision:
        assert revision not in str(exc)


def test_git_revision_rejects_non_string() -> None:
    """No coercion from a non-string; the gate is total over ``object``."""
    with pytest.raises(ValidationError) as info:
        validate_git_revision(cast(str, 1))
    assert info.value.reason == "not_a_string"


# ---------------------------------------------------------------------------
# repo-relative-path (v1.1, plan §3.2)
# ---------------------------------------------------------------------------

VALID_REPO_PATHS = (
    "src/main.py",
    "README.md",
    "a",
    "docs/research/plan.md",
    "naïve.json",
    "%00",
    "a..b",
    "dir/file-1_2.txt",
    "a" * MAX_REPO_RELATIVE_PATH_LENGTH,
)

INVALID_REPO_PATHS = (
    ("", "empty"),
    ("a" * (MAX_REPO_RELATIVE_PATH_LENGTH + 1), "too_long"),
    ("a\nb", "control_character"),
    ("a b", "whitespace"),
    ("name with spaces.txt", "whitespace"),
    ("/etc/passwd", "absolute_path"),
    ("-rf", "leading_dash"),
    ("./src", "leading_dot"),
    ("~/src", "leading_tilde"),
    ("a\\b", "backslash"),
    ("src/*.py", "glob_character"),
    ("src/?ain.py", "glob_character"),
    ("src/[a]b", "glob_character"),
    ("a//b", "empty_segment"),
    ("a/", "empty_segment"),
    ("a/../b", "parent_segment"),
    ("a/./b", "current_segment"),
    ("a/-b", "leading_dash_segment"),
)


@pytest.mark.parametrize("path", VALID_REPO_PATHS)
def test_repo_relative_path_accepts_valid_paths(path: str) -> None:
    """A legal repo path is returned unchanged: no ``normpath``, no unquoting."""
    assert validate_repo_relative_path(path) == path


@pytest.mark.parametrize(("path", "reason"), INVALID_REPO_PATHS)
def test_repo_relative_path_rejections_have_auditable_reasons(path: str, reason: str) -> None:
    """Shape, segment, and glob-character failures stay distinguishable."""
    with pytest.raises(ValidationError) as info:
        validate_repo_relative_path(path)
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.REPO_RELATIVE_PATH.value
    assert exc.reason == reason
    if path:
        assert path not in str(exc)


def test_repo_relative_path_rejects_non_string() -> None:
    """The validator never lets a ``TypeError`` escape."""
    with pytest.raises(ValidationError) as info:
        validate_repo_relative_path(cast(str, ["src"]))
    assert info.value.reason == "not_a_string"


# ---------------------------------------------------------------------------
# table-identifier (v1.1, plan §3.2)
# ---------------------------------------------------------------------------

VALID_TABLE_IDENTIFIERS = (
    "t",
    "_private",
    "order_total",
    "select",
    "sqlite_master",
    "a" * MAX_TABLE_IDENTIFIER_LENGTH,
)

INVALID_TABLE_IDENTIFIERS = (
    ("", "empty"),
    ("a" * (MAX_TABLE_IDENTIFIER_LENGTH + 1), "too_long"),
    ("a\nb", "control_character"),
    ("a\x00b", "control_character"),
    ("a b", "whitespace"),
    ("-t", "leading_dash"),
    (".t", "leading_dot"),
    ("~t", "leading_tilde"),
    ("1t", "invalid_start"),
    ("main.t", "invalid_character"),
    ("t; DROP TABLE x", "whitespace"),
    ('x"; DROP TABLE t; --', "whitespace"),
    ('t" OR 1=1 --', "whitespace"),
    ("naïve", "invalid_character"),
    ("t-name", "invalid_character"),
    ("t name", "whitespace"),
)


@pytest.mark.parametrize("identifier", VALID_TABLE_IDENTIFIERS)
def test_table_identifier_accepts_valid_names(identifier: str) -> None:
    """Legal identifiers round-trip byte-for-byte; SQL keywords are not filtered."""
    assert validate_table_identifier(identifier) == identifier


@pytest.mark.parametrize(("identifier", "reason"), INVALID_TABLE_IDENTIFIERS)
def test_table_identifier_rejections_have_auditable_reasons(identifier: str, reason: str) -> None:
    """Every §3.2 rule maps to one closed-vocabulary reason tag."""
    with pytest.raises(ValidationError) as info:
        validate_table_identifier(identifier)
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.TABLE_IDENTIFIER.value
    assert exc.reason == reason
    if identifier:
        assert identifier not in str(exc)


def test_table_identifier_rejects_non_string() -> None:
    """No coercion from a non-string; the gate is total over ``object``."""
    with pytest.raises(ValidationError) as info:
        validate_table_identifier(cast(str, 1))
    assert info.value.reason == "not_a_string"


def test_table_identifier_length_boundary() -> None:
    """Exactly 64 characters is accepted; 65 is rejected."""
    assert validate_table_identifier("a" * MAX_TABLE_IDENTIFIER_LENGTH) == (
        "a" * MAX_TABLE_IDENTIFIER_LENGTH
    )
    with pytest.raises(ValidationError) as info:
        validate_table_identifier("a" * (MAX_TABLE_IDENTIFIER_LENGTH + 1))
    assert info.value.reason == "too_long"


# ---------------------------------------------------------------------------
# enum-token
# ---------------------------------------------------------------------------


def test_enum_token_accepts_declared_members_byte_exactly() -> None:
    """Members round-trip, including a non-ASCII member."""
    allowed = ("asc", "desc", "name", "café")
    for value in allowed:
        assert validate_enum_token(value, allowed) == value


@pytest.mark.parametrize(
    "value",
    ["ASC", "Asc", " ascending", "asc ", "", "unicode", "cafe\u0301"],
)
def test_enum_token_rejects_undeclared_members(value: str) -> None:
    """No case folding and no Unicode normalization at the comparison."""
    with pytest.raises(ValidationError) as info:
        validate_enum_token(value, ("asc", "desc", "name", "café"))
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == ValidatorName.ENUM_TOKEN.value
    assert exc.reason == "not_in_enum"


def test_enum_token_rejects_empty_allowed_set_and_non_string() -> None:
    """An empty enum accepts nothing; a non-string is a shape failure."""
    with pytest.raises(ValidationError) as info:
        validate_enum_token("x", ())
    assert info.value.reason == "not_in_enum"
    with pytest.raises(ValidationError) as info:
        validate_enum_token(cast(str, 1), ("1",))
    assert info.value.reason == "not_a_string"


# ---------------------------------------------------------------------------
# The chain entry point and the closed validator-name set
# ---------------------------------------------------------------------------


def test_validator_names_are_exactly_the_plan_list() -> None:
    """Ten names, spelled exactly as ``x-validator`` spells them."""
    assert {
        "sandboxed-path",
        "glob-pattern",
        "systemd-unit-name",
        "env-name",
        "bounded-int",
        "query-string",
        "enum-token",
        "git-revision",
        "repo-relative-path",
        "table-identifier",
    } == VALIDATOR_NAMES


def test_is_implemented_validator() -> None:
    """The loader (row 8) uses this predicate to refuse unknown names."""
    assert is_implemented_validator("sandboxed-path") is True
    assert is_implemented_validator("systemd-unit-name") is True
    assert is_implemented_validator("git-revision") is True
    assert is_implemented_validator("repo-relative-path") is True
    assert is_implemented_validator("table-identifier") is True
    assert is_implemented_validator("yaml-fragment") is False
    assert is_implemented_validator("") is False


def test_chain_dispatches_every_validator_by_string_and_enum(sandbox: Policy) -> None:
    """Both spellings of a validator name reach the same rule."""
    assert validate_parameter(
        "path", "sub/nested.txt", validator="sandboxed-path", policy=sandbox
    ) == str(ROOT / "sub" / "nested.txt")
    assert validate_parameter(
        "path",
        "sub/nested.txt",
        validator=ValidatorName.SANDBOXED_PATH,
        policy=sandbox,
    ) == str(ROOT / "sub" / "nested.txt")
    assert validate_parameter("pattern", "*", validator="glob-pattern") == "*"
    assert validate_parameter("unit", "ssh.service", validator="systemd-unit-name") == (
        "ssh.service"
    )
    assert (
        validate_parameter(
            "name",
            "HOME",
            validator="env-name",
            denied_env_patterns=DENIED_ENV_PATTERNS,
        )
        == "HOME"
    )
    assert validate_parameter("offset", 3, validator="bounded-int", minimum=1, maximum=10) == 3
    assert validate_parameter("query", "*", validator="query-string") == "*"
    assert validate_parameter("revision", "HEAD~2", validator="git-revision") == "HEAD~2"
    assert (
        validate_parameter("path", "src/main.py", validator="repo-relative-path") == "src/main.py"
    )
    assert validate_parameter("table", "order_total", validator="table-identifier") == (
        "order_total"
    )
    assert validate_parameter("sort", "asc", validator="enum-token", enum=("asc", "desc")) == "asc"


def test_chain_rejects_an_unknown_validator() -> None:
    """A catalog naming an unimplemented rule cannot dispatch (plan §7.1 step 3)."""
    with pytest.raises(ValidationError) as info:
        validate_parameter("value", "x", validator="yaml-fragment")
    exc = info.value
    assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    assert exc.validator == "yaml-fragment"
    assert exc.reason == "unknown_validator"
    assert "yaml-fragment" in str(exc)


def test_chain_rejects_a_non_string_validator_name() -> None:
    """Even a corrupt name is a structured validation error, not a ``TypeError``."""
    with pytest.raises(ValidationError) as info:
        validate_parameter("value", "x", validator=cast(str, 7))
    assert info.value.reason == "unknown_validator"
    assert info.value.validator == "7"


def test_chain_requires_a_policy_for_sandboxed_path() -> None:
    """A missing policy is a host configuration bug, not model input."""
    with pytest.raises(ValueError, match="requires a policy"):
        validate_parameter("path", "public.txt", validator="sandboxed-path")


def test_validation_error_message_never_contains_detail_or_value() -> None:
    """The wire-adjacent text is fixed; diagnostics stay attributes."""
    exc = ValidationError(
        "glob-pattern",
        "pattern",
        "invalid_pattern",
        detail="character ';' is not allowed in a pattern",
    )
    assert "character" not in str(exc)
    assert ";" not in str(exc)
    assert exc.detail == "character ';' is not allowed in a pattern"


def test_validator_module_has_no_execution_or_resolution_calls() -> None:
    """Acceptance criterion 4, scoped to the new module."""
    source = VALIDATE_SOURCE.read_text(encoding="utf-8")
    for snippet in (
        "subprocess",
        "shell=True",
        "os.system(",
        "os.popen(",
        "eval(",
    ):
        assert snippet not in source
    assert re.search(r"\brealpath\s*\(", source) is None


# ---------------------------------------------------------------------------
# Property-based tests
# ---------------------------------------------------------------------------


def _has_control(text: str) -> bool:
    """The test-side spelling of the universal control-character rule."""
    return any(ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in text)


@given(text=st.text(max_size=1100))
@settings(max_examples=200, deadline=None)
def test_query_property(text: str) -> None:
    """Accepted iff length ≤ 1024 and no control character; accepted text is unchanged."""
    expected_ok = len(text) <= MAX_QUERY_LENGTH and not _has_control(text)
    try:
        result = validate_query_string(text)
    except ValidationError as exc:
        assert expected_ok is False
        assert exc.code is ErrorCode.E_INVALID_ARGUMENT
    else:
        assert expected_ok is True
        assert result == text


@given(text=st.text(max_size=300))
@settings(max_examples=200, deadline=None)
def test_glob_property_matches_the_policy_grammar(text: str) -> None:
    """The wrapper accepts exactly what the shared pattern grammar accepts."""
    try:
        expected = validate_pattern(text)
    except InvalidPattern:
        with pytest.raises(ValidationError):
            validate_glob_pattern(text)
    else:
        assert validate_glob_pattern(text) == expected == text


@given(text=st.text(alphabet="abcABC019_-é\x00\n", max_size=140))
@settings(max_examples=200, deadline=None)
def test_systemd_unit_property(text: str) -> None:
    """Accepted iff the §7.2 charset/length/leading-dash rules all hold."""
    expected_ok = (
        bool(text)
        and len(text) <= MAX_SYSTEMD_UNIT_LENGTH
        and not text.startswith("-")
        and "/" not in text
        and "\\" not in text
        and SYSTEMD_UNIT_RE.fullmatch(text) is not None
    )
    _assert_acceptance(validate_systemd_unit_name, text, expected_ok)


@given(text=st.text(alphabet="abcABC019_-é\x00\n", max_size=140))
@settings(max_examples=200, deadline=None)
def test_env_name_property(text: str) -> None:
    """Accepted iff shape, length, ``_FILE``, and deny patterns all allow it."""
    expected_ok = (
        bool(text)
        and len(text) <= MAX_ENV_NAME_LENGTH
        and ENV_NAME_RE.fullmatch(text) is not None
        and not text.endswith("_FILE")
        and not any(match(pattern, text) for pattern in DENIED_ENV_PATTERNS)
    )
    _assert_acceptance(
        lambda value: validate_env_name(value, denied_env_patterns=DENIED_ENV_PATTERNS),
        text,
        expected_ok,
    )


def _assert_acceptance(
    validator: Any,
    text: str,
    expected_ok: bool,
) -> None:
    """Assert a string validator follows its predicate and echoes accepted text."""
    try:
        result = validator(text)
    except ValidationError:
        assert expected_ok is False
    else:
        assert expected_ok is True
        assert result == text


@given(
    value=st.integers(min_value=-500, max_value=500),
    minimum=st.integers(min_value=-500, max_value=0),
    maximum=st.integers(min_value=0, max_value=500),
    cap=st.integers(min_value=0, max_value=500),
)
@settings(max_examples=200, deadline=None)
def test_bounded_int_property(value: int, minimum: int, maximum: int, cap: int) -> None:
    """Accepted iff inside both inclusive schema bounds and the policy cap."""
    expected_ok = minimum <= value <= maximum and value <= cap
    try:
        result = validate_bounded_int(value, minimum=minimum, maximum=maximum, caps=(cap,))
    except ValidationError:
        assert expected_ok is False
    else:
        assert expected_ok is True
        assert result == value


_CONTROL_STRATEGY = st.characters(min_codepoint=0, max_codepoint=0x1F)


@given(
    prefix=st.text(max_size=8),
    control=_CONTROL_STRATEGY,
    suffix=st.text(max_size=8),
)
@settings(
    max_examples=200,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_path_control_property(prefix: str, control: str, suffix: str, sandbox: Policy) -> None:
    """Any path payload containing a control character is refused as a path."""
    with pytest.raises(ValidationError) as info:
        validate_sandboxed_path(prefix + control + suffix, policy=sandbox)
    assert info.value.code is ErrorCode.E_PATH_REFUSED


@given(parts=st.lists(st.sampled_from(["a", "b", ".."]), min_size=1, max_size=5))
@settings(
    max_examples=100,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_path_parent_segment_property(parts: list[str], sandbox: Policy) -> None:
    """A ``..`` segment is rejected before any resolution, even if it cancels out."""
    assume(".." in parts)
    payload = "/".join(parts)
    with pytest.raises(ValidationError) as info:
        validate_sandboxed_path(payload, policy=sandbox)
    assert info.value.reason == RefusalReason.PARENT_SEGMENT.value


@given(
    segment=st.text(alphabet=string.ascii_letters + "._-", min_size=0, max_size=9).map(
        lambda value: "-" + value
    )
)
@settings(
    max_examples=100,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_path_leading_dash_property(segment: str, sandbox: Policy) -> None:
    """Every leading-dash token is refused for a path/slot parameter (plan T2)."""
    with pytest.raises(ValidationError) as info:
        validate_sandboxed_path(segment, policy=sandbox)
    assert info.value.reason == "leading_dash_segment"
    assert info.value.code is ErrorCode.E_PATH_REFUSED


@given(text=st.text(max_size=80))
@settings(
    max_examples=100,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_path_result_invariants(text: str, sandbox: Policy) -> None:
    """An accepted path is absolute, normalized, and free of ``..`` segments."""
    try:
        result = validate_sandboxed_path(text, policy=sandbox)
    except ValidationError:
        return
    assert os.path.isabs(result)
    assert result == os.path.normpath(result)
    assert ".." not in result.split("/")


# ---------------------------------------------------------------------------
# Property-based tests for the three v1.1 validators (plan §3.2)
# ---------------------------------------------------------------------------

GIT_REVISION_CHARS = frozenset(string.ascii_letters + string.digits + "._~^@/-")
GIT_REVISION_START = frozenset(string.ascii_letters + string.digits + "_@")
REPO_PATH_FORBIDDEN = frozenset("*?[]")
REPO_PATH_ALPHABET = "abcZ09._~^@/-:*?[]\\ \n\t\x00é%$"
TABLE_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
TABLE_IDENTIFIER_ALPHABET = "abcZ09_.-~é \n\t\x00;\"'"


def _predicate_table_identifier(text: str) -> bool:
    """The §3.2 predicate for table identifiers, independent of the code."""
    if not text or len(text) > MAX_TABLE_IDENTIFIER_LENGTH:
        return False
    if _has_control(text) or any(char.isspace() for char in text):
        return False
    if text[0] in "-.~":
        return False
    return TABLE_IDENTIFIER_RE.fullmatch(text) is not None


def _predicate_git_revision(text: str) -> bool:
    """The §3.2 predicate, spelled independently of the implementation."""
    if not text or len(text) > MAX_GIT_REVISION_LENGTH:
        return False
    if _has_control(text) or any(char.isspace() for char in text):
        return False
    if text[0] in "-.~":
        return False
    if any(char not in GIT_REVISION_CHARS for char in text):
        return False
    if text[0] not in GIT_REVISION_START:
        return False
    return not (".." in text or "//" in text or text.endswith("/") or text.endswith(".lock"))


def _predicate_repo_relative_path(text: str) -> bool:
    """The §3.2 predicate for repo-relative paths, independent of the code."""
    if not text or len(text) > MAX_REPO_RELATIVE_PATH_LENGTH:
        return False
    if _has_control(text) or any(char.isspace() for char in text):
        return False
    if text.startswith("/"):
        return False
    if text[0] in "-.~":
        return False
    if "\\" in text:
        return False
    if any(char in REPO_PATH_FORBIDDEN for char in text):
        return False
    segments = text.split("/")
    return not (
        any(segment == "" for segment in segments)
        or any(segment in {".", ".."} for segment in segments)
        or any(segment.startswith("-") for segment in segments)
    )


@given(text=st.text(alphabet=REPO_PATH_ALPHABET, max_size=140))
@settings(max_examples=300, deadline=None)
def test_git_revision_property(text: str) -> None:
    """Accepted exactly when every §3.2 rule holds; accepted tokens are unchanged."""
    _assert_acceptance(validate_git_revision, text, _predicate_git_revision(text))


@given(text=st.text(alphabet=REPO_PATH_ALPHABET, max_size=60))
@settings(max_examples=300, deadline=None)
def test_repo_relative_path_property(text: str) -> None:
    """Accepted exactly when every §3.2 rule holds; accepted paths are unchanged."""
    _assert_acceptance(validate_repo_relative_path, text, _predicate_repo_relative_path(text))


@given(text=st.text(alphabet=TABLE_IDENTIFIER_ALPHABET, max_size=80))
@settings(max_examples=300, deadline=None)
def test_table_identifier_property(text: str) -> None:
    """Accepted exactly when every §3.2 rule holds; accepted names are unchanged."""
    _assert_acceptance(validate_table_identifier, text, _predicate_table_identifier(text))


@given(
    parts=st.lists(
        st.sampled_from(["a", "b", "file.py", "a..b", "naïve", "%00", "dir-1"]),
        min_size=1,
        max_size=4,
    )
)
@settings(max_examples=100, deadline=None)
def test_repo_relative_path_accepts_legal_segment_chains(parts: list[str]) -> None:
    """A chain of legal segments is legal and untouched."""
    text = "/".join(parts)
    assert validate_repo_relative_path(text) == text


@given(
    prefix=st.text(alphabet="abcZ09._~^@/-", max_size=8),
    suffix=st.text(alphabet="abcZ09._~^@/-", max_size=8),
)
@settings(max_examples=100, deadline=None)
def test_git_revision_never_returns_a_rewritten_token(prefix: str, suffix: str) -> None:
    """Accepted tokens round-trip exactly: no normalization, no trimming."""
    text = prefix + "HEAD" + suffix
    try:
        result = validate_git_revision(text)
    except ValidationError:
        return
    assert result == text
