"""Parameter validators — the semantic half of the dispatch contract (plan §7.2).

The executor's structural pass (plan §7.1 step 3) checks JSON Schema shape; this
module implements the named validators that the schema can only *name*
(``x-validator``) and the per-parameter chain that invokes exactly one of them.
The v1.1 extension adds ``git-revision``, ``repo-relative-path`` and
``table-identifier`` (plan §3.2) next to the original seven.

Chain invariant: the value a handler or an argv slot receives is the value this
module returned, and no validator coerces, expands, or rewrites it. Only
``sandboxed-path`` returns a different string, because it returns the lexically
normalized absolute path the component-wise ``lstat`` walk actually visited
(plan R5/P8/T11). Wildcards, shell metacharacters, and unicode in inert values
are preserved byte-for-byte and stay literal.

Every failure raises :class:`ValidationError` with a fixed, caller-safe message.
The auditable cause lives on ``.reason`` (and optionally ``.detail``); the raw
value never appears in ``str(exc)``. ``sandboxed-path`` failures collapse to
``E_PATH_REFUSED`` (plan R12); every other validator raises
``E_INVALID_ARGUMENT``.

Two readings of the plan are deliberate and recorded here:

* ``query-string`` rejects all C0/C1 control characters, not only NUL (plan
  §7.2's literal wording). Section 10.1's MUST_REJECT corpus requires newline
  and carriage-return payloads to be rejected under every string-typed
  parameter, and no legitimate query needs a control character.
* ``sandboxed-path`` rejects any path segment that starts with ``-``. Threat
  T2 and the §10.1 note require leading-dash tokens to be refused for
  path/slot parameters; this layer enforces it before the policy walk.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from enum import StrEnum
from typing import Final

from read_tools.envelope import ErrorCode
from read_tools.policy import (
    MAX_PATTERN_LENGTH,
    InvalidPattern,
    PathRefused,
    Policy,
    match,
    validate_pattern,
)

__all__ = [
    "MAX_ENV_NAME_LENGTH",
    "MAX_GIT_REVISION_LENGTH",
    "MAX_QUERY_LENGTH",
    "MAX_REPO_RELATIVE_PATH_LENGTH",
    "MAX_SYSTEMD_UNIT_LENGTH",
    "MAX_TABLE_IDENTIFIER_LENGTH",
    "VALIDATOR_NAMES",
    "ValidationError",
    "ValidatorName",
    "is_implemented_validator",
    "validate_bounded_int",
    "validate_enum_token",
    "validate_env_name",
    "validate_git_revision",
    "validate_glob_pattern",
    "validate_parameter",
    "validate_query_string",
    "validate_repo_relative_path",
    "validate_sandboxed_path",
    "validate_systemd_unit_name",
    "validate_table_identifier",
]

#: Plan §7.2: ``query-string`` length cap.
MAX_QUERY_LENGTH: Final = 1024

#: Plan §7.2: ``systemd-unit-name`` length cap.
MAX_SYSTEMD_UNIT_LENGTH: Final = 128

#: Plan §7.2: ``env-name`` length cap.
MAX_ENV_NAME_LENGTH: Final = 128

#: Plan §3.2 (v1.1): ``git-revision`` length cap.
MAX_GIT_REVISION_LENGTH: Final = 128

#: Plan §3.2 (v1.1): ``repo-relative-path`` length cap, the v1 path cap.
MAX_REPO_RELATIVE_PATH_LENGTH: Final = 4096

#: Plan §3.2 (v1.1): ``table-identifier`` length cap (64 characters).
MAX_TABLE_IDENTIFIER_LENGTH: Final = 64

_SYSTEMD_UNIT_RE: Final = re.compile(r"[A-Za-z0-9@._:-]{1,128}")
_ENV_NAME_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")

#: Plan §3.2: the complete ``table-identifier`` shape. SQLite table and
#: column names are quoted after validation, so the validator only has to
#: admit the ASCII identifier alphabet and its 64-character cap.
_TABLE_IDENTIFIER_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")

#: Plan §3.2: the first character of a table identifier.
_TABLE_IDENTIFIER_START_RE: Final = re.compile(r"[A-Za-z_]")

#: Audit-reason vocabulary for ``table-identifier`` (plan §3.2).
_TABLE_IDENTIFIER_REASONS: Final[frozenset[str]] = frozenset(
    {
        "not_a_string",
        "empty",
        "too_long",
        "control_character",
        "whitespace",
        "leading_dash",
        "leading_dot",
        "leading_tilde",
        "invalid_start",
        "invalid_character",
    }
)

#: Plan §3.2: the closed ``git-revision`` character set. ``:`` is absent so
#: ``HEAD:/etc/passwd``-style path syntax cannot be expressed.
_GIT_REVISION_RE: Final = re.compile(r"[A-Za-z0-9._~^@/-]+")

#: Plan §3.2: a revision must start with an alphanumeric or ``_``. ``@`` is
#: admitted as well: the same section's acceptance list names the git alias
#: ``@`` for ``HEAD``, which the summary regex ``^[A-Za-z0-9_]`` omits. The
#: stated intent is that no value may start with ``-``, ``.`` or ``~``.
_GIT_REVISION_START_RE: Final = re.compile(r"[A-Za-z0-9_@]")

#: Plan §3.2: characters that make a repo path a pathspec glob.
_REPO_PATH_GLOB_CHARS: Final = frozenset("*?[]")


#: Audit-reason vocabulary for ``git-revision`` (plan §3.2).
_GIT_REVISION_REASONS: Final[frozenset[str]] = frozenset(
    {
        "not_a_string",
        "empty",
        "too_long",
        "control_character",
        "whitespace",
        "leading_dash",
        "leading_dot",
        "leading_tilde",
        "invalid_character",
        "invalid_start",
        "parent_segment",
        "duplicate_slash",
        "trailing_slash",
        "lock_suffix",
    }
)

#: Audit-reason vocabulary for ``repo-relative-path`` (plan §3.2).
_REPO_RELATIVE_PATH_REASONS: Final[frozenset[str]] = frozenset(
    {
        "not_a_string",
        "empty",
        "too_long",
        "control_character",
        "whitespace",
        "absolute_path",
        "leading_dash",
        "leading_dot",
        "leading_tilde",
        "backslash",
        "glob_character",
        "empty_segment",
        "parent_segment",
        "current_segment",
        "leading_dash_segment",
    }
)


class ValidatorName(StrEnum):
    """The declared validator names, exactly as the catalog spells them."""

    SANDBOXED_PATH = "sandboxed-path"
    GLOB_PATTERN = "glob-pattern"
    SYSTEMD_UNIT_NAME = "systemd-unit-name"
    ENV_NAME = "env-name"
    BOUNDED_INT = "bounded-int"
    QUERY_STRING = "query-string"
    ENUM_TOKEN = "enum-token"
    GIT_REVISION = "git-revision"
    REPO_RELATIVE_PATH = "repo-relative-path"
    TABLE_IDENTIFIER = "table-identifier"


#: Closed set used by the catalog loader (row 8) to reject unimplemented names.
VALIDATOR_NAMES: Final[frozenset[str]] = frozenset(member.value for member in ValidatorName)

#: The closed reason vocabularies for the three v1.1 validators.
_REASON_VOCABULARIES: Final[dict[ValidatorName, frozenset[str]]] = {
    ValidatorName.GIT_REVISION: _GIT_REVISION_REASONS,
    ValidatorName.REPO_RELATIVE_PATH: _REPO_RELATIVE_PATH_REASONS,
    ValidatorName.TABLE_IDENTIFIER: _TABLE_IDENTIFIER_REASONS,
}


class ValidationError(ValueError):
    """A parameter failed semantic validation.

    ``validator`` names the rule that rejected the value, ``parameter`` names
    the offending argument key, and ``reason`` is a short auditable category.
    ``detail`` carries non-wire diagnostics (a deny-pattern index, a parse
    message) for the audit record and ``cli --explain``. ``str(exc)`` is fixed
    and never interpolates the rejected value, a path, or a pattern.
    """

    def __init__(
        self,
        validator: str,
        parameter: str,
        reason: str,
        *,
        code: ErrorCode = ErrorCode.E_INVALID_ARGUMENT,
        detail: str | None = None,
    ) -> None:
        self.validator = validator
        self.parameter = parameter
        self.reason = reason
        self.code = code
        self.detail = detail
        super().__init__(f"{validator} rejected parameter {parameter!r}: {reason}")


def is_implemented_validator(name: str) -> bool:
    """Return whether ``name`` is one of the declared validators."""
    return name in VALIDATOR_NAMES


def validate_parameter(
    parameter: str,
    value: object,
    *,
    validator: str | ValidatorName,
    policy: Policy | None = None,
    denied_env_patterns: Iterable[str] = (),
    minimum: int | None = None,
    maximum: int | None = None,
    caps: Iterable[int] = (),
    enum: Sequence[str] = (),
) -> str | int:
    """Run the §7.2 validator named by ``validator`` against ``value``.

    This is the chain entry point the executor calls at plan §7.1 step 5. The
    named validator owns its own type, length, charset, and policy checks; this
    function only resolves the name (rejecting an unimplemented one with
    ``E_INVALID_ARGUMENT``) and supplies the arguments that rule needs.

    ``minimum``/``maximum`` and ``enum`` come from the parameter's JSON Schema;
    ``caps`` are extra upper bounds from the tool's effective limits. A
    ``sandboxed-path`` call requires a :class:`~read_tools.policy.Policy`.
    """
    try:
        name = validator if isinstance(validator, ValidatorName) else ValidatorName(validator)
    except ValueError as exc:
        raw = validator if isinstance(validator, str) else str(validator)
        raise ValidationError(raw, parameter, "unknown_validator") from exc

    if name is ValidatorName.SANDBOXED_PATH:
        if policy is None:
            raise ValueError("sandboxed-path validator requires a policy")
        return validate_sandboxed_path(value, policy=policy, parameter=parameter)
    if name is ValidatorName.GLOB_PATTERN:
        return validate_glob_pattern(value, parameter=parameter)
    if name is ValidatorName.SYSTEMD_UNIT_NAME:
        return validate_systemd_unit_name(value, parameter=parameter)
    if name is ValidatorName.ENV_NAME:
        return validate_env_name(
            value,
            denied_env_patterns=denied_env_patterns,
            parameter=parameter,
        )
    if name is ValidatorName.BOUNDED_INT:
        return validate_bounded_int(
            value,
            minimum=minimum,
            maximum=maximum,
            caps=caps,
            parameter=parameter,
        )
    if name is ValidatorName.QUERY_STRING:
        return validate_query_string(value, parameter=parameter)
    if name is ValidatorName.GIT_REVISION:
        return validate_git_revision(value, parameter=parameter)
    if name is ValidatorName.REPO_RELATIVE_PATH:
        return validate_repo_relative_path(value, parameter=parameter)
    if name is ValidatorName.TABLE_IDENTIFIER:
        return validate_table_identifier(value, parameter=parameter)
    return validate_enum_token(value, enum, parameter=parameter)


# ---------------------------------------------------------------------------
# sandboxed-path
# ---------------------------------------------------------------------------


def validate_sandboxed_path(
    value: object,
    *,
    policy: Policy,
    parameter: str = "path",
) -> str:
    """Validate a filesystem path and return its normalized absolute form.

    Delegates the lexical and component-wise checks to
    :meth:`read_tools.policy.Policy.validate_path` — no ``realpath``, no symlink
    component, denied patterns on the requested and normalized strings — and
    adds the leading-dash token rule from threat T2. The returned string is the
    one a handler may open (plan R5/T11).
    """
    text = _require_string(value, ValidatorName.SANDBOXED_PATH, parameter)
    if _has_leading_dash_segment(text):
        raise ValidationError(
            ValidatorName.SANDBOXED_PATH.value,
            parameter,
            "leading_dash_segment",
            code=ErrorCode.E_PATH_REFUSED,
        )
    try:
        return policy.validate_path(text)
    except PathRefused as exc:
        raise ValidationError(
            ValidatorName.SANDBOXED_PATH.value,
            parameter,
            exc.reason.value,
            code=ErrorCode.E_PATH_REFUSED,
            detail=exc.detail,
        ) from exc


# ---------------------------------------------------------------------------
# glob-pattern
# ---------------------------------------------------------------------------


def validate_glob_pattern(value: object, *, parameter: str = "pattern") -> str:
    """Validate a glob pattern with the project's one pattern grammar.

    The grammar is the deny-list grammar validated by
    :func:`read_tools.policy.validate_pattern`: 256-character cap, segment
    charset ``[A-Za-z0-9._*/?[\\]\\-,]``, no leading ``-``, and no ``..``
    segment. The pattern is never given to a binary; callers expand it with the
    in-process matcher (plan T3).
    """
    text = _require_string(value, ValidatorName.GLOB_PATTERN, parameter)
    try:
        return validate_pattern(text)
    except InvalidPattern as exc:
        raise ValidationError(
            ValidatorName.GLOB_PATTERN.value,
            parameter,
            _glob_reason(text),
            detail=str(exc),
        ) from exc


def _glob_reason(text: str) -> str:
    """Classify a rejected pattern for the audit trail without echoing it."""
    if not text:
        return "empty"
    if len(text) > MAX_PATTERN_LENGTH:
        return "too_long"
    if text.startswith("-"):
        return "leading_dash"
    if ".." in text.split("/"):
        return "parent_segment"
    if _has_control(text):
        return "control_character"
    return "invalid_pattern"


# ---------------------------------------------------------------------------
# systemd-unit-name
# ---------------------------------------------------------------------------


def validate_systemd_unit_name(value: object, *, parameter: str = "unit") -> str:
    """Validate a systemd unit name against plan §7.2.

    Accepted shape: ``[A-Za-z0-9@._:-]{1,128}``, not starting with ``-`` and
    containing no ``/`` or ``\\``. The value is a single argv slot after a
    ``--`` terminator, so no leading-dash token can become a flag.
    """
    text = _require_string(value, ValidatorName.SYSTEMD_UNIT_NAME, parameter)
    if not text:
        raise ValidationError(ValidatorName.SYSTEMD_UNIT_NAME.value, parameter, "empty")
    if len(text) > MAX_SYSTEMD_UNIT_LENGTH:
        raise ValidationError(ValidatorName.SYSTEMD_UNIT_NAME.value, parameter, "too_long")
    if text.startswith("-"):
        raise ValidationError(ValidatorName.SYSTEMD_UNIT_NAME.value, parameter, "leading_dash")
    if "/" in text or "\\" in text:
        raise ValidationError(ValidatorName.SYSTEMD_UNIT_NAME.value, parameter, "path_separator")
    _reject_control(text, ValidatorName.SYSTEMD_UNIT_NAME, parameter)
    if _SYSTEMD_UNIT_RE.fullmatch(text) is None:
        raise ValidationError(ValidatorName.SYSTEMD_UNIT_NAME.value, parameter, "invalid_token")
    return text


# ---------------------------------------------------------------------------
# env-name
# ---------------------------------------------------------------------------


def validate_env_name(
    value: object,
    *,
    denied_env_patterns: Iterable[str] = (),
    parameter: str = "name",
) -> str:
    """Validate an environment variable name against plan §7.2.

    Rules: ``[A-Za-z_][A-Za-z0-9_]{0,127}``, no ``_FILE`` suffix, and no match
    against ``denied_env_patterns``. The deny match reuses the project matcher
    (no ``fnmatch``); an invalid pattern fails closed and denies.
    """
    text = _require_string(value, ValidatorName.ENV_NAME, parameter)
    if not text:
        raise ValidationError(ValidatorName.ENV_NAME.value, parameter, "empty")
    if len(text) > MAX_ENV_NAME_LENGTH:
        raise ValidationError(ValidatorName.ENV_NAME.value, parameter, "too_long")
    _reject_control(text, ValidatorName.ENV_NAME, parameter)
    if _ENV_NAME_RE.fullmatch(text) is None:
        raise ValidationError(ValidatorName.ENV_NAME.value, parameter, "invalid_token")
    if text.endswith("_FILE"):
        raise ValidationError(ValidatorName.ENV_NAME.value, parameter, "file_suffix")
    for index, pattern in enumerate(denied_env_patterns):
        if match(pattern, text):
            raise ValidationError(
                ValidatorName.ENV_NAME.value,
                parameter,
                "denied_pattern",
                detail=f"pattern[{index}]",
            )
    return text


# ---------------------------------------------------------------------------
# bounded-int
# ---------------------------------------------------------------------------


def validate_bounded_int(
    value: object,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
    caps: Iterable[int] = (),
    parameter: str = "value",
) -> int:
    """Validate an integer against schema bounds and policy caps.

    ``minimum``/``maximum`` are inclusive schema bounds; each entry in ``caps``
    is an additional inclusive upper bound from the tool's effective limits.
    Booleans are rejected even though ``bool`` subclasses ``int``: a JSON
    ``true`` is not an integer by the catalog's contract.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(ValidatorName.BOUNDED_INT.value, parameter, "not_an_integer")
    if minimum is not None and value < minimum:
        raise ValidationError(ValidatorName.BOUNDED_INT.value, parameter, "below_minimum")
    if maximum is not None and value > maximum:
        raise ValidationError(ValidatorName.BOUNDED_INT.value, parameter, "above_maximum")
    for cap in caps:
        if value > cap:
            raise ValidationError(ValidatorName.BOUNDED_INT.value, parameter, "above_cap")
    return value


# ---------------------------------------------------------------------------
# query-string
# ---------------------------------------------------------------------------


def validate_query_string(value: object, *, parameter: str = "query") -> str:
    """Validate an in-process query string against plan §7.2.

    Length cap 1024 and no C0/C1 control character. Regex and shell
    metacharacters are intentionally allowed: the value is compiled by our own
    code (or ``str.find``) and never placed in argv (plan T1/T3).
    """
    text = _require_string(value, ValidatorName.QUERY_STRING, parameter)
    if len(text) > MAX_QUERY_LENGTH:
        raise ValidationError(ValidatorName.QUERY_STRING.value, parameter, "too_long")
    _reject_control(text, ValidatorName.QUERY_STRING, parameter)
    return text


# ---------------------------------------------------------------------------
# git-revision (v1.1, plan §3.2)
# ---------------------------------------------------------------------------

_V1_1_LEADING_REASONS: Final = {
    "-": "leading_dash",
    ".": "leading_dot",
    "~": "leading_tilde",
}


def validate_git_revision(value: object, *, parameter: str = "revision") -> str:
    """Validate a git revision token against plan §3.2.

    Accepted shape: 1…128 characters from ``[A-Za-z0-9._~^@/-]``, starting
    with ``[A-Za-z0-9_@]`` (the plan lists ``@`` among the accepted aliases),
    with no ``..``, ``//``, ``:``, trailing ``/`` or ``.lock`` suffix. ``:`` is
    excluded on purpose so ``HEAD:path`` object syntax cannot be expressed, and
    ``..`` so revision ranges cannot. The value is a single positional argument
    after ``--``; it is never parsed as a flag and never reaches a shell.
    """
    text = _require_string(value, ValidatorName.GIT_REVISION, parameter)
    if not text:
        raise _reason(ValidatorName.GIT_REVISION, parameter, "empty")
    if len(text) > MAX_GIT_REVISION_LENGTH:
        raise _reason(ValidatorName.GIT_REVISION, parameter, "too_long")
    if _has_control(text):
        raise _reason(ValidatorName.GIT_REVISION, parameter, "control_character")
    if any(char.isspace() for char in text):
        raise _reason(ValidatorName.GIT_REVISION, parameter, "whitespace")
    leading = _V1_1_LEADING_REASONS.get(text[0])
    if leading is not None:
        raise _reason(ValidatorName.GIT_REVISION, parameter, leading)
    if _GIT_REVISION_RE.fullmatch(text) is None:
        raise _reason(ValidatorName.GIT_REVISION, parameter, "invalid_character")
    if _GIT_REVISION_START_RE.fullmatch(text[0]) is None:
        raise _reason(ValidatorName.GIT_REVISION, parameter, "invalid_start")
    if ".." in text:
        raise _reason(ValidatorName.GIT_REVISION, parameter, "parent_segment")
    if "//" in text:
        raise _reason(ValidatorName.GIT_REVISION, parameter, "duplicate_slash")
    if text.endswith("/"):
        raise _reason(ValidatorName.GIT_REVISION, parameter, "trailing_slash")
    if text.endswith(".lock"):
        raise _reason(ValidatorName.GIT_REVISION, parameter, "lock_suffix")
    return text


# ---------------------------------------------------------------------------
# repo-relative-path (v1.1, plan §3.2)
# ---------------------------------------------------------------------------


def validate_repo_relative_path(value: object, *, parameter: str = "path") -> str:
    """Validate a repository-relative path against plan §3.2.

    Accepted shape: 1…4096 characters, relative to the repository root, with
    no empty, ``.`` or ``..`` segment, no backslash, no control character or
    whitespace, no pathspec glob character (``* ? [ ]``), and no segment that
    starts with ``-``. The value is rendered after ``--`` by the argv runner;
    the validator never touches the filesystem.
    """
    text = _require_string(value, ValidatorName.REPO_RELATIVE_PATH, parameter)
    if not text:
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "empty")
    if len(text) > MAX_REPO_RELATIVE_PATH_LENGTH:
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "too_long")
    if _has_control(text):
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "control_character")
    if any(char.isspace() for char in text):
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "whitespace")
    if text.startswith("/"):
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "absolute_path")
    leading = _V1_1_LEADING_REASONS.get(text[0])
    if leading is not None:
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, leading)
    if "\\" in text:
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "backslash")
    if any(char in _REPO_PATH_GLOB_CHARS for char in text):
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "glob_character")
    segments = text.split("/")
    if any(segment == "" for segment in segments):
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "empty_segment")
    if any(segment == ".." for segment in segments):
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "parent_segment")
    if any(segment == "." for segment in segments):
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "current_segment")
    if any(segment.startswith("-") for segment in segments):
        raise _reason(ValidatorName.REPO_RELATIVE_PATH, parameter, "leading_dash_segment")
    return text


# ---------------------------------------------------------------------------
# table-identifier (v1.1, plan §3.2)
# ---------------------------------------------------------------------------


def validate_table_identifier(value: object, *, parameter: str = "table") -> str:
    """Validate a SQLite table or column name against plan §3.2.

    Accepted shape: ``^[A-Za-z_][A-Za-z0-9_]{0,63}$``. The value is quoted by
    the database layer (``"`` doubled to ``""``) and bound parameters carry
    every non-identifier value, so this validator never sees SQL text. The
    leading ``-``/``.``/``~`` and control-character gates mirror the other
    v1.1 validators even though the regex already excludes them, so the
    audit reason stays specific.
    """
    text = _require_string(value, ValidatorName.TABLE_IDENTIFIER, parameter)
    if not text:
        raise _reason(ValidatorName.TABLE_IDENTIFIER, parameter, "empty")
    if len(text) > MAX_TABLE_IDENTIFIER_LENGTH:
        raise _reason(ValidatorName.TABLE_IDENTIFIER, parameter, "too_long")
    if _has_control(text):
        raise _reason(ValidatorName.TABLE_IDENTIFIER, parameter, "control_character")
    if any(char.isspace() for char in text):
        raise _reason(ValidatorName.TABLE_IDENTIFIER, parameter, "whitespace")
    leading = _V1_1_LEADING_REASONS.get(text[0])
    if leading is not None:
        raise _reason(ValidatorName.TABLE_IDENTIFIER, parameter, leading)
    if _TABLE_IDENTIFIER_RE.fullmatch(text) is None:
        reason = (
            "invalid_start"
            if _TABLE_IDENTIFIER_START_RE.fullmatch(text[0]) is None
            else "invalid_character"
        )
        raise _reason(ValidatorName.TABLE_IDENTIFIER, parameter, reason)
    return text


# ---------------------------------------------------------------------------
# enum-token
# ---------------------------------------------------------------------------


def validate_enum_token(
    value: object,
    allowed: Sequence[str],
    *,
    parameter: str = "value",
) -> str:
    """Validate a closed-set token with byte-exact comparison.

    No case folding and no unicode normalization: ``"ASC"`` is not ``"asc"``.
    The schema's ``enum`` is the source of ``allowed``.
    """
    text = _require_string(value, ValidatorName.ENUM_TOKEN, parameter)
    if text not in allowed:
        raise ValidationError(ValidatorName.ENUM_TOKEN.value, parameter, "not_in_enum")
    return text


# ---------------------------------------------------------------------------
# Shared gates
# ---------------------------------------------------------------------------


def _reason(validator: ValidatorName, parameter: str, reason: str) -> ValidationError:
    """Build a rejection whose reason is a member of the validator's vocabulary.

    The v1.1 validators use a closed tag set so the audit record cannot grow a
    typo. An unlisted tag is a host bug, not model input, and fails loudly.
    """
    vocabulary = _REASON_VOCABULARIES[validator]
    if reason not in vocabulary:
        raise ValueError(f"{reason!r} is not a {validator.value} reason")
    return ValidationError(validator.value, parameter, reason)


def _require_string(value: object, validator: ValidatorName, parameter: str) -> str:
    """Return ``value`` as a string or raise ``not_a_string``.

    Structural validation rejects wrong JSON types first (plan §7.1 step 3);
    this gate is defence in depth so no semantic validator can be handed a
    non-string and fail with a ``TypeError``.
    """
    if not isinstance(value, str):
        raise ValidationError(validator.value, parameter, "not_a_string")
    return value


def _has_control(text: str) -> bool:
    """Return whether ``text`` contains a C0, DEL, or C1 control character."""
    return any(ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in text)


def _reject_control(text: str, validator: ValidatorName, parameter: str) -> None:
    """Raise ``control_character`` when ``text`` contains a control character."""
    if _has_control(text):
        raise ValidationError(validator.value, parameter, "control_character")


def _has_leading_dash_segment(path: str) -> bool:
    """Return whether any non-empty path segment starts with ``-``."""
    return any(part.startswith("-") for part in path.split("/") if part)
