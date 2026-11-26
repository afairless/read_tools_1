"""Native environment-handler pair (plan section 6, family 3).

Rows 19 implements ``list_env_names`` and ``read_env_var`` and contributes both
to :data:`HANDLERS`. The two tools answer narrow questions about the host
process environment:

* ``list_env_names`` returns **names only** — sorted, prefix-filtered and
  filtered through the catalog's ``denied_env_patterns``. It never returns a
  value, so a listing cannot leak a secret even when the name filter misses
  one (plan finding M1/M25).
* ``read_env_var`` returns one exact variable's value, truncated at
  :data:`MAX_ENV_VALUE_BYTES` bytes. A name is refused when it matches
  ``denied_env_patterns`` or ends in ``_FILE`` (plan section 5.3: the coarse
  name filter cannot catch a secret behind an innocuous name, and a ``_FILE``
  variable conventionally points at a secret-bearing path). A value that is an
  existing path denied by the catalog's ``denied_paths`` is refused too, so
  ``PGPASSFILE=~/.gnupg/pgpass`` does not disclose the path even though the
  variable name is innocent.

Both tools read the environment of the **host process** via :mod:`os`; they
never spawn a child, never write, and never import ``pwd``/``grp`` (plan Step
9's verification note). The catalog's ``child_env`` is irrelevant here: it
describes what a child process would be given, not what this process sees.

Truncation is byte-based, not character-based, because the limit is stated in
bytes (plan section 6). A multi-byte UTF-8 sequence at the cap is dropped as a
whole rather than returned as a replacement character; invalid bytes elsewhere
are decoded with ``errors="replace"``, matching the post-processing convention
used for child output. Truncation is reported through
``data["truncated"]`` **and** :attr:`HandlerResult.truncated`, so a caller
cannot miss it.

Missing variables are not an error: ``read_env_var`` returns
``found: false, value: null``. That mirrors ``command_available``'s
``available: false`` result and avoids the closed error enum's path-shaped
``E_NOT_FOUND`` message for a non-path query. A denied name is still refused
before the lookup, so callers cannot use presence/absence as an oracle.

Nothing in the wire payload or the audit record echoes a value on refusal. The
handler raises :class:`ExecutionError` with a fixed reason only; the offending
name/index lives in ``detail``/``details`` alongside the other audit data.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from typing import Final

from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.policy import Policy, match
from read_tools.registry import Handler
from read_tools.validate import MAX_ENV_NAME_LENGTH, ValidationError, validate_env_name

__all__ = [
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "HANDLERS",
    "LIST_ENV_NAMES_HANDLER_ID",
    "MAX_ENV_VALUE_BYTES",
    "READ_ENV_VAR_HANDLER_ID",
    "list_env_names",
    "read_env_var",
]

#: Logical handler ids of the catalog's env tools (plan section 5.1: a logical
#: identifier, never an import path).
LIST_ENV_NAMES_HANDLER_ID: Final = "config.list_env_names"
READ_ENV_VAR_HANDLER_ID: Final = "config.read_env_var"

#: Plan section 6: values are truncated at 4096 bytes.
MAX_ENV_VALUE_BYTES: Final = 4096

#: Fallbacks used when a context carries no merged limit for a key.
DEFAULT_MAX_ENTRIES: Final = 1000
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144

#: A complete environment-variable identifier. The same shape is the prefix
#: rule of plan section 6's ``list_env_names`` parameter.
_ENV_NAME_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def list_env_names(context: DispatchContext) -> HandlerResult:
    """Return sorted, filtered environment-variable names; never values.

    ``prefix`` is optional and, when present, must satisfy
    :data:`_ENV_NAME_RE` (the plan's parameter pattern). A name is skipped —
    and counted in ``meta.skipped`` — when it is not a plain identifier, is
    longer than the ``env-name`` validator accepts, or matches
    ``denied_env_patterns``. The result is sorted **before** the
    ``max_entries`` cap is applied, so a truncated list is deterministic
    rather than dependent on ``os.environ`` iteration order.

    ``max_output_bytes`` bounds the encoded payload; exceeding it is
    ``E_TOO_LARGE``, consistent with ``read_structured_config``. The deadline
    is checked per candidate name.
    """
    _check_deadline(context.deadline)
    prefix = _prefix_argument(context.arguments)
    limits = context.limits
    max_entries = _positive_limit(limits, "max_entries", DEFAULT_MAX_ENTRIES)
    max_output_bytes = _positive_limit(limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)
    patterns = context.policy.denied_env_patterns

    names: list[str] = []
    skipped = 0
    # Snapshot the keys: another thread mutating ``os.environ`` during
    # iteration would otherwise raise RuntimeError out of a read-only tool.
    for name in tuple(os.environ):
        _check_deadline(context.deadline)
        if len(name) > MAX_ENV_NAME_LENGTH or _ENV_NAME_RE.fullmatch(name) is None:
            skipped += 1
            continue
        if prefix is not None and not name.startswith(prefix):
            continue
        if any(match(pattern, name) for pattern in patterns):
            skipped += 1
            continue
        names.append(name)

    names.sort()
    truncated = len(names) > max_entries
    if truncated:
        names = names[:max_entries]

    data: dict[str, object] = {"prefix": prefix, "names": names}
    bytes_out = _encoded_size(data, max_output_bytes=max_output_bytes)
    return HandlerResult(
        data=data,
        truncated=truncated,
        skipped=skipped,
        bytes_out=bytes_out,
    )


def read_env_var(context: DispatchContext) -> HandlerResult:
    """Return one exact environment variable, or ``found: false``.

    The name is re-checked with the canonical ``env-name`` validator — shape,
    length, ``_FILE`` suffix and ``denied_env_patterns`` — even though the
    executor already ran it, so a handler reached through a different wiring
    cannot be used to read a refused name.

    A found value is decoded with ``errors="replace"`` and truncated at
    :data:`MAX_ENV_VALUE_BYTES`; ``data["truncated"]`` reports a cut. Before
    returning, the full value is tested as a path: if it names an **existing**
    path that the catalog's ``denied_paths`` globs refuse, the call is
    ``E_PATH_REFUSED``. Existence is checked with ``lstat`` so a symlink is
    seen without following it; a denied-looking but absent path is returned,
    because the plan's rule is about a path that exists.

    The handler never follows a symlink to read a target and never executes
    anything. Nothing is written. Residual risk (plan section 7.4): the value
    path's ``lstat`` is a single syscall and cannot be interrupted, so a value
    naming a hung network mount can outlive the cooperative deadline.
    """
    _check_deadline(context.deadline)
    patterns = context.policy.denied_env_patterns
    name = _name_argument(context.arguments, patterns)
    _check_deadline(context.deadline)

    raw = _environment_bytes().get(name.encode("ascii"))
    if raw is None:
        data: dict[str, object] = {
            "name": name,
            "found": False,
            "value": None,
            "truncated": False,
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

    full_value = raw.decode("utf-8", errors="replace")
    if _value_is_denied_path(full_value, context.policy):
        raise ExecutionError(
            ErrorCode.E_PATH_REFUSED,
            reason="denied_value_path",
            detail=name,
        )

    truncated = len(raw) > MAX_ENV_VALUE_BYTES
    value = _truncate_utf8(raw) if truncated else full_value

    data = {"name": name, "found": True, "value": value, "truncated": truncated}
    bytes_out = _encoded_size(
        data,
        max_output_bytes=_positive_limit(
            context.limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES
        ),
    )
    return HandlerResult(data=data, truncated=truncated, bytes_out=bytes_out)


# ---------------------------------------------------------------------------
# Argument handling
# ---------------------------------------------------------------------------


def _prefix_argument(arguments: Mapping[str, object]) -> str | None:
    """Return the optional ``prefix``, validated as a leading identifier.

    The plan's parameter pattern has no explicit length bound; the handler
    applies the ``env-name`` length cap because a prefix longer than a legal
    name can only match nothing (plan section 6, ``env-name``).
    """
    value = arguments.get("prefix")
    if value is None:
        return None
    if not isinstance(value, str):
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_a_string", detail="prefix"
        )
    if not value or len(value) > MAX_ENV_NAME_LENGTH or _ENV_NAME_RE.fullmatch(value) is None:
        raise ExecutionError(ErrorCode.E_INVALID_ARGUMENT, reason="invalid_prefix", detail="prefix")
    return value


def _name_argument(arguments: Mapping[str, object], patterns: tuple[str, ...]) -> str:
    """Return the required ``name`` through the canonical env-name validator.

    Catches :class:`ValidationError` and re-raises the plan code as an
    :class:`ExecutionError`, so the handler has one failure type and the wire
    message stays fixed. The validator's ``reason`` is preserved for the audit
    record; the rejected value is not.
    """
    try:
        return validate_env_name(
            arguments.get("name"),
            denied_env_patterns=patterns,
            parameter="name",
        )
    except ValidationError as exc:
        raise ExecutionError(exc.code, reason=exc.reason, detail=exc.parameter) from None


# ---------------------------------------------------------------------------
# Environment access, truncation and value-path screening
# ---------------------------------------------------------------------------


def _environment_bytes() -> Mapping[bytes, bytes]:
    """Return the host environment as bytes, without decoding twice.

    :data:`os.environb` preserves the exact bytes the kernel stores, which is
    what a byte-based truncation limit needs. The fallback exists for a host
    without ``environb`` (not the plan's Linux target) and encodes through
    :func:`os.fsencode`, the same codec :mod:`os` used to decode ``os.environ``.
    """
    environb = getattr(os, "environb", None)
    if isinstance(environb, Mapping):
        return environb
    return {os.fsencode(key): os.fsencode(value) for key, value in os.environ.items()}


def _truncate_utf8(raw: bytes) -> str:
    """Decode at most :data:`MAX_ENV_VALUE_BYTES` bytes on a UTF-8 boundary.

    The cut lands at the byte cap unless the last sequence is incomplete, in
    which case the whole sequence is dropped. Valid bytes elsewhere decode
    normally; invalid bytes become ``U+FFFD`` rather than a lone surrogate,
    which JSON could not carry.
    """
    cut = min(len(raw), MAX_ENV_VALUE_BYTES)
    if cut == 0:
        return ""
    start = cut - 1
    while start > 0 and (raw[start] & 0xC0) == 0x80:
        start -= 1
    lead = raw[start]
    if lead & 0xE0 == 0xC0:
        expected = 2
    elif lead & 0xF0 == 0xE0:
        expected = 3
    elif lead & 0xF8 == 0xF0:
        expected = 4
    else:
        expected = 1
    if cut - start < expected:
        cut = start
    return raw[:cut].decode("utf-8", errors="replace")


def _value_is_denied_path(value: str, policy: Policy) -> bool:
    """Return whether ``value`` names an existing, policy-denied path.

    The path is built lexically (``expanduser``, join relative values to
    ``policy.cwd``, ``normpath``) and never resolved with ``realpath``; the
    deny test uses the same two-string rule as every other path decision. Only
    after a pattern matches do we ``lstat`` the candidate: the plan refuses a
    value that **is an existing path** under a deny pattern, and a denied-
    looking string that names nothing is not a path. ``lstat`` cannot follow a
    final symlink; a file-system error means "not an existing path" here and
    never escapes as a raw ``OSError``.
    """
    if not value:
        return False
    try:
        expanded = os.path.expanduser(value)
        candidate = expanded if os.path.isabs(expanded) else os.path.join(policy.cwd, expanded)
        candidate = os.path.normpath(candidate)
        if not policy.denies(candidate):
            return False
        os.lstat(candidate)
    except (OSError, ValueError, RuntimeError):
        # ``expanduser`` raises RuntimeError when it cannot determine a home
        # directory; a value that cannot be interpreted is not a path.
        return False
    return True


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
    does in the envelope.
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
    LIST_ENV_NAMES_HANDLER_ID: list_env_names,
    READ_ENV_VAR_HANDLER_ID: read_env_var,
}
