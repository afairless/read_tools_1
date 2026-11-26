"""Response envelope, error codes, and OS-error mapping (plan section 7.3).

Every dispatch — native or argv, successful or rejected — exits through one
envelope so a host program never has to guess at a handler's shape:

    {"ok": true,  "tool": ..., "data": {...}, "meta": {...}}
    {"ok": false, "tool": ..., "error": {"code": ..., "message": ...},
     "meta": {...}}

Two properties of this module are load-bearing for the security contract:

* **The error code set is closed.** :class:`ErrorCode` lists exactly the codes
  published in plan section 7.3. There is no catch-all string channel, so a
  bare ``except Exception`` cannot smuggle a new code into the wire format.
* **Messages are fixed.** :data:`ERROR_MESSAGES` binds every code to one
  literal message. Messages never echo filesystem contents, deny patterns,
  symlink targets, environment values, or raw ``OSError`` text (finding M4);
  per-call specifics — the offending argument key, the validator that
  rejected a call, a binary's detected magic bytes — travel in ``details``,
  which is data, not prose, and is audited rather than trusted.

The OS-error table is the contract from plan section 7.3. A bare
``except Exception`` mapping to ``E_INTERNAL`` is a bug; callers route
``OSError`` through :func:`code_for_os_error` so ``ENOENT`` stays
``E_NOT_FOUND`` and ``EACCES`` stays ``E_PERMISSION_DENIED``.
"""

from __future__ import annotations

import errno
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

__all__ = [
    "ERRNO_TO_CODE",
    "ERROR_MESSAGES",
    "Envelope",
    "ErrorCode",
    "ErrorPayload",
    "Meta",
    "code_for_errno",
    "code_for_os_error",
    "error_from_os_error",
]


class ErrorCode(StrEnum):
    """The closed error enum of plan section 7.3.

    ``StrEnum`` (not ``Enum``) so the member *is* its wire value: it compares
    equal to, formats as, and serialises to ``"E_TIMEOUT"`` with no conversion
    step at the JSON boundary.
    """

    E_PRIVILEGED = "E_PRIVILEGED"
    E_UNKNOWN_TOOL = "E_UNKNOWN_TOOL"
    E_INVALID_ARGUMENT = "E_INVALID_ARGUMENT"
    E_PATH_REFUSED = "E_PATH_REFUSED"
    E_NOT_FOUND = "E_NOT_FOUND"
    E_PERMISSION_DENIED = "E_PERMISSION_DENIED"
    E_NOT_REGULAR_FILE = "E_NOT_REGULAR_FILE"
    E_NOT_A_DIRECTORY = "E_NOT_A_DIRECTORY"
    E_BINARY_FILE = "E_BINARY_FILE"
    E_TOO_LARGE = "E_TOO_LARGE"
    E_TOO_MANY_ENTRIES = "E_TOO_MANY_ENTRIES"
    E_DEADLINE_EXCEEDED = "E_DEADLINE_EXCEEDED"
    E_TIMEOUT = "E_TIMEOUT"
    E_BINARY_MISSING = "E_BINARY_MISSING"
    E_PARSE_FAILED = "E_PARSE_FAILED"
    E_UNSUPPORTED_FORMAT = "E_UNSUPPORTED_FORMAT"
    E_UPSTREAM_FAILED = "E_UPSTREAM_FAILED"
    E_UNSUPPORTED_PLATFORM = "E_UNSUPPORTED_PLATFORM"
    E_INVALID_CATALOG = "E_INVALID_CATALOG"
    E_INTERNAL = "E_INTERNAL"


#: One fixed, caller-safe message per code. Keep in sync with plan section 7.3:
#: these are literal strings with no interpolation, no ``os.strerror`` text and
#: no path, pattern, or environment value spliced in.
ERROR_MESSAGES: Mapping[ErrorCode, str] = {
    ErrorCode.E_PRIVILEGED: "Refusing to run with elevated privileges.",
    ErrorCode.E_UNKNOWN_TOOL: "No such tool in the catalog.",
    ErrorCode.E_INVALID_ARGUMENT: "One or more arguments are invalid.",
    ErrorCode.E_PATH_REFUSED: "Path is not permitted by policy.",
    ErrorCode.E_NOT_FOUND: "Path does not exist.",
    ErrorCode.E_PERMISSION_DENIED: "Permission denied.",
    ErrorCode.E_NOT_REGULAR_FILE: "Path is not a regular file.",
    ErrorCode.E_NOT_A_DIRECTORY: "Path is not a directory.",
    ErrorCode.E_BINARY_FILE: "File content is binary, not text.",
    ErrorCode.E_TOO_LARGE: "Input exceeds the configured size cap.",
    ErrorCode.E_TOO_MANY_ENTRIES: "Result exceeds the configured entry cap.",
    ErrorCode.E_DEADLINE_EXCEEDED: "The operation exceeded its deadline.",
    ErrorCode.E_TIMEOUT: "The child process exceeded its timeout.",
    ErrorCode.E_BINARY_MISSING: "The required program is not available.",
    ErrorCode.E_PARSE_FAILED: "Content could not be parsed in the requested format.",
    ErrorCode.E_UNSUPPORTED_FORMAT: "Document format is not supported.",
    ErrorCode.E_UPSTREAM_FAILED: "The child process exited with a failure status.",
    ErrorCode.E_UNSUPPORTED_PLATFORM: "The operation is unsupported on this platform.",
    ErrorCode.E_INVALID_CATALOG: "The catalog document is invalid.",
    ErrorCode.E_INTERNAL: "An internal error occurred.",
}


def _errno_map() -> dict[int, ErrorCode]:
    """Build the plan section 7.3 table from the local ``errno`` module.

    Looked up by name because the numeric values are platform-specific; a
    symbol the host does not define is simply absent from the table rather
    than a hard failure. Unmapped errnos fall back to ``E_INTERNAL`` in
    :func:`code_for_errno`.
    """
    table: dict[int, ErrorCode] = {}

    def add(names: str, code: ErrorCode) -> None:
        """Map each whitespace-separated ``errno`` name to ``code``."""
        for name in names.split():
            value = getattr(errno, name, None)
            if isinstance(value, int):
                table[value] = code

    add("ENOENT", ErrorCode.E_NOT_FOUND)
    add("EACCES EPERM", ErrorCode.E_PERMISSION_DENIED)
    add("ENOTDIR", ErrorCode.E_NOT_A_DIRECTORY)
    add("EISDIR", ErrorCode.E_NOT_REGULAR_FILE)
    add("ELOOP", ErrorCode.E_PATH_REFUSED)
    add("ENAMETOOLONG", ErrorCode.E_INVALID_ARGUMENT)
    add("EMFILE ENFILE ENOMEM", ErrorCode.E_INTERNAL)
    return table


#: ``errno`` value -> :class:`ErrorCode`, straight from plan section 7.3.
#: ``ELOOP`` maps to ``E_PATH_REFUSED`` and is unreachable by design: the
#: executor opens symlink-free paths with ``O_NOFOLLOW``, so a hit means a bug.
ERRNO_TO_CODE: Mapping[int, ErrorCode] = _errno_map()


def code_for_errno(error_number: int | None) -> ErrorCode:
    """Return the plan section 7.3 code for a raw ``errno`` value.

    ``None`` and unmapped values (``ECONNRESET``, an invented number) become
    ``E_INTERNAL``: the table is exhaustive for the failures the pipeline can
    attribute, and everything else is genuinely unexpected.
    """
    if error_number is None:
        return ErrorCode.E_INTERNAL
    return ERRNO_TO_CODE.get(error_number, ErrorCode.E_INTERNAL)


def code_for_os_error(exc: OSError) -> ErrorCode:
    """Return the code for an ``OSError``, using its ``errno`` when present."""
    return code_for_errno(exc.errno)


@dataclass(frozen=True, slots=True)
class ErrorPayload:
    """The ``error`` object of a failed envelope.

    ``message`` is validated against :data:`ERROR_MESSAGES`, so no constructor
    path can emit a message that echoes attacker-influenced data. ``details``
    is the machine-readable escape hatch (``{"detected": "ELF"}``,
    ``{"argument": "path"}``); it is JSON-serialisable data, never prose.
    """

    code: ErrorCode
    message: str
    details: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        """Reject unknown-code/message pairs and fix ``details`` immutably."""
        expected = ERROR_MESSAGES.get(self.code)
        if expected is None:  # pragma: no cover - ErrorCode is closed
            raise ValueError(f"no fixed message for error code {self.code!r}")
        if self.message != expected:
            raise ValueError(f"message for {self.code.value} must be the fixed literal")
        if self.details is not None:
            object.__setattr__(self, "details", dict(self.details))

    @classmethod
    def for_code(cls, code: ErrorCode, details: Mapping[str, Any] | None = None) -> ErrorPayload:
        """Build a payload for ``code`` with its fixed message and no prose."""
        return cls(code=code, message=ERROR_MESSAGES[code], details=details)

    def to_dict(self) -> dict[str, Any]:
        """Return the published ``{code, message[, details]}`` projection."""
        payload: dict[str, Any] = {"code": str(self.code), "message": self.message}
        if self.details is not None:
            payload["details"] = dict(self.details)
        return payload


def error_from_os_error(exc: OSError) -> ErrorPayload:
    """Map an ``OSError`` to a payload without leaking ``str(exc)``.

    ``str(OSError)`` embeds the filename, which may itself be a denied path;
    the fixed message keeps that detail in the audit record instead.
    """
    return ErrorPayload.for_code(code_for_os_error(exc))


@dataclass(frozen=True, slots=True)
class Meta:
    """Envelope metadata, emitted for successes and rejections alike.

    ``skipped`` and ``errors`` are always present (acceptance criterion 9) so
    a vanished pid or an unreadable directory can never be silently dropped
    (finding M23). ``limits_applied`` is the effective cap set after merging
    tool limits over ``limits_defaults`` (plan section 7.1 step 6).
    """

    truncated: bool = False
    duration_ms: int = 0
    limits_applied: Mapping[str, int] = field(default_factory=dict)
    skipped: int = 0
    errors: int = 0

    def __post_init__(self) -> None:
        """Check the counters and take a private copy of ``limits_applied``."""
        for name in ("duration_ms", "skipped", "errors"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"meta.{name} must be an int")
            if value < 0:
                raise ValueError(f"meta.{name} must be non-negative")
        if not isinstance(self.truncated, bool):
            raise TypeError("meta.truncated must be a bool")
        object.__setattr__(self, "limits_applied", dict(self.limits_applied))

    def to_dict(self) -> dict[str, Any]:
        """Return the wire projection of this metadata object."""
        return {
            "truncated": self.truncated,
            "duration_ms": self.duration_ms,
            "limits_applied": dict(self.limits_applied),
            "skipped": self.skipped,
            "errors": self.errors,
        }


@dataclass(frozen=True, slots=True)
class Envelope:
    """One dispatch result: ``data`` on success, ``error`` on failure.

    Construct through :meth:`success` / :meth:`failure`; the direct constructor
    still re-checks the invariant so a mis-built envelope fails loudly at the
    single exit point of the pipeline rather than reaching the caller.
    """

    ok: bool
    tool: str
    meta: Meta = field(default_factory=Meta)
    data: Any = None
    error: ErrorPayload | None = None

    def __post_init__(self) -> None:
        """Enforce exactly one of ``data`` / ``error`` and a sane ``tool``."""
        if not self.tool:
            raise ValueError("envelope.tool must be a non-empty tool name")
        if not self.ok and self.error is None:
            raise ValueError("a failed envelope requires an error payload")
        if self.ok and self.error is not None:
            raise ValueError("a successful envelope must not carry an error")
        if not self.ok and self.data is not None:
            raise ValueError("a failed envelope must not carry data")

    @classmethod
    def success(cls, tool: str, data: Any, meta: Meta | None = None) -> Envelope:
        """Build an ``ok: true`` envelope for ``tool``."""
        return cls(ok=True, tool=tool, data=data, meta=meta if meta is not None else Meta())

    @classmethod
    def failure(
        cls,
        tool: str,
        error: ErrorPayload | ErrorCode,
        meta: Meta | None = None,
        *,
        details: Mapping[str, Any] | None = None,
    ) -> Envelope:
        """Build an ``ok: false`` envelope from a code or a whole payload.

        ``details`` is only meaningful with a bare code; passing both a payload
        that already carries details and ``details`` is rejected rather than
        merged, so the audited payload is always the one the caller built.
        """
        if isinstance(error, ErrorCode):
            error = ErrorPayload.for_code(error, details)
        elif details is not None:
            raise ValueError("pass details with a code, not with a built payload")
        return cls(ok=False, tool=tool, error=error, meta=meta if meta is not None else Meta())

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready envelope.

        Only the relevant arm is emitted — a success has no ``error`` key and a
        failure has no ``data`` key — so consumers can branch on ``ok`` without
        distinguishing an absent key from a ``null`` one.
        """
        envelope: dict[str, Any] = {"ok": self.ok, "tool": self.tool}
        if self.ok:
            envelope["data"] = self.data
        else:
            assert self.error is not None  # guaranteed by __post_init__
            envelope["error"] = self.error.to_dict()
        envelope["meta"] = self.meta.to_dict()
        return envelope
