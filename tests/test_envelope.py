"""Tests for ``read_tools.envelope`` (plan section 7.3, TODO row 5).

The envelope is the only shape a host program sees, so the tests pin the three
contracts the plan states literally: a closed error-code enum, one fixed
message per code that cannot echo caller-influenced data, and the errno table.
The success/failure invariants are exercised through both the class methods and
the bare constructor, because step 6's single ``_finish()`` exit may build
envelopes either way.
"""

from __future__ import annotations

import errno
import json
from typing import Any, cast

import pytest

from read_tools.envelope import (
    ERRNO_TO_CODE,
    ERROR_MESSAGES,
    Envelope,
    ErrorCode,
    ErrorPayload,
    Meta,
    code_for_errno,
    code_for_os_error,
    error_from_os_error,
)

#: The closed enum of plan section 7.3, transcribed from the document rather
#: than derived from the implementation, so a dropped or invented code fails.
PLAN_CODES = (
    "E_PRIVILEGED",
    "E_UNKNOWN_TOOL",
    "E_INVALID_ARGUMENT",
    "E_PATH_REFUSED",
    "E_NOT_FOUND",
    "E_PERMISSION_DENIED",
    "E_NOT_REGULAR_FILE",
    "E_NOT_A_DIRECTORY",
    "E_BINARY_FILE",
    "E_TOO_LARGE",
    "E_TOO_MANY_ENTRIES",
    "E_DEADLINE_EXCEEDED",
    "E_TIMEOUT",
    "E_BINARY_MISSING",
    "E_PARSE_FAILED",
    "E_UNSUPPORTED_FORMAT",
    "E_UPSTREAM_FAILED",
    "E_UNSUPPORTED_PLATFORM",
    "E_INVALID_CATALOG",
    "E_INTERNAL",
)

#: The errno contract table of plan section 7.3, keyed by errno symbol name.
PLAN_ERRNO_TABLE = (
    ("ENOENT", "E_NOT_FOUND"),
    ("EACCES", "E_PERMISSION_DENIED"),
    ("EPERM", "E_PERMISSION_DENIED"),
    ("ENOTDIR", "E_NOT_A_DIRECTORY"),
    ("EISDIR", "E_NOT_REGULAR_FILE"),
    ("ELOOP", "E_PATH_REFUSED"),
    ("ENAMETOOLONG", "E_INVALID_ARGUMENT"),
    ("EMFILE", "E_INTERNAL"),
    ("ENFILE", "E_INTERNAL"),
    ("ENOMEM", "E_INTERNAL"),
)


def test_error_code_set_is_closed_and_exact() -> None:
    """The enum contains exactly the plan's codes and nothing else."""
    assert tuple(code.value for code in ErrorCode) == PLAN_CODES
    assert {member.value for member in ErrorCode} == set(PLAN_CODES)


@pytest.mark.parametrize("code", list(ErrorCode))
def test_error_code_is_its_own_wire_value(code: ErrorCode) -> None:
    """``StrEnum`` members serialise with no conversion step at the JSON edge."""
    assert str(code) == code.value
    assert f"{code}" == code.value
    assert json.dumps({"code": code}) == json.dumps({"code": code.value})


def test_unsupported_format_has_the_plan_message() -> None:
    """v1.1 plan section 3.3 adds one code with one literal message."""
    payload = ErrorPayload.for_code(ErrorCode.E_UNSUPPORTED_FORMAT, {"reason": "use_read_file"})

    assert payload.message == "Document format is not supported."
    assert payload.to_dict() == {
        "code": "E_UNSUPPORTED_FORMAT",
        "message": "Document format is not supported.",
        "details": {"reason": "use_read_file"},
    }


def test_every_code_has_one_fixed_human_safe_message() -> None:
    """Messages are present, unique, non-empty, and free of interpolation."""
    assert set(ERROR_MESSAGES) == set(ErrorCode)
    messages = list(ERROR_MESSAGES.values())
    assert len(set(messages)) == len(messages), "messages must be distinguishable"
    for code, message in ERROR_MESSAGES.items():
        assert message and message.endswith("."), code
        # Fixed literals only: no format placeholders, no errno text splicing.
        assert "{" not in message and "}" not in message and "%" not in message, code


@pytest.mark.parametrize(("symbol", "expected"), PLAN_ERRNO_TABLE)
def test_errno_table_matches_plan(symbol: str, expected: str) -> None:
    """Every plan-listed errno maps to its plan-listed code."""
    value = getattr(errno, symbol, None)
    if value is None:  # pragma: no cover - POSIX hosts define all of these
        pytest.skip(f"host does not define errno.{symbol}")
    assert ERRNO_TO_CODE[value] is ErrorCode(expected)
    assert code_for_errno(value) is ErrorCode(expected)


def test_errno_table_has_no_stray_entries() -> None:
    """The table maps only plan-listed values, all to enum members."""
    documented = {
        getattr(errno, symbol)
        for symbol, _ in PLAN_ERRNO_TABLE
        if getattr(errno, symbol, None) is not None
    }
    assert set(ERRNO_TO_CODE) == documented
    assert all(isinstance(code, ErrorCode) for code in ERRNO_TO_CODE.values())


@pytest.mark.parametrize("error_number", [None, -1, 0, 999_999, errno.ECONNRESET])
def test_unmapped_errno_is_internal(error_number: int | None) -> None:
    """Unmapped or absent errnos are genuinely unexpected: ``E_INTERNAL``."""
    assert code_for_errno(error_number) is ErrorCode.E_INTERNAL


def test_code_for_os_error_uses_errno() -> None:
    """A real ``OSError`` subclass maps through its ``errno`` field."""
    missing = FileNotFoundError(errno.ENOENT, "No such file", "/etc/shadow")
    denied = PermissionError(errno.EACCES, "Permission denied", "/etc/shadow")
    not_a_dir = NotADirectoryError(errno.ENOTDIR, "Not a directory", "/etc/shadow")
    is_a_dir = IsADirectoryError(errno.EISDIR, "Is a directory", "/etc/shadow")
    unknown = OSError(errno.ECONNRESET, "Connection reset")
    without_errno = OSError("no errno")

    assert code_for_os_error(missing) is ErrorCode.E_NOT_FOUND
    assert code_for_os_error(denied) is ErrorCode.E_PERMISSION_DENIED
    assert code_for_os_error(not_a_dir) is ErrorCode.E_NOT_A_DIRECTORY
    assert code_for_os_error(is_a_dir) is ErrorCode.E_NOT_REGULAR_FILE
    assert code_for_os_error(unknown) is ErrorCode.E_INTERNAL
    assert code_for_os_error(without_errno) is ErrorCode.E_INTERNAL


def test_os_error_payload_does_not_leak_the_filename() -> None:
    """Finding M4: ``str(OSError)`` carries the path, the message must not."""
    exc = PermissionError(errno.EACCES, "host-specific strerror", "/home/tr/.ssh/id_rsa")
    payload = error_from_os_error(exc)
    rendered = json.dumps(payload.to_dict())

    assert payload.code is ErrorCode.E_PERMISSION_DENIED
    assert payload.message == ERROR_MESSAGES[ErrorCode.E_PERMISSION_DENIED]
    assert ".ssh" not in rendered and "id_rsa" not in rendered
    assert "host-specific strerror" not in rendered


@pytest.mark.parametrize("code", list(ErrorCode))
def test_error_payload_for_code_uses_the_fixed_message(code: ErrorCode) -> None:
    """``for_code`` is the only sanctioned constructor and never drifts."""
    payload = ErrorPayload.for_code(code)
    assert payload.code is code
    assert payload.message == ERROR_MESSAGES[code]
    assert payload.details is None
    assert payload.to_dict() == {"code": code.value, "message": ERROR_MESSAGES[code]}


def test_error_payload_details_are_copied_into_the_wire_form() -> None:
    """``details`` carries machine data (detected binary type, argument key)."""
    details = {"detected": "ELF", "argument": "path"}
    payload = ErrorPayload.for_code(ErrorCode.E_BINARY_FILE, details)
    details["detected"] = "tampered"

    assert payload.details == {"detected": "ELF", "argument": "path"}
    assert payload.to_dict()["details"] == {"detected": "ELF", "argument": "path"}


def test_error_payload_rejects_a_custom_message() -> None:
    """A message that is not the fixed literal would be a leak channel."""
    with pytest.raises(ValueError, match="fixed literal"):
        ErrorPayload(code=ErrorCode.E_NOT_FOUND, message="/etc/shadow is missing")


def test_error_payload_with_unknown_code_has_no_message() -> None:
    """The closed enum means lookup can only miss for a forged code."""
    forged = cast(ErrorCode, "E_NOT_A_REAL_CODE")
    with pytest.raises(ValueError, match="no fixed message"):
        ErrorPayload(code=forged, message="whatever")


def test_meta_defaults_and_wire_shape() -> None:
    """``skipped`` and ``errors`` are always present (acceptance criterion 9)."""
    meta = Meta()
    assert meta.to_dict() == {
        "truncated": False,
        "duration_ms": 0,
        "limits_applied": {},
        "skipped": 0,
        "errors": 0,
    }
    full = Meta(
        truncated=True,
        duration_ms=12,
        limits_applied={"max_entries": 1000, "deadline_seconds": 5},
        skipped=3,
        errors=1,
    )
    assert full.to_dict() == {
        "truncated": True,
        "duration_ms": 12,
        "limits_applied": {"max_entries": 1000, "deadline_seconds": 5},
        "skipped": 3,
        "errors": 1,
    }


def test_meta_copies_limits_and_emits_a_fresh_dict() -> None:
    """Caller-held mutable state cannot retroactively change an envelope."""
    limits = {"max_lines": 10}
    meta = Meta(limits_applied=limits)
    limits["max_lines"] = 99

    projection = meta.to_dict()
    projection["limits_applied"]["max_lines"] = 0

    assert meta.to_dict()["limits_applied"] == {"max_lines": 10}


@pytest.mark.parametrize("field_name", ["duration_ms", "skipped", "errors"])
def test_meta_counters_must_be_non_negative_ints(field_name: str) -> None:
    """Counters are integers, not truthy stand-ins, and never go negative."""
    bad_values: list[Any] = [-1, "3", True]
    for value in bad_values:
        kwargs = cast(Any, {field_name: value})
        with pytest.raises((ValueError, TypeError), match="must be"):
            Meta(**kwargs)


def test_meta_truncated_must_be_a_bool() -> None:
    """``truncated`` is a bool on the wire, not a count or a string."""
    with pytest.raises(TypeError, match="truncated"):
        Meta(truncated=cast(Any, 1))


def test_success_envelope_wire_shape() -> None:
    """A success carries ``data`` and no ``error`` key."""
    meta = Meta(duration_ms=1, limits_applied={"max_output_bytes": 262144}, skipped=2)
    envelope = Envelope.success("disk_usage", {"path": "/home/tr", "total_bytes": 0}, meta)
    wire = envelope.to_dict()

    assert envelope.ok is True
    assert wire == {
        "ok": True,
        "tool": "disk_usage",
        "data": {"path": "/home/tr", "total_bytes": 0},
        "meta": {
            "truncated": False,
            "duration_ms": 1,
            "limits_applied": {"max_output_bytes": 262144},
            "skipped": 2,
            "errors": 0,
        },
    }
    assert "error" not in wire


def test_success_envelope_defaults_to_empty_meta() -> None:
    """``Envelope.success`` without meta still emits the mandatory counters."""
    wire = Envelope.success("load_average", {"one": 0.1}).to_dict()
    assert wire["meta"]["skipped"] == 0
    assert wire["meta"]["errors"] == 0
    assert wire["meta"]["duration_ms"] == 0


def test_failure_envelope_wire_shape() -> None:
    """A failure carries ``error`` and no ``data`` key (plan section 7.3)."""
    envelope = Envelope.failure("read_file", ErrorCode.E_PATH_REFUSED)
    wire = envelope.to_dict()

    assert envelope.ok is False
    assert wire == {
        "ok": False,
        "tool": "read_file",
        "error": {
            "code": "E_PATH_REFUSED",
            "message": ERROR_MESSAGES[ErrorCode.E_PATH_REFUSED],
        },
        "meta": {
            "truncated": False,
            "duration_ms": 0,
            "limits_applied": {},
            "skipped": 0,
            "errors": 0,
        },
    }
    assert "data" not in wire


def test_failure_envelope_accepts_a_built_payload() -> None:
    """The executor may build the payload first, then wrap it."""
    payload = ErrorPayload.for_code(ErrorCode.E_BINARY_FILE, {"detected": "ELF"})
    wire = Envelope.failure("read_file", payload).to_dict()
    assert wire["error"] == payload.to_dict()


def test_failure_envelope_passes_details_for_a_bare_code() -> None:
    """Per-call specifics ride in ``details``, never in the fixed message."""
    wire = Envelope.failure(
        "read_file", ErrorCode.E_INVALID_ARGUMENT, details={"argument": "path"}
    ).to_dict()
    assert wire["error"]["code"] == "E_INVALID_ARGUMENT"
    assert wire["error"]["details"] == {"argument": "path"}
    assert wire["error"]["message"] == ERROR_MESSAGES[ErrorCode.E_INVALID_ARGUMENT]


def test_failure_envelope_rejects_details_with_a_built_payload() -> None:
    """Two detail channels would make the audited payload ambiguous."""
    payload = ErrorPayload.for_code(ErrorCode.E_BINARY_FILE, {"detected": "ELF"})
    with pytest.raises(ValueError, match="with a code"):
        Envelope.failure("read_file", payload, details={"detected": "PNG"})


def test_envelope_requires_a_tool_name() -> None:
    """Every envelope names the tool, including rejected unknown-tool calls."""
    with pytest.raises(ValueError, match="tool name"):
        Envelope.success("", {"x": 1})


def test_envelope_invariants_are_checked_by_the_constructor() -> None:
    """The ``_finish()`` exit cannot emit a half-built envelope."""
    payload = ErrorPayload.for_code(ErrorCode.E_INTERNAL)

    with pytest.raises(ValueError, match="requires an error payload"):
        Envelope(ok=False, tool="read_file")
    with pytest.raises(ValueError, match="must not carry an error"):
        Envelope(ok=True, tool="read_file", data={"x": 1}, error=payload)
    with pytest.raises(ValueError, match="must not carry data"):
        Envelope(ok=False, tool="read_file", data={"x": 1}, error=payload)


def test_envelopes_are_json_serialisable_round_trip() -> None:
    """Both arms survive ``json.dumps``/``loads`` unchanged."""
    for envelope in (
        Envelope.success("disk_usage", {"total_bytes": 0}),
        Envelope.failure("disk_usage", ErrorCode.E_NOT_FOUND, details={"path": "[denied]"}),
    ):
        encoded = json.dumps(envelope.to_dict())
        assert json.loads(encoded) == envelope.to_dict()
        assert isinstance(json.loads(encoded)["meta"]["skipped"], int)


def test_envelope_meta_is_immutable_snapshot() -> None:
    """Repeated projections are equal and independent of caller mutation."""
    envelope = Envelope.success("stat_path", {"size": 1}, Meta(limits_applied={"max_depth": 8}))
    first = envelope.to_dict()
    first["meta"]["limits_applied"]["max_depth"] = 0

    assert envelope.to_dict()["meta"]["limits_applied"] == {"max_depth": 8}
