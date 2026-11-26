"""Native structured-config handler (plan section 6, family 3).

Row 18 implements ``read_structured_config`` and contributes it to
:data:`HANDLERS`.

The handler answers "what does this config file say?" by parsing it **in
process**, never by spawning a binary and never by rewriting it:

* ``json`` uses :func:`json.loads`;
* ``toml`` uses :func:`tomllib.loads` (read-only: no TOML writer exists in the
  standard library and none is needed);
* ``ini`` uses :class:`configparser.ConfigParser` with ``interpolation=None``.
  Interpolation is deliberately disabled (plan R10): ``%(name)s`` in a value is
  data the caller may want to see, not a template this tool should expand.
  ``strict=True`` keeps a duplicate section or option a parse failure rather
  than a silent last-writer-wins. The document is the mapping of section name
  to that section's effective option values, so ``[DEFAULT]`` values appear in
  every section and ``DEFAULT`` is not itself reported as a section — that is
  :mod:`configparser`'s documented model, not an invention here.

``yaml`` and ``env`` are deliberately absent (plan R10): YAML is deferred and
an ``env`` format collides with the ``**/.env`` deny pattern. A file in either
shape is refused by the closed ``format`` enum before this handler runs.

Failure mapping is the plan's (section 7.3, finding M3): malformed content is
``E_PARSE_FAILED``, never ``E_UPSTREAM_FAILED`` and never a traceback. The
same code covers a UTF-8 decode failure, a JSON/TOML/INI syntax error, a
document shape the wire envelope could not carry (a TOML ``inf``/``nan`` has no
JSON representation), and a selected value that is not serialisable at all.
A binary file is refused earlier with ``E_BINARY_FILE`` and the magic-byte
classification in ``details["detected"]``, using the same classifier as
``read_file``.

Caps are honoured without guessing at ``st_size`` (finding M7):

* ``max_input_bytes`` bounds the bytes read. One extra byte is probed only to
  distinguish "exactly at the cap" from "more follows"; a document that needs
  more than the cap is ``E_TOO_LARGE`` because a truncated document cannot be
  parsed honestly;
* ``max_output_bytes`` bounds the encoded result payload. A whole document
  that does not fit is ``E_TOO_LARGE``; the caller can re-ask with a dotted
  ``key`` and receive a subtree instead;
* the cooperative ``deadline_seconds`` is checked between chunks and before
  parsing, and expiry raises ``E_DEADLINE_EXCEEDED``. Parsing itself is one
  library call and cannot be interrupted (plan section 7.4) — a pathological
  megabyte of TOML can outlive the budget.

A ``key`` is a dotted path of mapping keys. Segments are restricted to
``[A-Za-z0-9_]`` followed by ``[A-Za-z0-9_-]`` so that a key can never be a
directory traversal, a flag, a control character, or a shell metacharacter
(the plan's injection corpus must be rejected under every string-typed
parameter). The restriction also means a quoted TOML or JSON key containing a
dot, a space, or a non-ASCII character cannot be addressed with ``key``; ask
for the parent object instead. A missing or non-mapping path is
``E_INVALID_ARGUMENT`` — the document parsed, the caller asked for something it
does not contain.

Nothing is written: no cache, no temp file, no log line. The module contains no
subprocess call, no ``eval``, no ``realpath`` and no interpolation of caller
data into anything but a parsed Python object.
"""

from __future__ import annotations

import configparser
import datetime
import json
import math
import os
import re
import stat
import tomllib
from collections.abc import Mapping
from typing import Final

from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.native.files import MAGIC_WINDOW_BYTES, READ_CHUNK_BYTES, classify_binary
from read_tools.registry import Handler

__all__ = [
    "CONFIG_FORMATS",
    "DEFAULT_MAX_INPUT_BYTES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "HANDLERS",
    "MAX_KEY_LENGTH",
    "READ_STRUCTURED_CONFIG_HANDLER_ID",
    "read_structured_config",
]

#: Logical handler id of the catalog's ``read_structured_config`` tool
#: (plan section 5.1: a logical identifier, never an import path).
READ_STRUCTURED_CONFIG_HANDLER_ID: Final = "config.read_structured_config"

#: Plan section 6 / R10: the closed format enum. ``yaml`` and ``env`` are
#: absent by decision, not by omission.
CONFIG_FORMATS: Final[tuple[str, ...]] = ("json", "toml", "ini")

#: Fallbacks used when a context carries no merged limit for a key.
DEFAULT_MAX_INPUT_BYTES: Final = 1048576
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144

#: Longest dotted ``key`` accepted by the handler (the catalog schema is
#: expected to declare the same bound as ``maxLength``).
MAX_KEY_LENGTH: Final = 512

#: One segment of a dotted key. The first character excludes ``-`` (flag
#: injection) and ``.`` (an empty or ``..`` segment), and the rest excludes
#: every control character, path separator and shell metacharacter by
#: construction.
_KEY_SEGMENT_RE: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*\Z")


def read_structured_config(context: DispatchContext) -> HandlerResult:
    """Return the parsed document, or the subtree named by ``key``.

    ``path`` has already passed the sandboxed-path validator, so it is
    absolute, normalized and symlink-free; the handler still opens it with
    ``O_NOFOLLOW`` as a wiring guard. ``format`` is required and belongs to
    :data:`CONFIG_FORMATS`; ``key`` is optional and must satisfy
    :data:`_KEY_SEGMENT_RE` segment by segment.

    The result payload is ``{path, format, key, value}``. ``key`` is echoed as
    ``null`` when the whole document is returned, and ``value`` is the parsed
    JSON/TOML/INI value with TOML dates and times rendered as ISO 8601 strings
    (JSON has no temporal type).

    Non-regular files raise ``E_NOT_REGULAR_FILE`` after ``fstat`` on the open
    fd; binary content raises ``E_BINARY_FILE`` with ``details["detected"]``;
    malformed content raises ``E_PARSE_FAILED``; a cap or deadline raises its
    own plan code. Nothing in the wire message echoes file content, a path, or
    a parse error string.
    """
    arguments = context.arguments
    path = _string_argument(arguments, "path")
    document_format = _format_argument(arguments, "format")
    key = _key_argument(arguments, "key")

    limits = context.limits
    max_input_bytes = _positive_limit(limits, "max_input_bytes", DEFAULT_MAX_INPUT_BYTES)
    max_output_bytes = _positive_limit(limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)

    raw = _read_bytes(path, max_input_bytes=max_input_bytes, deadline=context.deadline)

    detected = classify_binary(raw[:MAGIC_WINDOW_BYTES])
    if detected is not None:
        raise ExecutionError(
            ErrorCode.E_BINARY_FILE,
            reason="binary_content",
            detail=detected,
            details={"detected": detected},
        )

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="invalid_utf8") from None

    # A BOM is an encoding artefact, not document content; JSON parsers refuse
    # it, and no format here assigns it a meaning.
    document = _parse_document(text.removeprefix("\ufeff"), document_format)
    selected = _select(document, key)
    value = _json_value(selected)

    if context.deadline is not None:
        context.deadline.check()

    data: dict[str, object] = {
        "path": path,
        "format": document_format,
        "key": key,
        "value": value,
    }
    bytes_out = _encoded_size(data, max_output_bytes=max_output_bytes)
    return HandlerResult(data=data, bytes_out=bytes_out)


def _read_bytes(
    path: str,
    *,
    max_input_bytes: int,
    deadline: Deadline | None,
) -> bytes:
    """Read ``path`` as bytes, bounded by the cap and the deadline.

    ``O_NOFOLLOW`` closes the window between the validator's ``lstat`` walk and
    this open; ``O_NONBLOCK`` means a FIFO cannot hang the process while it is
    being identified as a non-regular file. ``fstat`` on the open fd — never
    the path — is what decides regularity, and ``st_size`` is never trusted
    (finding M7).

    Reaching ``max_input_bytes`` with more content behind it raises
    ``E_TOO_LARGE``: a config document truncated by a budget cannot be parsed,
    so returning a partial parse would be a wrong answer rather than a partial
    one.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExecutionError(ErrorCode.E_NOT_REGULAR_FILE, reason="not_regular_file")

        pieces: list[bytes] = []
        total = 0
        while total < max_input_bytes:
            if deadline is not None:
                deadline.check()
            chunk = os.read(fd, min(READ_CHUNK_BYTES, max_input_bytes - total))
            if not chunk:
                return b"".join(pieces)
            pieces.append(chunk)
            total += len(chunk)

        if deadline is not None:
            deadline.check()
        # One probe byte distinguishes "exactly at the cap" from "more
        # follows"; it is never returned or parsed.
        if os.read(fd, 1):
            raise ExecutionError(ErrorCode.E_TOO_LARGE, reason="input_cap_exceeded")
        return b"".join(pieces)
    finally:
        os.close(fd)


def _parse_document(text: str, document_format: str) -> object:
    """Parse ``text`` with the named format or raise ``E_PARSE_FAILED``.

    ``str`` content comes from a strict UTF-8 decode, so every failure here is
    a syntax or shape failure in the requested format. ``ValueError`` covers
    :class:`json.JSONDecodeError`; :class:`configparser.Error` is its own
    hierarchy and is caught separately. No exception text is placed on the
    wire or in the audit record: it can contain a line of the file.
    """
    if document_format == "json":
        try:
            return json.loads(text)
        except ValueError:
            raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="json_parse_error") from None

    if document_format == "toml":
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="toml_parse_error") from None

    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        parser.read_string(text)
    except (configparser.Error, ValueError):
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="ini_parse_error") from None
    # ``raw=True`` keeps ``%(name)s`` literal; ``items`` applies DEFAULT
    # inheritance, which is configparser's documented INI semantics.
    return {section: dict(parser.items(section, raw=True)) for section in parser.sections()}


def _select(document: object, key: str | None) -> object:
    """Return the subtree of ``document`` named by the dotted ``key``.

    ``key`` is ``None`` for the whole document. Every segment must name a
    mapping entry; a missing key, or a path that tries to descend into a
    scalar or a list, is ``E_INVALID_ARGUMENT`` with reason ``key_not_found``.
    The offending segment is not echoed: it is caller-supplied data and belongs
    in neither the fixed message nor the audit record.
    """
    if key is None:
        return document
    node: object = document
    for segment in key.split("."):
        if not isinstance(node, Mapping) or segment not in node:
            raise ExecutionError(ErrorCode.E_INVALID_ARGUMENT, reason="key_not_found")
        node = node[segment]
    return node


def _json_value(value: object) -> object:
    """Convert one parsed value into the JSON data model.

    ``json`` already produces JSON types and INI produces strings, so this is
    mostly identity. TOML adds ``datetime``/``date``/``time``, rendered as ISO
    8601 strings, and non-finite floats, which JSON cannot carry and which are
    refused with ``E_PARSE_FAILED``. An unrecognised type is refused the same
    way rather than smuggled into the envelope.
    """
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, float) and not math.isfinite(value):
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="non_finite_number")
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    raise ExecutionError(  # pragma: no cover - no stdlib parser yields another type
        ErrorCode.E_PARSE_FAILED, reason="unsupported_value_type"
    )


def _encoded_size(payload: Mapping[str, object], *, max_output_bytes: int) -> int:
    """Return the encoded payload size, or raise ``E_TOO_LARGE`` above the cap.

    The size is the UTF-8 byte length of the payload exactly as the wire
    encoder writes it (no ASCII escaping, no spaces), so
    ``meta.limits_applied.max_output_bytes`` means what it says. A whole
    document that does not fit is an error, not silently truncated JSON.
    """
    try:
        encoded = json.dumps(
            dict(payload),
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError):  # pragma: no cover - _json_value normalises the value
        raise ExecutionError(ErrorCode.E_PARSE_FAILED, reason="not_json_serialisable") from None
    if len(encoded) > max_output_bytes:
        raise ExecutionError(ErrorCode.E_TOO_LARGE, reason="output_cap_exceeded")
    return len(encoded)


def _string_argument(arguments: Mapping[str, object], name: str) -> str:
    """Return a string argument or fail through the closed error enum."""
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_a_string", detail=name
        )
    return value


def _format_argument(arguments: Mapping[str, object], name: str) -> str:
    """Return the required closed-set ``format`` argument."""
    value = arguments.get(name)
    if not isinstance(value, str) or value not in CONFIG_FORMATS:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_in_enum", detail=name
        )
    return value


def _key_argument(arguments: Mapping[str, object], name: str) -> str | None:
    """Return the optional dotted ``key``, validated here as a wiring guard.

    The executor's semantic chain has no ``dotted-key`` validator (plan §7.2
    declares a closed set of seven), so the handler rejects anything that is
    not a plain dotted token. That keeps the plan's injection corpus rejected
    under this string-typed parameter too.
    """
    value = arguments.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT, reason="argument_not_a_string", detail=name
        )
    if not value or len(value) > MAX_KEY_LENGTH:
        raise ExecutionError(ErrorCode.E_INVALID_ARGUMENT, reason="invalid_key", detail=name)
    segments = value.split(".")
    if any(_KEY_SEGMENT_RE.fullmatch(segment) is None for segment in segments):
        raise ExecutionError(ErrorCode.E_INVALID_ARGUMENT, reason="invalid_key", detail=name)
    return value


def _positive_limit(limits: Mapping[str, int], key: str, fallback: int) -> int:
    """Return a positive merged limit, or ``fallback`` when absent."""
    value = limits.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return fallback


#: Handlers this module contributes, keyed by logical catalog id. A host
#: registers the mapping with a ``HandlerRegistry``.
HANDLERS: Final[Mapping[str, Handler]] = {
    READ_STRUCTURED_CONFIG_HANDLER_ID: read_structured_config,
}
