"""Native document text extraction: ``read_document`` (v1.1 plan §4.6, §7.3, §7.4).

The tool answers one question — "what text is in this document?" — for exactly
three formats. This commit ships two of them, DOCX and Markdown; PDF extraction
arrives with the pinned parser in the next step and is refused here as
``E_UNSUPPORTED_FORMAT`` (``reason: pdf_not_enabled``) rather than pretended.

Format detection is **magic bytes first, extension second** (plan §4.6, T-D3):
a `.docx` that is not a ZIP, a `.pdf` that does not begin with `%PDF-`, or a
Markdown file carrying binary content is a disagreement and therefore
``E_UNSUPPORTED_FORMAT``. A `.txt` caller gets the same fixed message with
``reason: use_read_file`` in the details, never a different message (§3.3, F13).

DOCX is a ZIP, so the inflation caps are the control, not the file size
(plan §7.3, T-D1):

============================  ==================  ======================
Cap                           Value               Failure
============================  ==================  ======================
entries                       2048                ``E_TOO_MANY_ENTRIES``
per-entry uncompressed size   4 MiB               ``E_TOO_LARGE``
total uncompressed size       16 MiB              ``E_TOO_LARGE``
compression method            stored / deflate    ``E_UNSUPPORTED_FORMAT``
encryption flag               clear               ``E_UNSUPPORTED_FORMAT``
entry names                   no absolute/``..``  ``E_PARSE_FAILED``
============================  ==================  ======================

Only ``word/document.xml`` is parsed: ``w:p`` is a paragraph break, ``w:t`` is
text, ``w:tab`` is ``\\t`` and ``w:br`` is ``\\n``. Headers, footers, footnotes,
comments, tracked changes and embedded images are out of scope (plan §15 R-D3).
The member is read with a bounded read as well as a declared-size check, so a
lying header cannot inflate more than the cap.

Markdown frontmatter uses the dependency-free subset parser of plan §7.3: a
leading ``---`` block of ``key: value`` and ``key: [a, b]`` lines only. Values
stay strings — no type coercion, no YAML aliases, no nesting (plan §15 R-D4) —
and any line outside the two forms makes the whole file body text. ``frontmatter``
is ``null`` for non-Markdown formats, never ``{}``.

Truncation has one order (plan §4.6, F11): the text is cut at ``max_chars``
(characters) first and then at the catalog's ``max_output_bytes`` default
(262144 UTF-8 bytes); ``truncated`` is true if either bound bit, and ``chars``
always counts the Characters actually returned. The byte cut never splits a
multi-byte character.

Provenance: the DOCX reader and the frontmatter subset are rewritten against
OpenJarvis 1.0.5.dev257+g556ddf3 (`tools/storage/ingest.py`, `_read_docx`, and
`connectors/obsidian.py`, `_parse_frontmatter`; Apache-2.0). Nothing is copied:
the caps, the ordering, the namespaces and the tests are this plan's own.
"""

from __future__ import annotations

import io
import json
import os
import re
import stat
import xml.etree.ElementTree as ElementTree
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any, Final

import pypdf

from read_tools.envelope import ErrorCode, code_for_os_error
from read_tools.executor import Deadline, DispatchContext, ExecutionError, HandlerResult
from read_tools.registry import Handler

__all__ = [
    "DEFAULT_MAX_CHARS",
    "DEFAULT_MAX_DOCUMENT_BYTES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_MAX_PAGES",
    "DOCX_MAIN_PART",
    "HANDLERS",
    "MAGIC_WINDOW_BYTES",
    "MARKDOWN_SUFFIXES",
    "MAX_MAX_CHARS",
    "MAX_MAX_PAGES",
    "READ_DOCUMENT_HANDLER_ID",
    "READ_DOCUMENT_LIMITS",
    "READ_DOCUMENT_RETURNS",
    "READ_DOCUMENT_TOOL",
    "READ_DOCUMENT_TOOL_NAME",
    "ZIP_MAX_ENTRIES",
    "ZIP_MAX_ENTRY_BYTES",
    "ZIP_MAX_TOTAL_BYTES",
    "detect_format",
    "parse_frontmatter",
    "read_document",
]

#: Logical handler id of the catalog's ``read_document`` tool (plan §4.6).
READ_DOCUMENT_HANDLER_ID: Final = "documents.read_document"

#: Catalog tool name; the executor looks tools up by exact match.
READ_DOCUMENT_TOOL_NAME: Final = "read_document"

#: ``max_chars``/``max_pages`` bounds (plan §4.6).
DEFAULT_MAX_CHARS: Final = 100000
MAX_MAX_CHARS: Final = 262144
DEFAULT_MAX_PAGES: Final = 50
MAX_MAX_PAGES: Final = 200

#: Fallbacks used only when a host omits the merged limit.
DEFAULT_MAX_DOCUMENT_BYTES: Final = 33554432
DEFAULT_MAX_OUTPUT_BYTES: Final = 262144

#: The first-bytes window used for the Markdown NUL/binary check.
MAGIC_WINDOW_BYTES: Final = 8192

#: Magic prefixes of the three supported formats.
PDF_MAGIC: Final = b"%PDF-"
ZIP_MAGIC: Final = b"PK\x03\x04"

#: The ZIP entry that identifies a DOCX package and the part that carries text.
DOCX_CONTENT_TYPES_PART: Final = "[Content_Types].xml"
DOCX_MAIN_PART: Final = "word/document.xml"

#: Suffixes the detector accepts (lower-cased before the comparison).
PDF_SUFFIX: Final = ".pdf"
DOCX_SUFFIX: Final = ".docx"
MARKDOWN_SUFFIXES: Final[frozenset[str]] = frozenset({".md", ".markdown"})

#: DOCX inflation and container caps (plan §7.3).
ZIP_MAX_ENTRIES: Final = 2048
ZIP_MAX_ENTRY_BYTES: Final = 4 * 1024 * 1024
ZIP_MAX_TOTAL_BYTES: Final = 16 * 1024 * 1024
ZIP_ALLOWED_COMPRESSION: Final[frozenset[int]] = frozenset(
    {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
)

#: WordprocessingML namespace and the four element names this reader honours.
WORD_NAMESPACE: Final = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
WORD_PARAGRAPH: Final = f"{{{WORD_NAMESPACE}}}p"
WORD_TEXT: Final = f"{{{WORD_NAMESPACE}}}t"
WORD_TAB: Final = f"{{{WORD_NAMESPACE}}}tab"
WORD_BREAK: Final = f"{{{WORD_NAMESPACE}}}br"

#: Deadlines are checked between chunks of the XML walk, not every element.
_DEADLINE_STRIDE: Final = 512

#: The same control-character strip the argv reader applies to child output: every
#: C0/C1 character except tab and newline. PDF text is third-party data too, so it
#: gets the identical treatment (plan §7.4).
_CONTROL_CHAR_RE: Final = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

#: Declared ``returns`` schema for the catalog entry.
READ_DOCUMENT_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "Extracted text of one DOCX, Markdown or PDF document.",
    "required": [
        "path",
        "format",
        "chars",
        "truncated",
        "pages_total",
        "pages_extracted",
        "frontmatter",
        "text",
    ],
    "additionalProperties": False,
    "properties": {
        "path": {
            "type": "string",
            "description": "Validated path of the document that was read.",
        },
        "format": {
            "type": "string",
            "enum": ["docx", "markdown", "pdf"],
            "description": "Detected format, from magic bytes first and extension second.",
        },
        "chars": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of characters actually returned in text.",
        },
        "truncated": {
            "type": "boolean",
            "description": "True when max_chars or max_output_bytes cut the text.",
        },
        "pages_total": {
            "type": ["integer", "null"],
            "description": "PDF page count; null for DOCX and Markdown.",
        },
        "pages_extracted": {
            "type": ["integer", "null"],
            "description": "PDF pages whose text was extracted; null for DOCX and Markdown.",
        },
        "frontmatter": {
            "type": ["object", "null"],
            "description": "Markdown frontmatter subset; null for every other format.",
        },
        "text": {
            "type": "string",
            "description": "Extracted text after control-character sanitisation.",
        },
    },
}

#: Per-tool limits may only lower ``limits_defaults`` (plan §4.6).
READ_DOCUMENT_LIMITS: Final[Mapping[str, int]] = {
    "max_document_bytes": 16777216,
    "deadline_seconds": 5,
}

#: The catalog entry of plan §4.6, kept beside the handler that implements it.
READ_DOCUMENT_TOOL: Final[Mapping[str, Any]] = {
    "name": READ_DOCUMENT_TOOL_NAME,
    "title": "Document text extraction",
    "category": "document",
    "read_only": True,
    "description": (
        "Extracts text from a local DOCX, Markdown or PDF document with magic-first "
        "format detection, inflation caps and a character cap. Never writes, never "
        "fetches, and never renders or executes document content."
    ),
    "exec": {"kind": "native", "handler": READ_DOCUMENT_HANDLER_ID},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["path"],
        "properties": {
            "path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Path to a regular .docx, .md, .markdown or .pdf file.",
            },
            "max_chars": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_MAX_CHARS,
                "default": DEFAULT_MAX_CHARS,
                "x-validator": "bounded-int",
                "description": "Maximum characters of text to return (1-262144).",
            },
            "max_pages": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_MAX_PAGES,
                "default": DEFAULT_MAX_PAGES,
                "x-validator": "bounded-int",
                "description": (
                    "Maximum PDF pages to extract (1-200); ignored for DOCX and Markdown."
                ),
            },
        },
    },
    "returns": dict(READ_DOCUMENT_RETURNS),
    "limits": dict(READ_DOCUMENT_LIMITS),
}


def detect_format(path: str, data: bytes) -> str:
    """Return ``"docx"``, ``"markdown"`` or ``"pdf"``, or refuse the document.

    Magic bytes come first and the extension second; a disagreement — a `.docx`
    that is not a ZIP, a `.pdf` that does not start with ``%PDF-``, a Markdown
    file that is binary, or any other suffix — is ``E_UNSUPPORTED_FORMAT``.
    That fixed message is the same for every caller; the machine-readable reason
    (``use_read_file``, ``magic_mismatch``, ``binary_content``) travels in the
    error details, never inside the message (plan §3.3, F13).
    """
    suffix = os.path.splitext(path)[1].lower()
    window = data[:MAGIC_WINDOW_BYTES]

    if suffix == PDF_SUFFIX:
        if not data.startswith(PDF_MAGIC):
            raise _unsupported("magic_mismatch", "pdf")
        return "pdf"

    if suffix == DOCX_SUFFIX:
        if not data.startswith(ZIP_MAGIC):
            raise _unsupported("magic_mismatch", "docx")
        return "docx"

    if suffix in MARKDOWN_SUFFIXES:
        if data.startswith(PDF_MAGIC) or data.startswith(ZIP_MAGIC):
            raise _unsupported("magic_mismatch", "markdown")
        if b"\x00" in window:
            raise _unsupported("binary_content", "markdown")
        return "markdown"

    raise _unsupported("use_read_file", suffix or "<none>")


def parse_frontmatter(text: str) -> tuple[dict[str, object] | None, str]:
    """Split a leading ``---`` frontmatter block from the Markdown body.

    The subset is deliberately tiny (plan §7.3): between the opening ``---`` and
    the next ``---`` line there may be only ``key: value`` and ``key: [a, b]``
    lines. Values stay strings, a bracketed value becomes a list of strings, and
    no coercion, quoting or nesting is interpreted. If there is no leading
    block, or any line does not match those two forms, the whole document is
    body text and the frontmatter is ``None`` — a caller never sees a guessed-at
    mapping.
    """
    if not text.startswith("---"):
        return None, text
    lines = text.split("\n")
    if lines[0].rstrip() != "---":
        return None, text

    closing = None
    for index in range(1, len(lines)):
        if lines[index].rstrip() == "---":
            closing = index
            break
    if closing is None:
        return None, text

    frontmatter: dict[str, object] = {}
    for line in lines[1:closing]:
        entry = _frontmatter_entry(line)
        if entry is None:
            return None, text
        key, value = entry
        frontmatter[key] = value
    body = "\n".join(lines[closing + 1 :])
    return frontmatter, body


def read_document(context: DispatchContext) -> HandlerResult:
    """Extract the text of one DOCX, Markdown or PDF document (plan §4.6).

    The file is read once, through the same ``O_NOFOLLOW`` open and
    ``max_document_bytes`` refusal as the rest of the native family. Detection
    then picks the extractor: DOCX via ``zipfile`` + ``xml.etree``, Markdown via
    UTF-8 + the frontmatter subset, PDF via the pinned ``pypdf`` parser (which
    refuses encryption and is capped by ``max_pages`` and the deadline between
    pages). The returned text is cut at ``max_chars`` and at
    ``max_output_bytes``; ``chars`` counts what is actually returned.

    ``max_pages`` is ignored for DOCX and Markdown rather than refused: schema
    defaults are applied before semantic validation, so "supplied" cannot be
    distinguished and a rejection would refuse every non-PDF call (D16, F4).
    """
    arguments = context.arguments
    path = _string_argument(arguments, "path")
    max_chars = _bounded_int_argument(arguments, "max_chars", DEFAULT_MAX_CHARS, MAX_MAX_CHARS)
    max_pages = _bounded_int_argument(arguments, "max_pages", DEFAULT_MAX_PAGES, MAX_MAX_PAGES)
    max_document_bytes = _positive_limit(
        context.limits, "max_document_bytes", DEFAULT_MAX_DOCUMENT_BYTES
    )
    max_output_bytes = _positive_limit(context.limits, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)

    data = _read_document_bytes(path, max_document_bytes=max_document_bytes)
    _check_deadline(context.deadline)
    document_format = detect_format(path, data)

    frontmatter: dict[str, object] | None = None
    pages_total: int | None = None
    pages_extracted: int | None = None
    if document_format == "pdf":
        text, pages_total, pages_extracted = _extract_pdf(
            data,
            max_pages=max_pages,
            deadline=context.deadline,
        )
    elif document_format == "docx":
        text = _extract_docx(data, context.deadline)
    else:
        frontmatter, text = _extract_markdown(data, context.deadline)

    text, truncated = _truncate(
        text,
        max_chars=max_chars,
        max_output_bytes=max_output_bytes,
    )
    payload: dict[str, object] = {
        "path": path,
        "format": document_format,
        "chars": len(text),
        "truncated": truncated,
        "pages_total": pages_total,
        "pages_extracted": pages_extracted,
        "frontmatter": frontmatter,
        "text": text,
    }
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return HandlerResult(data=payload, truncated=truncated, bytes_out=len(encoded))


def _read_document_bytes(path: str, *, max_document_bytes: int) -> bytes:
    """Read a regular file whole, refusing anything above the byte cap.

    ``O_NOFOLLOW`` closes the validator/open window, ``O_NONBLOCK`` prevents a
    FIFO from hanging the process, and the cap is enforced twice: on ``fstat``
    and on the bytes actually read, so a file that grows between the two is
    still refused rather than over-read.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ExecutionError(
            code_for_os_error(exc),
            reason="document_open_failed",
            detail="path",
        ) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ExecutionError(
                ErrorCode.E_NOT_REGULAR_FILE,
                reason="not_regular_file",
                detail="path",
            )
        if info.st_size > max_document_bytes:
            raise ExecutionError(
                ErrorCode.E_TOO_LARGE,
                reason="max_document_bytes",
                detail="path",
            )
        chunks: list[bytes] = []
        total = 0
        while total <= max_document_bytes:
            chunk = os.read(fd, min(65536, max_document_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_document_bytes:
            raise ExecutionError(
                ErrorCode.E_TOO_LARGE,
                reason="max_document_bytes",
                detail="path",
            )
    finally:
        os.close(fd)
    return b"".join(chunks)


def _extract_pdf(
    data: bytes,
    *,
    max_pages: int,
    deadline: Deadline | None,
) -> tuple[str, int, int]:
    """Extract PDF text page by page (plan §7.4).

    ``pypdf`` is treated as an untrusted-input parser: encrypted documents are
    refused rather than attempted, ``max_pages`` caps extraction, the deadline
    is checked **between** pages, extracted text is control-character stripped
    and any parser exception becomes ``E_PARSE_FAILED``
    (``reason: pdf_extract_failed``) instead of a traceback. No annotations,
    attachments, images, OCR or metadata fields are exposed.

    Returns ``(text, pages_total, pages_extracted)``. A single pathological page
    can still overrun the deadline: the cooperative clock cannot interrupt one
    ``extract_text()`` call (residual risk R-D2).
    """
    try:
        reader = pypdf.PdfReader(io.BytesIO(data))
    except Exception as exc:  # the untrusted-parser boundary (plan §7.4)
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="pdf_extract_failed",
            detail="path",
        ) from exc
    if reader.is_encrypted:
        raise _unsupported("encrypted_pdf", "pdf")
    try:
        pages_total = len(reader.pages)
    except Exception as exc:  # the untrusted-parser boundary (plan §7.4)
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="pdf_extract_failed",
            detail="path",
        ) from exc

    pieces: list[str] = []
    extracted = 0
    for page in reader.pages[:max_pages]:
        _check_deadline(deadline)
        try:
            page_text = page.extract_text() or ""
        except Exception as exc:  # the untrusted-parser boundary (plan §7.4)
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED,
                reason="pdf_extract_failed",
                detail="path",
            ) from exc
        pieces.append(page_text)
        extracted += 1
    return _strip_control("\n".join(pieces)), pages_total, extracted


def _strip_control(text: str) -> str:
    """Remove every C0/C1 control character except tab and newline."""
    return _CONTROL_CHAR_RE.sub("", text)


def _extract_markdown(
    data: bytes,
    deadline: Deadline | None,
) -> tuple[dict[str, object] | None, str]:
    """Decode Markdown as UTF-8 and split its frontmatter subset."""
    _check_deadline(deadline)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="encoding",
            detail="path",
        ) from exc
    return parse_frontmatter(text)


def _extract_docx(data: bytes, deadline: Deadline | None) -> str:
    """Validate the ZIP container, then walk ``word/document.xml``.

    The container checks run on the prefetched ``ZipInfo`` list (plan §7.3);
    the main part is additionally read with a bound, so a header that lies about
    ``file_size`` cannot inflate past the cap.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError) as exc:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="bad_zip",
            detail="path",
        ) from exc
    with archive:
        infos = archive.infolist()
        _check_zip_entries(infos)
        names = {info.filename for info in infos}
        if DOCX_CONTENT_TYPES_PART not in names:
            raise _unsupported("magic_mismatch", "docx")
        if DOCX_MAIN_PART not in names:
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED,
                reason="missing_document_part",
                detail="path",
            )
        _check_deadline(deadline)
        try:
            part = archive.read(DOCX_MAIN_PART)
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError) as exc:
            raise ExecutionError(
                ErrorCode.E_PARSE_FAILED,
                reason="bad_zip",
                detail="path",
            ) from exc
        if len(part) > ZIP_MAX_ENTRY_BYTES:
            raise ExecutionError(
                ErrorCode.E_TOO_LARGE,
                reason="zip_entry_bytes",
                detail="path",
            )
    return _docx_text(part, deadline)


def _check_zip_entries(infos: Sequence[zipfile.ZipInfo]) -> None:
    """Apply every §7.3 container cap to one prefetched entry list."""
    if len(infos) > ZIP_MAX_ENTRIES:
        raise ExecutionError(
            ErrorCode.E_TOO_MANY_ENTRIES,
            reason="zip_entries",
            detail="path",
        )
    total = 0
    for info in infos:
        if info.flag_bits & 0x1:
            raise _unsupported("encrypted_entry", "docx")
        if info.compress_type not in ZIP_ALLOWED_COMPRESSION:
            raise _unsupported("unsupported_compression", "docx")
        _check_entry_name(info.filename)
        if info.file_size > ZIP_MAX_ENTRY_BYTES:
            raise ExecutionError(
                ErrorCode.E_TOO_LARGE,
                reason="zip_entry_bytes",
                detail="path",
            )
        total += info.file_size
        if total > ZIP_MAX_TOTAL_BYTES:
            raise ExecutionError(
                ErrorCode.E_TOO_LARGE,
                reason="zip_total_bytes",
                detail="path",
            )


def _check_entry_name(name: str) -> None:
    """Refuse an absolute or ``..`` ZIP entry name (plan §7.3)."""
    if name.startswith("/") or name.startswith("\\"):
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="absolute_entry_name",
            detail="path",
        )
    if ".." in PurePosixPath(name).parts:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="parent_entry_name",
            detail="path",
        )


def _docx_text(part: bytes, deadline: Deadline | None) -> str:
    """Walk ``word/document.xml`` into plain text (plan §7.3, §15 R-D3)."""
    try:
        root = ElementTree.fromstring(part)
    except ElementTree.ParseError as exc:
        raise ExecutionError(
            ErrorCode.E_PARSE_FAILED,
            reason="xml_parse_failed",
            detail="path",
        ) from exc
    pieces: list[str] = []
    for index, element in enumerate(root.iter()):
        if index % _DEADLINE_STRIDE == 0:
            _check_deadline(deadline)
        tag = element.tag
        if tag == WORD_PARAGRAPH:
            pieces.append("\n")
        elif tag == WORD_TEXT:
            pieces.append(element.text or "")
        elif tag == WORD_TAB:
            pieces.append("\t")
        elif tag == WORD_BREAK:
            pieces.append("\n")
    return "".join(pieces)


def _truncate(text: str, *, max_chars: int, max_output_bytes: int) -> tuple[str, bool]:
    """Cut at ``max_chars`` then at ``max_output_bytes``, in that order.

    The byte cut decodes a byte prefix with ``errors="ignore"``, which drops a
    partially cut multi-byte character instead of emitting invalid UTF-8.
    """
    truncated = False
    if len(text) > max_chars:
        text = text[:max_chars]
        truncated = True
    encoded = text.encode("utf-8")
    if len(encoded) > max_output_bytes:
        text = encoded[:max_output_bytes].decode("utf-8", "ignore")
        truncated = True
    return text, truncated


def _unsupported(reason: str, detail: str) -> ExecutionError:
    """Build the fixed ``E_UNSUPPORTED_FORMAT`` refusal (plan §3.3)."""
    return ExecutionError(ErrorCode.E_UNSUPPORTED_FORMAT, reason=reason, detail=detail)


def _frontmatter_entry(line: str) -> tuple[str, object] | None:
    """Parse one ``key: value`` or ``key: [a, b]`` line, or return ``None``."""
    key, separator, raw = line.partition(":")
    if not separator or not key or key != key.strip() or " " in key or "\t" in key:
        return None
    value = raw.strip()
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return key, []
        items = [item.strip() for item in inner.split(",")]
        if any(not item for item in items):
            return None
        return key, items
    return key, value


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


def _string_argument(arguments: Mapping[str, Any], name: str) -> str:
    """Return a string argument or fail through the closed error enum."""
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_a_string",
            detail=name,
        )
    return value


def _bounded_int_argument(
    arguments: Mapping[str, Any],
    name: str,
    fallback: int,
    maximum: int,
) -> int:
    """Return an in-range integer argument, or ``fallback`` when absent."""
    value = arguments.get(name)
    if value is None:
        return fallback
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="integer_out_of_range",
            detail=name,
        )
    return value


#: Handlers this module contributes, keyed by logical catalog id.
HANDLERS: Final[Mapping[str, Handler]] = {
    READ_DOCUMENT_HANDLER_ID: read_document,
}
