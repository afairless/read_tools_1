"""Unit tests for the ``read_document`` handler (v1.1 plan §4.6, §7.3).

The security-relevant claims are asserted directly:

* magic bytes come first and the extension second; a disagreement, an unknown
  suffix or binary Markdown content is ``E_UNSUPPORTED_FORMAT`` with the fixed
  message, while the machine-readable reason travels in the details;
* DOCX container caps run on the prefetched ``ZipInfo`` list — entry count,
  per-entry and total uncompressed size, compression method, encryption flag
  and unsafe entry names — so a ZIP bomb is refused before inflation;
* only ``word/document.xml`` is read, and it is read with a bound as well;
* the Markdown frontmatter subset accepts only ``key: value`` and
  ``key: [a, b]`` lines; anything else makes the whole file body text;
* text is cut at ``max_chars`` and then at ``max_output_bytes``, and a byte cut
  never splits a multi-byte character;
* ``pages_*`` stay ``null`` for non-PDF formats and ``frontmatter`` stays
  ``null`` for non-Markdown formats.

DOCX fixtures are built in ``tmp_path`` with ``zipfile``; Markdown fixtures are
plain text.
"""

from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pypdf import PdfWriter

from read_tools.catalog import Catalog
from read_tools.cli import build_registry
from read_tools.envelope import ErrorCode
from read_tools.executor import Deadline, DispatchContext, ExecutionError
from read_tools.native.documents import (
    DEFAULT_MAX_CHARS,
    DEFAULT_MAX_PAGES,
    DOCX_CONTENT_TYPES_PART,
    DOCX_MAIN_PART,
    HANDLERS,
    MAX_MAX_CHARS,
    MAX_MAX_PAGES,
    READ_DOCUMENT_HANDLER_ID,
    READ_DOCUMENT_RETURNS,
    READ_DOCUMENT_TOOL,
    READ_DOCUMENT_TOOL_NAME,
    ZIP_MAX_ENTRIES,
    ZIP_MAX_ENTRY_BYTES,
    ZIP_MAX_TOTAL_BYTES,
    _check_zip_entries,
    _strip_control,
    detect_format,
    parse_frontmatter,
    read_document,
)
from read_tools.policy import Policy
from tools.lint_catalog import lint_catalog

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "tools" / "toolfile.schema.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "deadline_seconds": 5,
    "max_document_bytes": 33554432,
}

WORD_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

WORD_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    f'<w:document xmlns:w="{WORD_NS}"><w:body>'
    "<w:p><w:r><w:t>First</w:t></w:r></w:p>"
    "<w:p><w:r><w:t>Second</w:t><w:tab/><w:t>cell</w:t>"
    "<w:br/><w:t>next</w:t></w:r></w:p>"
    "</w:body></w:document>"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped entry."""
    return {
        "schema_version": "1.1.0",
        "catalog": {
            "name": "read_tools",
            "description": "Test catalog for the read_document row.",
            "handler_registry": "read_tools",
            "platforms": ["linux"],
        },
        "policy": {
            "allowed_roots": ["~"],
            "denied_paths": ["/etc/shadow*"],
            "denied_env_patterns": ["*KEY*"],
            "symlink_policy": "deny-any-component",
            "require_regular_file_for_read": True,
            "deny_when_running_as_root": True,
            "child_env": {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"},
            "binary_allowlist": ["systemctl"],
        },
        "limits_defaults": dict(DEFAULT_LIMITS),
        "tools": [json.loads(json.dumps(READ_DOCUMENT_TOOL))],
    }


def make_context(
    path: Path,
    *,
    limits: dict[str, int] | None = None,
    deadline: Deadline | None = None,
    **arguments: Any,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    supplied: dict[str, Any] = {"path": str(path), **arguments}
    merged = dict(DEFAULT_LIMITS)
    if limits:
        merged.update(limits)
    return DispatchContext(
        tool=READ_DOCUMENT_TOOL_NAME,
        arguments=supplied,
        limits=merged,
        policy=Policy(allowed_roots=(str(path.parent),)),
        deadline=deadline,
    )


def build_docx(path: Path, *, xml: str = WORD_XML) -> Path:
    """Write a minimal DOCX package and return its path."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(DOCX_CONTENT_TYPES_PART, "<Types/>")
        archive.writestr(DOCX_MAIN_PART, xml)
    return path


def build_markdown(path: Path, content: str) -> Path:
    """Write a Markdown file with the given UTF-8 content and return its path."""
    path.write_text(content, encoding="utf-8")
    return path


def zip_info(name: str, *, size: int = 0, compress: int = zipfile.ZIP_DEFLATED) -> zipfile.ZipInfo:
    """Build a standalone ``ZipInfo`` for the cap tests."""
    info = zipfile.ZipInfo(name)
    info.file_size = size
    info.compress_type = compress
    return info


# ---------------------------------------------------------------------------
# Catalog entry and wiring
# ---------------------------------------------------------------------------


def test_the_entry_declares_the_fixed_handler_and_limits() -> None:
    """The entry is the §4.6 shape: native handler, fixed limits, read-only."""
    assert READ_DOCUMENT_TOOL["name"] == READ_DOCUMENT_TOOL_NAME == "read_document"
    assert READ_DOCUMENT_TOOL["read_only"] is True
    assert READ_DOCUMENT_TOOL["category"] == "document"
    assert READ_DOCUMENT_TOOL["exec"] == {
        "kind": "native",
        "handler": READ_DOCUMENT_HANDLER_ID,
    }
    assert READ_DOCUMENT_TOOL["limits"] == {
        "max_document_bytes": 16777216,
        "deadline_seconds": 5,
    }


def test_the_parameters_are_a_path_and_two_bounded_caps() -> None:
    """``path`` is a sandboxed path; ``max_chars``/``max_pages`` are bounded."""
    parameters = READ_DOCUMENT_TOOL["parameters"]
    properties = parameters["properties"]

    assert parameters["required"] == ["path"]
    assert properties["path"]["x-validator"] == "sandboxed-path"
    assert properties["max_chars"]["x-validator"] == "bounded-int"
    assert properties["max_chars"]["minimum"] == 1
    assert properties["max_chars"]["maximum"] == MAX_MAX_CHARS == 262144
    assert properties["max_chars"]["default"] == DEFAULT_MAX_CHARS == 100000
    assert properties["max_pages"]["x-validator"] == "bounded-int"
    assert properties["max_pages"]["minimum"] == 1
    assert properties["max_pages"]["maximum"] == MAX_MAX_PAGES == 200
    assert properties["max_pages"]["default"] == DEFAULT_MAX_PAGES == 50


def test_the_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_loader_keeps_the_handler_id_verbatim() -> None:
    """Loading performs no rewrite of the handler id or the limits."""
    catalog = Catalog.from_document(make_document(), expected_tool_count=1)
    tool = catalog.tool(READ_DOCUMENT_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "native"
    assert tool.handler == READ_DOCUMENT_HANDLER_ID
    assert tool.limits == READ_DOCUMENT_TOOL["limits"]


def test_the_default_registry_publishes_the_handler() -> None:
    """``build_registry`` registers exactly the mapping this module ships."""
    assert HANDLERS[READ_DOCUMENT_HANDLER_ID] is read_document
    assert READ_DOCUMENT_HANDLER_ID in build_registry().names


def test_the_returns_schema_accepts_docx_and_markdown_payloads() -> None:
    """The declared returns describe the nullable PDF and frontmatter fields."""
    assert READ_DOCUMENT_RETURNS["required"] == [
        "path",
        "format",
        "chars",
        "truncated",
        "pages_total",
        "pages_extracted",
        "frontmatter",
        "text",
    ]
    validator = Draft202012Validator(READ_DOCUMENT_RETURNS)
    docx_payload = {
        "path": "/tmp/a.docx",
        "format": "docx",
        "chars": 3,
        "truncated": False,
        "pages_total": None,
        "pages_extracted": None,
        "frontmatter": None,
        "text": "abc",
    }
    markdown_payload = {
        **docx_payload,
        "path": "/tmp/a.md",
        "format": "markdown",
        "frontmatter": {"title": "x", "tags": ["a"]},
    }

    assert list(validator.iter_errors(docx_payload)) == []
    assert list(validator.iter_errors(markdown_payload)) == []


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "data", "expected"),
    [
        ("a.docx", b"PK\x03\x04rest", "docx"),
        ("a.md", b"# heading", "markdown"),
        ("a.markdown", b"text", "markdown"),
        ("a.pdf", b"%PDF-1.7", "pdf"),
        ("A.DOCX", b"PK\x03\x04rest", "docx"),
    ],
)
def test_magic_and_extension_agree_for_every_supported_format(
    name: str, data: bytes, expected: str
) -> None:
    """Detection is case-insensitive on the suffix and magic-first on content."""
    assert detect_format(f"/tmp/{name}", data) == expected


@pytest.mark.parametrize(
    ("name", "data", "reason"),
    [
        ("a.pdf", b"hello", "magic_mismatch"),
        ("a.docx", b"hello", "magic_mismatch"),
        ("a.md", b"PK\x03\x04rest", "magic_mismatch"),
        ("a.md", b"%PDF-1.7", "magic_mismatch"),
        ("a.md", b"text\x00binary", "binary_content"),
        ("a.txt", b"hello", "use_read_file"),
        ("a", b"hello", "use_read_file"),
        ("a.docx.old", b"hello", "use_read_file"),
    ],
)
def test_a_disagreement_or_unknown_suffix_is_unsupported(
    name: str, data: bytes, reason: str
) -> None:
    """Every refusal uses one fixed message and a machine-readable reason."""
    with pytest.raises(ExecutionError) as caught:
        detect_format(f"/tmp/{name}", data)

    assert caught.value.code is ErrorCode.E_UNSUPPORTED_FORMAT
    assert caught.value.reason == reason


def test_a_txt_document_is_refused_with_a_read_file_pointer(tmp_path: Path) -> None:
    """A ``.txt`` caller gets the fixed message plus ``use_read_file`` in details."""
    path = tmp_path / "notes.txt"
    path.write_text("hello", encoding="utf-8")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_UNSUPPORTED_FORMAT
    assert caught.value.reason == "use_read_file"


def test_pdf_support_is_enabled_and_a_malformed_pdf_is_parse_failed(tmp_path: Path) -> None:
    """The PDF branch is wired: a header-only file is parsed, not refused as a format.

    Before step 14 this call was ``E_UNSUPPORTED_FORMAT`` (``reason:
    pdf_not_enabled``); with the pinned parser it reaches pypdf and fails there.
    """
    path = tmp_path / "doc.pdf"
    path.write_bytes(b"%PDF-1.7\n%%EOF\n")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "pdf_extract_failed"


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def test_markdown_frontmatter_and_body_are_split(tmp_path: Path) -> None:
    """A leading ``---`` block becomes an object; the rest is body text."""
    path = build_markdown(
        tmp_path / "doc.md",
        "---\ntitle: Hello\ntags: [alpha, beta]\ncount: 3\n---\n# Heading\n\nBody.\n",
    )

    result = read_document(make_context(path))

    assert result.data["format"] == "markdown"
    assert result.data["frontmatter"] == {
        "title": "Hello",
        "tags": ["alpha", "beta"],
        "count": "3",
    }
    assert result.data["text"] == "# Heading\n\nBody.\n"
    assert result.data["pages_total"] is None
    assert result.data["pages_extracted"] is None


def test_an_empty_frontmatter_block_is_an_empty_object(tmp_path: Path) -> None:
    """A present-but-empty block is ``{}``; only non-Markdown is ``null``."""
    path = build_markdown(tmp_path / "doc.md", "---\n---\nbody\n")

    result = read_document(make_context(path))

    assert result.data["frontmatter"] == {}
    assert result.data["text"] == "body\n"


@pytest.mark.parametrize(
    "content",
    [
        "no frontmatter\n",
        "---\ntitle: unterminated\nbody\n",
        "---\n- item\n---\nbody\n",
        "---\nkey: [a, ]\n---\nbody\n",
        "---\nkey: value\n  continued\n---\nbody\n",
    ],
)
def test_a_non_subset_block_makes_the_whole_file_body(tmp_path: Path, content: str) -> None:
    """No YAML pretensions: anything outside the subset is body text."""
    path = build_markdown(tmp_path / "doc.md", content)

    result = read_document(make_context(path))

    assert result.data["frontmatter"] is None
    assert result.data["text"] == content


def test_frontmatter_keeps_utf8_text(tmp_path: Path) -> None:
    """Non-ASCII body text survives decoding and extraction intact."""
    path = build_markdown(tmp_path / "doc.md", "---\nauthor: Zoë\n---\nnaïve café\n")

    result = read_document(make_context(path))

    assert result.data["frontmatter"] == {"author": "Zoë"}
    assert result.data["text"] == "naïve café\n"


def test_invalid_utf8_markdown_is_parse_failed(tmp_path: Path) -> None:
    """Markdown must be UTF-8; an undecodable file is a parse failure."""
    path = tmp_path / "doc.md"
    path.write_bytes(b"---\nkey: \xff\n---\nbody\n")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "encoding"


def test_parse_frontmatter_is_a_pure_subset_parser() -> None:
    """The parser keeps string values, list values and nothing else."""
    frontmatter, body = parse_frontmatter("---\ntitle: a: b\ntags: [x, y]\nempty:\n---\ntext")

    assert frontmatter == {"title": "a: b", "tags": ["x", "y"], "empty": ""}
    assert body == "text"


# ---------------------------------------------------------------------------
# DOCX
# ---------------------------------------------------------------------------


def test_a_docx_walks_paragraphs_tabs_and_breaks(tmp_path: Path) -> None:
    """``w:p`` is a break, ``w:t`` is text, ``w:tab`` and ``w:br`` are literals."""
    path = build_docx(tmp_path / "doc.docx")

    result = read_document(make_context(path))

    assert result.data["format"] == "docx"
    assert result.data["text"] == "\nFirst\nSecond\tcell\nnext"
    assert result.data["frontmatter"] is None
    assert result.data["pages_total"] is None
    assert result.data["pages_extracted"] is None
    assert result.data["chars"] == len(result.data["text"])


def test_a_docx_without_content_types_is_unsupported(tmp_path: Path) -> None:
    """The magic and the package marker must both be present (plan §4.6)."""
    path = tmp_path / "doc.docx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(DOCX_MAIN_PART, WORD_XML)

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_UNSUPPORTED_FORMAT
    assert caught.value.reason == "magic_mismatch"


def test_a_docx_without_the_main_part_is_parse_failed(tmp_path: Path) -> None:
    """A package with content types but no document part cannot be parsed."""
    path = tmp_path / "doc.docx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(DOCX_CONTENT_TYPES_PART, "<Types/>")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "missing_document_part"


def test_a_docx_that_is_not_a_zip_is_parse_failed(tmp_path: Path) -> None:
    """A file with ZIP magic but broken structure never becomes a traceback."""
    path = tmp_path / "doc.docx"
    path.write_bytes(b"PK\x03\x04this is not a zip")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "bad_zip"


def test_malformed_document_xml_is_parse_failed(tmp_path: Path) -> None:
    """An unparseable main part is a contained parse failure."""
    path = build_docx(tmp_path / "doc.docx", xml="<w:document><unclosed>")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "xml_parse_failed"


def test_a_zip_bomb_is_refused_before_inflation(tmp_path: Path) -> None:
    """A declared entry above 4 MiB is ``E_TOO_LARGE`` without being inflated."""
    path = tmp_path / "bomb.docx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(DOCX_CONTENT_TYPES_PART, "<Types/>")
        archive.writestr(DOCX_MAIN_PART, b"\x00" * (ZIP_MAX_ENTRY_BYTES + 1))

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_TOO_LARGE
    assert caught.value.reason == "zip_entry_bytes"


def test_a_declared_total_above_the_cap_is_refused(tmp_path: Path) -> None:
    """The sum of declared sizes is capped, not just each entry."""
    path = tmp_path / "bomb.docx"
    part = b"\x00" * ZIP_MAX_ENTRY_BYTES
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(DOCX_CONTENT_TYPES_PART, "<Types/>")
        for index in range(ZIP_MAX_TOTAL_BYTES // ZIP_MAX_ENTRY_BYTES + 1):
            archive.writestr(f"word/part{index}.xml", part)

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_TOO_LARGE
    assert caught.value.reason == "zip_total_bytes"


def test_too_many_entries_is_refused() -> None:
    """The entry count cap is applied to the prefetched list."""
    infos = [zip_info(f"word/{index}.xml") for index in range(ZIP_MAX_ENTRIES + 1)]

    with pytest.raises(ExecutionError) as caught:
        _check_zip_entries(infos)

    assert caught.value.code is ErrorCode.E_TOO_MANY_ENTRIES
    assert caught.value.reason == "zip_entries"


def test_an_encrypted_entry_is_unsupported() -> None:
    """The encryption flag is refused, never attempted."""
    info = zip_info(DOCX_MAIN_PART)
    info.flag_bits |= 0x1

    with pytest.raises(ExecutionError) as caught:
        _check_zip_entries([info])

    assert caught.value.code is ErrorCode.E_UNSUPPORTED_FORMAT
    assert caught.value.reason == "encrypted_entry"


def test_an_unsupported_compression_method_is_unsupported() -> None:
    """Only stored and deflate are accepted."""
    info = zip_info(DOCX_MAIN_PART, compress=zipfile.ZIP_BZIP2)

    with pytest.raises(ExecutionError) as caught:
        _check_zip_entries([info])

    assert caught.value.code is ErrorCode.E_UNSUPPORTED_FORMAT
    assert caught.value.reason == "unsupported_compression"


@pytest.mark.parametrize(
    ("name", "reason"),
    [("/absolute.xml", "absolute_entry_name"), ("word/../evil.xml", "parent_entry_name")],
)
def test_an_unsafe_entry_name_is_parse_failed(name: str, reason: str) -> None:
    """An absolute or ``..`` entry is refused before anything is read."""
    with pytest.raises(ExecutionError) as caught:
        _check_zip_entries([zip_info(name)])

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == reason


def test_unsafe_entry_names_are_refused_through_the_handler(tmp_path: Path) -> None:
    """The same refusal holds when the entry is a real archive member."""
    path = tmp_path / "doc.docx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(DOCX_CONTENT_TYPES_PART, "<Types/>")
        archive.writestr(DOCX_MAIN_PART, WORD_XML)
        archive.writestr("../evil.xml", "boom")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "parent_entry_name"


# ---------------------------------------------------------------------------
# Truncation
# ---------------------------------------------------------------------------


def test_max_chars_at_the_boundary_is_not_truncated(tmp_path: Path) -> None:
    """Exactly ``max_chars`` characters is a complete answer."""
    path = build_markdown(tmp_path / "doc.md", "x" * 10)

    result = read_document(make_context(path, max_chars=10))

    assert result.data["chars"] == 10
    assert result.data["truncated"] is False


def test_one_character_over_max_chars_truncates(tmp_path: Path) -> None:
    """One character over the cap sets the flag and cuts the text."""
    path = build_markdown(tmp_path / "doc.md", "x" * 10)

    result = read_document(make_context(path, max_chars=9))

    assert result.data["chars"] == 9
    assert result.data["truncated"] is True
    assert result.data["text"] == "x" * 9


def test_the_byte_cap_cuts_multibyte_text_without_breaking_it(tmp_path: Path) -> None:
    """The byte cut never splits a UTF-8 character or emits invalid text."""
    path = build_markdown(tmp_path / "doc.md", "é" * 100)

    result = read_document(make_context(path, limits={"max_output_bytes": 101}))

    text = result.data["text"]
    assert result.data["truncated"] is True
    assert isinstance(text, str)
    assert text == "é" * 50
    assert result.data["chars"] == 50
    assert len(text.encode("utf-8")) == 100


def test_truncation_at_both_bounds_is_one_flag(tmp_path: Path) -> None:
    """The first bound can cut, and then the byte bound can cut again."""
    path = build_markdown(tmp_path / "doc.md", "é" * 100)

    result = read_document(make_context(path, max_chars=60, limits={"max_output_bytes": 41}))

    assert result.data["truncated"] is True
    assert result.data["chars"] == 20
    assert len(result.data["text"].encode("utf-8")) == 40


# ---------------------------------------------------------------------------
# File handling and argument re-checks
# ---------------------------------------------------------------------------


def test_a_missing_document_is_not_found(tmp_path: Path) -> None:
    """The shared errno mapping applies to document reads too."""
    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(tmp_path / "absent.md"))

    assert caught.value.code is ErrorCode.E_NOT_FOUND


def test_a_directory_is_not_a_regular_file(tmp_path: Path) -> None:
    """A directory passes ``os.open`` but fails the ``fstat`` regularity check."""
    path = tmp_path / "directory.md"
    path.mkdir()

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_NOT_REGULAR_FILE


def test_a_symlinked_document_is_path_refused(tmp_path: Path) -> None:
    """``O_NOFOLLOW`` refuses a symlink even though the policy already would."""
    real = build_markdown(tmp_path / "real.md", "text")
    link = tmp_path / "link.md"
    link.symlink_to(real)

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(link))

    assert caught.value.code is ErrorCode.E_PATH_REFUSED


def test_a_document_above_max_document_bytes_is_refused(tmp_path: Path) -> None:
    """The document byte cap is checked on ``fstat`` before parsing."""
    path = build_markdown(tmp_path / "doc.md", "x" * 100)

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path, limits={"max_document_bytes": 16}))

    assert caught.value.code is ErrorCode.E_TOO_LARGE
    assert caught.value.reason == "max_document_bytes"


def test_an_expired_deadline_stops_the_read(tmp_path: Path) -> None:
    """The cooperative budget is checked after the file is read."""
    path = build_markdown(tmp_path / "doc.md", "---\na: b\n---\nbody")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path, deadline=Deadline(seconds=0)))

    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED


@pytest.mark.parametrize(
    ("argument", "value", "reason"),
    [
        ("path", 3, "argument_not_a_string"),
        ("max_chars", 0, "integer_out_of_range"),
        ("max_chars", 262145, "integer_out_of_range"),
        ("max_chars", True, "integer_out_of_range"),
        ("max_pages", 0, "integer_out_of_range"),
        ("max_pages", 201, "integer_out_of_range"),
    ],
)
def test_the_handler_re_checks_its_arguments(
    tmp_path: Path,
    argument: str,
    value: object,
    reason: str,
) -> None:
    """A context mutated after validation cannot widen a bound."""
    path = build_markdown(tmp_path / "doc.md", "text")
    context = make_context(path)
    supplied = {**dict(context.arguments), argument: value}
    object.__setattr__(context, "arguments", supplied)

    with pytest.raises(ExecutionError) as caught:
        read_document(context)

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == reason


def test_reading_a_document_does_not_change_the_file_or_its_directory(
    tmp_path: Path,
) -> None:
    """The handler opens the file read-only and creates nothing next to it."""
    path = build_docx(tmp_path / "doc.docx")
    before_entries = sorted(os.listdir(tmp_path))
    before_stat = os.lstat(path)

    read_document(make_context(path))

    assert sorted(os.listdir(tmp_path)) == before_entries
    after_stat = os.lstat(path)
    assert (after_stat.st_size, after_stat.st_mtime_ns) == (
        before_stat.st_size,
        before_stat.st_mtime_ns,
    )


# ---------------------------------------------------------------------------
# PDF (v1.1 plan §7.4)
# ---------------------------------------------------------------------------


def build_text_pdf(path: Path, text: str = "Hello") -> Path:
    """Write a minimal one-page PDF with one text run and return its path."""
    stream = f"BT /F1 24 Tf 20 100 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    ).encode()
    path.write_bytes(bytes(out))
    return path


def build_blank_pdf(path: Path, pages: int) -> Path:
    """Write a PDF with ``pages`` blank pages using pypdf's writer."""
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=100, height=100)
    with path.open("wb") as handle:
        writer.write(handle)
    return path


def build_encrypted_pdf(path: Path) -> Path:
    """Write a one-page encrypted PDF and return its path."""
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.encrypt("secret")
    with path.open("wb") as handle:
        writer.write(handle)
    return path


def test_a_minimal_pdf_extracts_its_text(tmp_path: Path) -> None:
    """The pypdf branch returns the page text and the page counters."""
    path = build_text_pdf(tmp_path / "doc.pdf", "Hello")

    result = read_document(make_context(path))

    assert result.data["format"] == "pdf"
    assert "Hello" in result.data["text"]
    assert result.data["pages_total"] == 1
    assert result.data["pages_extracted"] == 1
    assert result.data["frontmatter"] is None
    assert result.data["chars"] == len(result.data["text"])


def test_an_encrypted_pdf_is_refused_not_attempted(tmp_path: Path) -> None:
    """Encryption is reported as an unsupported format, never guessed at."""
    path = build_encrypted_pdf(tmp_path / "secret.pdf")

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_UNSUPPORTED_FORMAT
    assert caught.value.reason == "encrypted_pdf"


def test_a_truncated_pdf_is_parse_failed(tmp_path: Path) -> None:
    """A cut file is a contained parser failure, not a traceback."""
    path = build_text_pdf(tmp_path / "doc.pdf", "Hello")
    data = path.read_bytes()
    path.write_bytes(data[: len(data) // 2])

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "pdf_extract_failed"


def test_pdf_magic_on_a_non_pdf_is_parse_failed(tmp_path: Path) -> None:
    """``%PDF-`` on an ELF is magic-consistent but unparseable (T-D3)."""
    path = tmp_path / "fake.pdf"
    path.write_bytes(b"%PDF-\x7fELF\x02\x01\x01\x00" + b"\x00" * 128)

    with pytest.raises(ExecutionError) as caught:
        read_document(make_context(path))

    assert caught.value.code is ErrorCode.E_PARSE_FAILED
    assert caught.value.reason == "pdf_extract_failed"


def test_max_pages_caps_extraction_but_reports_the_total(tmp_path: Path) -> None:
    """A 250-page document with ``max_pages=200`` extracts 200 pages."""
    path = build_blank_pdf(tmp_path / "many.pdf", 250)

    result = read_document(make_context(path, max_pages=200))

    assert result.data["pages_total"] == 250
    assert result.data["pages_extracted"] == 200
    assert result.data["format"] == "pdf"


def test_max_pages_is_ignored_for_markdown(tmp_path: Path) -> None:
    """A non-PDF call keeps its ``pages_*`` fields null (D16)."""
    path = build_markdown(tmp_path / "doc.md", "body")

    result = read_document(make_context(path, max_pages=1))

    assert result.data["format"] == "markdown"
    assert result.data["pages_total"] is None
    assert result.data["pages_extracted"] is None


def test_pdf_text_is_cut_at_max_chars_like_every_other_format(tmp_path: Path) -> None:
    """The truncation contract is format-independent (plan §4.6)."""
    path = build_text_pdf(tmp_path / "doc.pdf", "Hello")

    result = read_document(make_context(path, max_chars=2))

    assert result.data["truncated"] is True
    assert result.data["chars"] == 2


def test_control_characters_are_stripped_but_tab_and_newline_survive() -> None:
    """PDF text gets the same C0/C1 strip as argv child output (plan §7.4)."""
    stripped = _strip_control("a\tb\nc\x00d\x08e\x0bf\x1fg\x7fh\x9fi")

    assert stripped == "a\tb\ncdefghi"
