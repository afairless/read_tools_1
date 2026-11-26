"""Unit tests for the ``read_file`` native handler (plan §6, TODO row 11).

The tests are grouped by the contract they pin down:

* text reading: line window, offset, truncation, empty files, CRLF, non-UTF-8;
* magic-byte classification: every signature the plan lists, NUL detection,
  magic precedence over NUL, and the 8 KiB window bound;
* non-regular files: a FIFO and a directory are refused without hanging;
* size semantics: a 10 MB file and a 0-byte ``/proc``-style golden prove that
  ``st_size`` is never consulted (finding M7);
* integration: the handler runs through the real executor and produces the
  plan's envelope shape, including ``error.details.detected``.

The binary fixtures under ``tests/fixtures/files/magic/`` are committed on
purpose. The FIFO and the 10 MB file are created at runtime under ``tmp_path``:
git cannot store a FIFO, and a 10 MB blob does not belong in the repository.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from read_tools.catalog import Catalog
from read_tools.envelope import ErrorCode
from read_tools.executor import (
    AuditOutcome,
    Deadline,
    DispatchContext,
    ExecutionError,
    Executor,
    HandlerResult,
)
from read_tools.native.files import (
    BINARY_MAGIC,
    HANDLER_ID,
    HANDLERS,
    MAGIC_WINDOW_BYTES,
    classify_binary,
    read_file,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "files"
MAGIC_DIR = FIXTURE_DIR / "magic"
PROC_DIR = FIXTURE_DIR / "proc"
CATALOG_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "catalog" / "valid_minimal.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "max_input_bytes": 1048576,
    "max_lines": 2000,
    "deadline_seconds": 5,
}

#: ``(fixture name, expected classification)`` for the committed magic files.
MAGIC_CASES = (
    ("elf.bin", "ELF"),
    ("png.bin", "PNG"),
    ("jpeg.bin", "JPEG"),
    ("gzip.bin", "gzip"),
    ("zip.bin", "ZIP"),
    ("pdf.bin", "PDF"),
    ("sqlite.bin", "SQLite"),
    ("bz2.bin", "BZ2"),
    ("xz.bin", "XZ"),
    ("sevenz.bin", "7z"),
    ("mp4.bin", "MP4"),
    ("ogg.bin", "Ogg"),
    ("wasm.bin", "WASM"),
    ("pe.bin", "PE"),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def build_policy(root: Path) -> Policy:
    """Return a policy whose only allowed root is ``root``."""
    return Policy(allowed_roots=(str(root),), cwd=str(root))


def build_context(
    path: Path,
    *,
    root: Path | None = None,
    offset: int = 1,
    limit: int = 200,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    policy = build_policy(root if root is not None else FIXTURE_DIR)
    validated = policy.validate_path(str(path))
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    return DispatchContext(
        tool="read_file",
        arguments={"path": validated, "offset": offset, "limit": limit},
        limits=effective,
        policy=policy,
        handler_id=HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def read(path: Path, **kwargs: Any) -> HandlerResult:
    """Call the handler directly with a context built from ``path``."""
    result = read_file(build_context(path, **kwargs))
    assert isinstance(result, HandlerResult)
    return result


def build_executor() -> Executor:
    """Build a real executor over the read_file catalog fixture."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    catalog = Catalog.from_document(document, cwd=str(FIXTURE_DIR), expected_tool_count=1)
    registry = HandlerRegistry(dict(HANDLERS))
    return Executor(catalog, registry, geteuid=lambda: 1000)


# ---------------------------------------------------------------------------
# Text reading
# ---------------------------------------------------------------------------


def test_read_file_returns_text_lines() -> None:
    """A plain text file returns its lines and the full-line count."""
    target = FIXTURE_DIR / "text.txt"
    result = read(target)

    assert result.data == {
        "path": str(target),
        "lines": 3,
        "total_lines": 3,
        "truncated": False,
        "content": "alpha\nbeta\ngamma",
    }
    assert result.truncated is False
    assert result.bytes_out == len(b"alpha\nbeta\ngamma")
    assert result.skipped == 0
    assert result.errors == 0


def test_read_file_offset_and_limit_window() -> None:
    """``offset`` selects the first line and ``limit`` caps the window."""
    target = FIXTURE_DIR / "text.txt"

    window = read(target, offset=2, limit=1)
    assert window.data["content"] == "beta"
    assert window.data["lines"] == 1
    assert window.data["total_lines"] == 3
    assert window.data["truncated"] is True

    beyond = read(target, offset=4, limit=1)
    assert beyond.data["content"] == ""
    assert beyond.data["lines"] == 0
    assert beyond.data["total_lines"] == 3
    # The requested window starts past EOF: nothing was cut short.
    assert beyond.data["truncated"] is False


def test_read_file_empty_file_is_not_an_error() -> None:
    """A 0-byte regular file reads as empty text, not ``E_TOO_LARGE``."""
    result = read(FIXTURE_DIR / "empty.txt")

    assert result.data["content"] == ""
    assert result.data["lines"] == 0
    assert result.data["total_lines"] == 0
    assert result.data["truncated"] is False
    assert result.bytes_out == 0


def test_read_file_counts_a_final_line_without_newline() -> None:
    """A last line without a terminating newline still counts as a line."""
    result = read(FIXTURE_DIR / "no_newline.txt")

    assert result.data["content"] == "alpha\nbeta"
    assert result.data["lines"] == 2
    assert result.data["total_lines"] == 2
    assert result.data["truncated"] is False


def test_read_file_preserves_crlf_content() -> None:
    """The handler splits on ``\\n`` only and never rewrites content."""
    result = read(FIXTURE_DIR / "crlf.txt")

    assert result.data["content"] == "one\r\ntwo\r"
    assert result.data["lines"] == 2
    assert result.data["total_lines"] == 2


def test_read_file_decodes_non_utf8_lossily() -> None:
    """Invalid UTF-8 becomes the replacement character instead of a failure."""
    result = read(FIXTURE_DIR / "non_utf8.txt")

    assert result.data["content"] == "caf\ufffd"
    assert result.data["lines"] == 1
    assert result.data["truncated"] is False


def test_read_file_enforces_max_lines() -> None:
    """A ``max_lines`` limit lower than the request shortens the window."""
    result = read(FIXTURE_DIR / "text.txt", limit=200, limits={"max_lines": 2})

    assert result.data["content"] == "alpha\nbeta"
    assert result.data["lines"] == 2
    assert result.data["total_lines"] == 3
    assert result.data["truncated"] is True


def test_read_file_enforces_max_output_bytes() -> None:
    """A line that would exceed the byte cap is not emitted."""
    result = read(FIXTURE_DIR / "text.txt", limits={"max_output_bytes": 12})

    assert result.data["content"] == "alpha\nbeta"
    assert result.data["lines"] == 2
    assert result.data["total_lines"] == 3
    assert result.data["truncated"] is True
    assert result.bytes_out == len(b"alpha\nbeta")


def test_read_file_never_emits_more_than_the_output_cap() -> None:
    """The encoded content stays within ``max_output_bytes`` exactly."""
    result = read(FIXTURE_DIR / "text.txt", limits={"max_output_bytes": 10})

    assert result.data["content"] == "alpha\nbeta"
    assert result.bytes_out is not None and result.bytes_out <= 10


# ---------------------------------------------------------------------------
# Magic-byte classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "expected"), MAGIC_CASES)
def test_classify_binary_recognises_every_signature(name: str, expected: str) -> None:
    """Every plan signature is classified by its leading bytes."""
    payload = (MAGIC_DIR / name).read_bytes()
    assert classify_binary(payload) == expected


def test_classify_binary_reports_nul_and_text() -> None:
    """A NUL byte is binary; ordinary text and an empty window are not."""
    assert classify_binary(b"plain text\x00more") == "NUL"
    assert classify_binary(b"alpha\nbeta\n") is None
    assert classify_binary(b"") is None


def test_classify_binary_prefers_magic_over_nul() -> None:
    """An ELF header contains NULs but must be reported as ``ELF``."""
    assert classify_binary((MAGIC_DIR / "elf.bin").read_bytes()) == "ELF"


def test_classify_binary_window_is_bounded() -> None:
    """A NUL after the 8 KiB window is not a magic-window refusal."""
    payload = b"a" * MAGIC_WINDOW_BYTES + b"\x00"
    assert classify_binary(payload[:MAGIC_WINDOW_BYTES]) is None
    assert classify_binary(payload) == "NUL"


@pytest.mark.parametrize(("name", "expected"), MAGIC_CASES)
def test_read_file_refuses_binary_magic(name: str, expected: str) -> None:
    """A binary file fails with ``E_BINARY_FILE`` and its classification."""
    with pytest.raises(ExecutionError) as caught:
        read(MAGIC_DIR / name)

    assert caught.value.code is ErrorCode.E_BINARY_FILE
    assert caught.value.reason == "binary_content"
    assert caught.value.detail == expected
    assert caught.value.details == {"detected": expected}


def test_read_file_refuses_nul_header() -> None:
    """A NUL in the leading window is refused as binary text."""
    with pytest.raises(ExecutionError) as caught:
        read(FIXTURE_DIR / "nul_header.txt")

    assert caught.value.code is ErrorCode.E_BINARY_FILE
    assert caught.value.detail == "NUL"
    assert caught.value.details == {"detected": "NUL"}


def test_read_file_nul_after_window(tmp_path: Path) -> None:
    """A NUL beyond the 8 KiB magic window is not refused."""
    target = tmp_path / "nul_after_window.txt"
    target.write_bytes(b"a" * MAGIC_WINDOW_BYTES + b"\x00\n")
    result = read(target, root=tmp_path)

    assert result.data["lines"] == 1
    assert result.data["total_lines"] == 1
    assert "\x00" in result.data["content"]


# ---------------------------------------------------------------------------
# Non-regular files
# ---------------------------------------------------------------------------


def test_read_file_refuses_fifo_without_hanging(tmp_path: Path) -> None:
    """A FIFO is opened non-blocking and refused as non-regular."""
    target = tmp_path / "pipe"
    os.mkfifo(target)

    with pytest.raises(ExecutionError) as caught:
        read(target, root=tmp_path)

    assert caught.value.code is ErrorCode.E_NOT_REGULAR_FILE
    assert caught.value.reason == "not_regular_file"
    assert caught.value.detail == "fifo"


def test_read_file_refuses_directory(tmp_path: Path) -> None:
    """A directory is refused as non-regular, not read as text."""
    target = tmp_path / "directory"
    target.mkdir()

    with pytest.raises(ExecutionError) as caught:
        read(target, root=tmp_path)

    assert caught.value.code is ErrorCode.E_NOT_REGULAR_FILE
    assert caught.value.detail == "directory"


# ---------------------------------------------------------------------------
# Size semantics (finding M7)
# ---------------------------------------------------------------------------


def _patch_zero_size_fstat(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``os.fstat`` report ``st_size == 0`` while keeping the real mode."""
    real_fstat = os.fstat

    def fake_fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        return os.stat_result(
            [
                info.st_mode,
                info.st_ino,
                info.st_dev,
                info.st_nlink,
                info.st_uid,
                info.st_gid,
                0,
                info.st_atime,
                info.st_mtime,
                info.st_ctime,
            ]
        )

    monkeypatch.setattr(os, "fstat", fake_fstat)


@pytest.mark.parametrize("name", ["meminfo.golden", "uptime.golden"])
def test_read_file_ignores_zero_st_size(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """A ``/proc``-style 0-byte ``st_size`` does not prevent reading content."""
    _patch_zero_size_fstat(monkeypatch)
    target = PROC_DIR / name
    expected = target.read_text(encoding="utf-8")

    result = read(target)

    assert result.data["content"] == expected.rstrip("\n")
    assert result.data["truncated"] is False
    assert result.data["total_lines"] == len(expected.rstrip("\n").split("\n"))


def test_read_file_reads_a_ten_megabyte_file_to_the_input_cap(tmp_path: Path) -> None:
    """A 10 MB file is streamed to ``max_input_bytes``, not refused by size."""
    target = tmp_path / "big.txt"
    block = b"0123456789abcdef\n" * 1000
    with target.open("wb") as handle:
        for _ in range(620):
            handle.write(block)
    assert target.stat().st_size > 10 * 1024 * 1024

    result = read(target, root=tmp_path)

    assert result.data["total_lines"] is None
    assert result.data["truncated"] is True
    assert result.data["lines"] == 200
    assert result.data["content"].count("\n") == 199
    assert result.bytes_out is not None and result.bytes_out <= 262144
    assert result.truncated is True


def test_read_file_exactly_at_the_input_cap_is_complete() -> None:
    """A file whose size equals the input cap is read to EOF, not truncated."""
    target = FIXTURE_DIR / "text.txt"
    size = target.stat().st_size
    result = read(target, limits={"max_input_bytes": size})

    assert result.data["total_lines"] == 3
    assert result.data["truncated"] is False


def test_read_file_one_byte_over_the_input_cap_is_truncated() -> None:
    """The one-byte probe detects that more content follows the cap."""
    target = FIXTURE_DIR / "text.txt"
    size = target.stat().st_size
    result = read(target, limits={"max_input_bytes": size - 1})

    assert result.data["total_lines"] is None
    assert result.data["truncated"] is True
    assert result.data["content"] == "alpha\nbeta"


# ---------------------------------------------------------------------------
# Deadline and wiring
# ---------------------------------------------------------------------------


def test_read_file_honours_the_deadline() -> None:
    """An expired deadline abandons the read with ``E_DEADLINE_EXCEEDED``."""
    ticks = iter([0.0, 0.0, 100.0])
    deadline = Deadline(seconds=5.0, clock=lambda: next(ticks))

    with pytest.raises(ExecutionError) as caught:
        read(FIXTURE_DIR / "text.txt", deadline=deadline)

    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED


def test_read_file_rejects_invalid_argument_types() -> None:
    """A wiring bug fails through the closed enum, never a raw exception."""
    policy = build_policy(FIXTURE_DIR)
    deadline = Deadline.from_limits(DEFAULT_LIMITS)
    target = str(FIXTURE_DIR / "text.txt")
    invalid_arguments = (
        {"path": 5},
        {"path": target, "offset": 0},
        {"path": target, "limit": True},
    )

    for arguments in invalid_arguments:
        context = DispatchContext(
            tool="read_file",
            arguments=arguments,
            limits=DEFAULT_LIMITS,
            policy=policy,
            deadline=deadline,
        )
        with pytest.raises(ExecutionError) as caught:
            read_file(context)
        assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


def test_read_file_applies_argument_and_limit_fallbacks() -> None:
    """A bare context without offset, limit, or limits uses the defaults."""
    policy = build_policy(FIXTURE_DIR)
    context = DispatchContext(
        tool="read_file",
        arguments={"path": str(FIXTURE_DIR / "text.txt")},
        limits={},
        policy=policy,
        deadline=Deadline.from_limits({}),
    )

    result = read_file(context)

    assert isinstance(result, HandlerResult)
    assert result.data["content"] == "alpha\nbeta\ngamma"
    assert result.data["lines"] == 3
    assert result.data["truncated"] is False


def test_handlers_mapping_names_the_catalog_handler_id() -> None:
    """The module exposes ``read_file`` under the catalog's logical id."""
    assert HANDLERS[HANDLER_ID] is read_file
    assert HANDLER_ID == "filesystem.read_file"


# ---------------------------------------------------------------------------
# Executor integration
# ---------------------------------------------------------------------------


def test_read_file_through_executor_returns_envelope() -> None:
    """The handler runs through the real dispatch pipeline unchanged."""
    executor = build_executor()
    target = FIXTURE_DIR / "text.txt"

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.ok is True
    assert envelope.tool == "read_file"
    assert envelope.data["path"] == str(target)
    assert envelope.data["content"] == "alpha\nbeta\ngamma"
    assert envelope.meta.truncated is False
    assert envelope.meta.skipped == 0
    assert envelope.meta.errors == 0

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.paths == {"path": str(target)}


def test_read_file_through_executor_reports_binary_details() -> None:
    """A binary refusal carries ``detected`` in the envelope's error details."""
    executor = build_executor()
    target = MAGIC_DIR / "elf.bin"

    envelope = executor.dispatch("read_file", {"path": str(target)})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_BINARY_FILE
    assert envelope.error.details == {"detected": "ELF"}

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.ERROR
    assert record.error_code is ErrorCode.E_BINARY_FILE
    assert record.reason == "binary_content"
    assert record.detail == "ELF"


def test_binary_magic_table_covers_the_plan_list() -> None:
    """The signature table is exactly the plan's closed classification set."""
    names = {name for name, _signature, _offset in BINARY_MAGIC}
    assert names == {
        "ELF",
        "PNG",
        "JPEG",
        "gzip",
        "ZIP",
        "PDF",
        "SQLite",
        "BZ2",
        "XZ",
        "7z",
        "MP4",
        "Ogg",
        "WASM",
        "PE",
    }
