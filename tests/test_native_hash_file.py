"""Unit tests for the ``hash_file`` native handler (plan §6, TODO row 14).

The contracts pinned here are the ones the plan states explicitly:

* the digest is computed by streaming the file, never by consulting
  ``st_size`` (finding M7), so a procfs-style zero-byte report cannot change
  the answer;
* the closed algorithm enum is ``sha256`` (the default), ``sha1`` and ``md5``;
* ``complete`` is ``false`` when ``max_input_bytes`` or the cooperative
  deadline stopped the stream early, and the returned digest covers exactly
  the bytes reported by ``bytes_hashed`` (plan §6);
* ``E_TOO_LARGE`` is never raised by this handler and a partial result is
  still a successful envelope with ``truncated: true``;
* a non-regular file (FIFO, directory) is refused with
  ``E_NOT_REGULAR_FILE`` without hanging, and an OS failure propagates for the
  executor's closed errno table;
* argument wiring bugs fail through ``E_INVALID_ARGUMENT``, never a raw
  exception.

The 196 KiB file used by the mid-stream deadline test is generated under
``tmp_path``: its size is an implementation detail of the chunk loop, not a
repository fixture.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
from collections.abc import Mapping
from itertools import chain, repeat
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
    HANDLERS,
    HASH_ALGORITHMS,
    HASH_FILE_HANDLER_ID,
    READ_CHUNK_BYTES,
    hash_file,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry

TEST_DIR = Path(__file__).resolve().parent
CATALOG_FIXTURE = TEST_DIR / "fixtures" / "catalog" / "valid_minimal.json"
MAGIC_DIR = TEST_DIR / "fixtures" / "files" / "magic"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "max_input_bytes": 1048576,
    "deadline_seconds": 5,
}

EXPECTED_DATA_KEYS = frozenset({"path", "algorithm", "digest", "bytes_hashed", "complete"})

#: The catalog entry ``hash_file`` is dispatched through. Defining it here (not
#: in the shipped document, which row 26 owns) gives the integration tests the
#: real schema and linter without depending on a later row.
HASH_FILE_TOOL: dict[str, Any] = {
    "name": "hash_file",
    "title": "Hash file",
    "category": "filesystem",
    "read_only": True,
    "description": (
        "Returns the hex digest of a regular file, plus the number of bytes hashed "
        "and a complete flag."
    ),
    "exec": {"kind": "native", "handler": "filesystem.hash_file"},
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
                "description": "Absolute or ~-relative path to a regular file.",
            },
            "algorithm": {
                "type": "string",
                "enum": ["sha256", "sha1", "md5"],
                "default": "sha256",
                "x-validator": "enum-token",
                "description": "Hash algorithm; defaults to sha256.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": ["path", "algorithm", "digest", "bytes_hashed", "complete"],
        "properties": {
            "path": {"type": "string"},
            "algorithm": {"type": "string"},
            "digest": {"type": "string"},
            "bytes_hashed": {"type": "integer"},
            "complete": {"type": "boolean"},
        },
    },
    "limits": {"max_output_bytes": 262144, "max_input_bytes": 1048576},
}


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
    algorithm: str | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    policy = build_policy(root if root is not None else path.parent)
    validated = policy.validate_path(str(path))
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    arguments: dict[str, Any] = {"path": validated}
    if algorithm is not None:
        arguments["algorithm"] = algorithm
    return DispatchContext(
        tool="hash_file",
        arguments=arguments,
        limits=effective,
        policy=policy,
        handler_id=HASH_FILE_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def raw_context(
    arguments: Mapping[str, Any],
    *,
    root: Path | None = None,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build a context without path validation (for wiring-guard tests)."""
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    return DispatchContext(
        tool="hash_file",
        arguments=arguments,
        limits=effective,
        policy=build_policy(root if root is not None else TEST_DIR),
        handler_id=HASH_FILE_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def run_hash(path: Path, **kwargs: Any) -> HandlerResult:
    """Call the handler directly with a context built from ``path``."""
    result = hash_file(build_context(path, **kwargs))
    assert isinstance(result, HandlerResult)
    return result


def expected_digest(algorithm: str, content: bytes) -> str:
    """Return the hex digest of ``content`` under ``algorithm``."""
    return hashlib.new(algorithm, content).hexdigest()


def make_file(path: Path, content: bytes = b"payload") -> Path:
    """Create a regular file and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def build_catalog(root: Path, denied_paths: tuple[str, ...] = ()) -> Catalog:
    """Build a one-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = list(denied_paths)
    document["tools"] = [HASH_FILE_TOOL]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=1)


def build_executor(root: Path, denied_paths: tuple[str, ...] = ()) -> Executor:
    """Build a real executor over the ``hash_file`` catalog."""
    return Executor(
        build_catalog(root, denied_paths),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )


# ---------------------------------------------------------------------------
# Digest correctness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("algorithm", HASH_ALGORITHMS)
def test_hash_file_returns_the_expected_digest(tmp_path: Path, algorithm: str) -> None:
    """Every algorithm in the closed enum hashes the bytes correctly."""
    content = b"alpha\nbeta\ngamma\n"
    target = make_file(tmp_path / "data.txt", content)

    result = run_hash(target, algorithm=algorithm)

    assert set(result.data) == EXPECTED_DATA_KEYS
    assert result.data["path"] == str(target)
    assert result.data["algorithm"] == algorithm
    assert result.data["digest"] == expected_digest(algorithm, content)
    assert result.data["bytes_hashed"] == len(content)
    assert result.data["complete"] is True
    assert result.truncated is False
    assert result.skipped == 0
    assert result.errors == 0


def test_hash_file_defaults_to_sha256(tmp_path: Path) -> None:
    """An absent ``algorithm`` argument selects ``sha256``."""
    content = b"default algorithm"
    target = make_file(tmp_path / "data.txt", content)

    result = run_hash(target)

    assert result.data["algorithm"] == "sha256"
    assert result.data["digest"] == expected_digest("sha256", content)


def test_hash_file_hashes_an_empty_file(tmp_path: Path) -> None:
    """A zero-byte file yields the empty-input digest, not an error."""
    target = make_file(tmp_path / "empty.txt", b"")

    result = run_hash(target)

    assert result.data["digest"] == expected_digest("sha256", b"")
    assert result.data["bytes_hashed"] == 0
    assert result.data["complete"] is True
    assert result.truncated is False


def test_hash_file_hashes_binary_content(tmp_path: Path) -> None:
    """Hashing is not a text read: binary payloads are accepted unchanged."""
    content = (MAGIC_DIR / "elf.bin").read_bytes()
    target = make_file(tmp_path / "program.bin", content)

    result = run_hash(target)

    assert result.data["digest"] == expected_digest("sha256", content)
    assert result.data["bytes_hashed"] == len(content)
    assert result.data["complete"] is True


def test_hash_file_is_repeatable(tmp_path: Path) -> None:
    """Two calls on the same unchanged file return identical data."""
    target = make_file(tmp_path / "data.txt", b"same")

    first = run_hash(target)
    second = run_hash(target)

    assert first.data == second.data


def test_hash_file_bytes_out_matches_the_encoded_payload(tmp_path: Path) -> None:
    """``bytes_out`` is the encoded size of the result mapping."""
    target = make_file(tmp_path / "data.txt", b"abc")

    result = run_hash(target)

    expected = json.dumps(result.data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert result.bytes_out == len(expected)


def test_hash_file_ignores_the_reported_file_size(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A lying ``st_size`` cannot stop or limit the hash (finding M7)."""
    content = b"x" * 512
    target = make_file(tmp_path / "data.bin", content)
    real = target.stat()
    lying = os.stat_result(
        (
            real.st_mode,
            real.st_ino,
            real.st_dev,
            real.st_nlink,
            real.st_uid,
            real.st_gid,
            10**12,
            real.st_atime,
            real.st_mtime,
            real.st_ctime,
        )
    )
    monkeypatch.setattr(os, "fstat", lambda _fd: lying)

    result = run_hash(target)

    assert result.data["bytes_hashed"] == len(content)
    assert result.data["complete"] is True
    assert result.data["digest"] == expected_digest("sha256", content)


# ---------------------------------------------------------------------------
# Input budget: complete flag boundaries
# ---------------------------------------------------------------------------


def test_hash_file_reports_complete_at_the_exact_input_cap(tmp_path: Path) -> None:
    """A file exactly at ``max_input_bytes`` is fully hashed."""
    content = b"01234567"
    target = make_file(tmp_path / "data.txt", content)

    result = run_hash(target, limits={"max_input_bytes": len(content)})

    assert result.data["bytes_hashed"] == len(content)
    assert result.data["digest"] == expected_digest("sha256", content)
    assert result.data["complete"] is True
    assert result.truncated is False


def test_hash_file_reports_partial_at_cap_plus_one(tmp_path: Path) -> None:
    """One byte past the cap is reported as an incomplete partial hash."""
    content = b"01234567"
    target = make_file(tmp_path / "data.txt", content)

    result = run_hash(target, limits={"max_input_bytes": len(content) - 1})

    assert result.data["bytes_hashed"] == len(content) - 1
    assert result.data["digest"] == expected_digest("sha256", content[:-1])
    assert result.data["complete"] is False
    assert result.truncated is True


def test_hash_file_complete_below_the_input_cap(tmp_path: Path) -> None:
    """A cap larger than the file still yields a complete digest."""
    content = b"short"
    target = make_file(tmp_path / "data.txt", content)

    result = run_hash(target, limits={"max_input_bytes": len(content) + 1})

    assert result.data["bytes_hashed"] == len(content)
    assert result.data["complete"] is True


def test_hash_file_partial_hash_is_not_an_error(tmp_path: Path) -> None:
    """Hitting ``max_input_bytes`` never raises ``E_TOO_LARGE``."""
    content = bytes(range(256)) * 4097  # 1 MiB + 256 bytes
    target = make_file(tmp_path / "large.bin", content)

    result = run_hash(target, limits={"max_input_bytes": 1048576})

    assert result.data["bytes_hashed"] == 1048576
    assert result.data["complete"] is False
    assert result.data["digest"] == expected_digest("sha256", content[:1048576])
    assert result.truncated is True


# ---------------------------------------------------------------------------
# Deadline
# ---------------------------------------------------------------------------


def test_hash_file_expired_deadline_returns_the_empty_partial(
    tmp_path: Path,
) -> None:
    """An already-expired budget returns the bytes read so far (none)."""
    target = make_file(tmp_path / "data.txt", b"abc")

    result = run_hash(target, deadline=Deadline(seconds=0))

    assert result.data["bytes_hashed"] == 0
    assert result.data["digest"] == expected_digest("sha256", b"")
    assert result.data["complete"] is False
    assert result.truncated is True


def test_hash_file_deadline_stops_between_chunks(tmp_path: Path) -> None:
    """The deadline is checked between 64 KiB chunks and yields a prefix."""
    content = bytes(range(256)) * (READ_CHUNK_BYTES * 3 // 256)
    target = make_file(tmp_path / "large.bin", content)

    # The clock is read once per loop iteration before a chunk. Two live
    # readings then an expired one proves the cut happens *between* chunks.
    times = chain([0.0, 0.0, 100.0], repeat(100.0))
    deadline = Deadline(seconds=10, started=0.0, clock=lambda: next(times))

    result = run_hash(target, deadline=deadline)

    hashed = 2 * READ_CHUNK_BYTES
    assert result.data["bytes_hashed"] == hashed
    assert result.data["digest"] == expected_digest("sha256", content[:hashed])
    assert result.data["complete"] is False
    assert result.truncated is True


# ---------------------------------------------------------------------------
# Non-regular files and OS failures
# ---------------------------------------------------------------------------


def test_hash_file_refuses_a_fifo_without_hanging(tmp_path: Path) -> None:
    """``O_NONBLOCK`` plus ``fstat`` refuses a FIFO as non-regular."""
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)

    with pytest.raises(ExecutionError) as caught:
        hash_file(raw_context({"path": str(fifo)}, root=tmp_path))

    assert caught.value.code is ErrorCode.E_NOT_REGULAR_FILE
    assert caught.value.reason == "not_regular_file"


def test_hash_file_refuses_a_directory(tmp_path: Path) -> None:
    """A directory opens but is not a regular file."""
    directory = tmp_path / "root"
    directory.mkdir()

    with pytest.raises(ExecutionError) as caught:
        hash_file(raw_context({"path": str(directory)}, root=tmp_path))

    assert caught.value.code is ErrorCode.E_NOT_REGULAR_FILE


def test_hash_file_open_refuses_a_symlink(tmp_path: Path) -> None:
    """``O_NOFOLLOW`` is the wiring guard behind the validator's walk."""
    target = make_file(tmp_path / "target.txt", b"payload")
    link = tmp_path / "link"
    os.symlink(str(target), str(link))

    with pytest.raises(OSError) as caught:
        hash_file(raw_context({"path": str(link)}, root=tmp_path))

    assert caught.value.errno == errno.ELOOP


def test_hash_file_propagates_a_missing_path(tmp_path: Path) -> None:
    """``ENOENT`` propagates for the executor's errno table to map."""
    missing = tmp_path / "missing"

    with pytest.raises(FileNotFoundError) as caught:
        hash_file(raw_context({"path": str(missing)}, root=tmp_path))

    assert caught.value.errno == errno.ENOENT


def test_hash_file_propagates_a_permission_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``EACCES`` propagates so the executor reports ``E_PERMISSION_DENIED``."""
    target = make_file(tmp_path / "data.txt", b"x")

    def denied(_path: str, _flags: int) -> int:
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(os, "open", denied)

    with pytest.raises(PermissionError) as caught:
        hash_file(raw_context({"path": str(target)}, root=tmp_path))

    assert caught.value.errno == errno.EACCES


# ---------------------------------------------------------------------------
# Argument wiring guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"path": 5},
        {"path": ""},
        {"path": str(TEST_DIR), "algorithm": "sha512"},
        {"path": str(TEST_DIR), "algorithm": 1},
    ],
)
def test_hash_file_rejects_invalid_arguments(arguments: dict[str, Any]) -> None:
    """A wiring bug fails through the closed enum, never a raw exception."""
    with pytest.raises(ExecutionError) as caught:
        hash_file(raw_context(arguments))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


def test_hash_file_applies_argument_fallbacks(tmp_path: Path) -> None:
    """A bare context without ``algorithm`` or limits uses the defaults."""
    content = b"fallback"
    target = make_file(tmp_path / "data.txt", content)

    result = hash_file(raw_context({"path": str(target)}, root=tmp_path, limits={}))

    assert isinstance(result, HandlerResult)
    assert result.data["algorithm"] == "sha256"
    assert result.data["digest"] == expected_digest("sha256", content)


# ---------------------------------------------------------------------------
# Wiring and executor integration
# ---------------------------------------------------------------------------


def test_handlers_mapping_includes_hash_file() -> None:
    """The module exposes the handler under the catalog's logical id."""
    assert HANDLERS[HASH_FILE_HANDLER_ID] is hash_file
    assert HASH_FILE_HANDLER_ID == "filesystem.hash_file"


def test_hash_file_through_executor_returns_envelope(tmp_path: Path) -> None:
    """The handler runs through the real dispatch pipeline."""
    root = tmp_path / "root"
    content = b"integration payload"
    target = make_file(root / "data.txt", content)
    executor = build_executor(root)

    envelope = executor.dispatch("hash_file", {"path": str(target), "algorithm": "sha1"})

    assert envelope.ok is True
    assert envelope.tool == "hash_file"
    assert envelope.data["path"] == str(target)
    assert envelope.data["algorithm"] == "sha1"
    assert envelope.data["digest"] == expected_digest("sha1", content)
    assert envelope.data["bytes_hashed"] == len(content)
    assert envelope.data["complete"] is True
    assert envelope.meta.truncated is False
    assert envelope.meta.skipped == 0
    assert envelope.meta.errors == 0

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.paths == {"path": str(target)}


def test_hash_file_through_executor_refuses_a_denied_path(tmp_path: Path) -> None:
    """A deny-listed path never reaches the handler."""
    root = tmp_path / "root"
    target = make_file(root / "secret.key", b"not-really-a-secret")
    executor = build_executor(root, denied_paths=("**/*.key",))

    envelope = executor.dispatch("hash_file", {"path": str(target)})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED


def test_hash_file_through_executor_refuses_a_symlink(tmp_path: Path) -> None:
    """Every symlink component is refused before the handler opens anything."""
    root = tmp_path / "root"
    target = make_file(root / "data.txt", b"abc")
    link = root / "link"
    os.symlink(str(target), str(link))
    executor = build_executor(root)

    envelope = executor.dispatch("hash_file", {"path": str(link)})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.REJECTED
    assert record.error_code is ErrorCode.E_PATH_REFUSED


def test_hash_file_through_executor_reports_a_partial_hash(tmp_path: Path) -> None:
    """The executor keeps a capped hash as a successful, truncated result."""
    root = tmp_path / "root"
    content = b"0123456789"
    target = make_file(root / "data.txt", content)
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = []
    document["limits_defaults"]["max_input_bytes"] = 4
    tool = json.loads(json.dumps(HASH_FILE_TOOL))
    tool["limits"]["max_input_bytes"] = 4
    document["tools"] = [tool]
    executor = Executor(
        Catalog.from_document(document, cwd=str(root), expected_tool_count=1),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("hash_file", {"path": str(target)})

    assert envelope.ok is True
    assert envelope.data["bytes_hashed"] == 4
    assert envelope.data["digest"] == expected_digest("sha256", content[:4])
    assert envelope.data["complete"] is False
    assert envelope.meta.truncated is True
