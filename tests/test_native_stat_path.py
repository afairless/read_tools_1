"""Unit tests for the ``stat_path`` native handler (plan §6, TODO row 13).

The contracts pinned here are the ones the plan states explicitly:

* ``lstat`` only — the metadata describes the path itself, never a target;
* a path whose final component is a symlink is refused with
  ``E_PATH_REFUSED`` under the uniform symlink rule (R5);
* ``resolve_names`` defaults to ``false`` and performs **no** name-service
  call; names are resolved only when explicitly requested (finding M15, T15);
* an unknown owner id or an NSS failure yields ``null`` rather than failing;
* ``lstat`` errors propagate so the executor can apply the closed errno table;
* the result carries the plan's fields: raw ``mode``, owner ids, size,
  ``mtime``/``ctime``/``atime`` and the ``is_*`` flags.

FIFOs and Unix sockets are created under ``tmp_path`` because they are not
representable in a committed fixture tree.
"""

from __future__ import annotations

import errno
import grp
import json
import os
import pwd
import socket
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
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
    STAT_PATH_HANDLER_ID,
    stat_path,
)
from read_tools.policy import PathRefused, Policy, RefusalReason
from read_tools.registry import HandlerRegistry

TEST_DIR = Path(__file__).resolve().parent
CATALOG_FIXTURE = TEST_DIR / "fixtures" / "catalog" / "valid_minimal.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "deadline_seconds": 5,
}

#: The catalog entry ``stat_path`` is dispatched through. Defining it here (not
#: in a fixture) keeps the handler independent of the document it later ships
#: in, while still exercising the real schema and linter at load time.
STAT_PATH_TOOL: dict[str, Any] = {
    "name": "stat_path",
    "title": "Stat path",
    "category": "filesystem",
    "read_only": True,
    "description": "Returns lstat metadata for a path without following symlinks.",
    "exec": {"kind": "native", "handler": "filesystem.stat_path"},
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
                "description": "Absolute or ~-relative path to describe.",
            },
            "resolve_names": {
                "type": "boolean",
                "default": False,
                "description": "Resolve owner and group names via NSS.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "path",
            "type",
            "mode",
            "size",
            "uid",
            "gid",
            "user",
            "group",
            "mtime",
            "ctime",
            "atime",
            "is_file",
            "is_dir",
            "is_symlink",
            "is_fifo",
            "is_socket",
            "is_device",
        ],
        "properties": {
            "path": {"type": "string"},
            "type": {"type": "string"},
            "mode": {"type": "integer"},
            "size": {"type": "integer"},
            "uid": {"type": "integer"},
            "gid": {"type": "integer"},
            "user": {"type": ["string", "null"]},
            "group": {"type": ["string", "null"]},
            "mtime": {"type": "number"},
            "ctime": {"type": "number"},
            "atime": {"type": "number"},
            "is_file": {"type": "boolean"},
            "is_dir": {"type": "boolean"},
            "is_symlink": {"type": "boolean"},
            "is_fifo": {"type": "boolean"},
            "is_socket": {"type": "boolean"},
            "is_device": {"type": "boolean"},
        },
    },
    "limits": {"max_output_bytes": 262144},
}

#: Every key the handler emits; asserted so the shape stays closed.
EXPECTED_DATA_KEYS = frozenset(STAT_PATH_TOOL["returns"]["properties"])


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
    resolve_names: bool = False,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    policy = build_policy(root if root is not None else path)
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    return DispatchContext(
        tool="stat_path",
        arguments={
            "path": policy.validate_path(str(path)),
            "resolve_names": resolve_names,
        },
        limits=effective,
        policy=policy,
        handler_id=STAT_PATH_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def raw_context(
    arguments: Mapping[str, Any],
    *,
    limits: Mapping[str, int] | None = None,
) -> DispatchContext:
    """Build a context without validation (for wiring-guard and symlink tests)."""
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.clear()
        effective.update(limits)
    return DispatchContext(
        tool="stat_path",
        arguments=arguments,
        limits=effective,
        policy=build_policy(TEST_DIR),
        handler_id=STAT_PATH_HANDLER_ID,
        deadline=Deadline.from_limits(effective),
    )


def run_stat(path: Path, **kwargs: Any) -> HandlerResult:
    """Call the handler directly with a context built from ``path``."""
    result = stat_path(build_context(path, **kwargs))
    assert isinstance(result, HandlerResult)
    return result


def build_catalog(root: Path, denied_paths: tuple[str, ...] = ()) -> Catalog:
    """Build a one-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = list(denied_paths)
    document["tools"] = [STAT_PATH_TOOL]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=1)


def build_executor(root: Path, denied_paths: tuple[str, ...] = ()) -> Executor:
    """Build a real executor over the ``stat_path`` catalog."""
    return Executor(
        build_catalog(root, denied_paths),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )


def make_file(path: Path, content: bytes = b"x") -> Path:
    """Create a regular file and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def assert_file_carries_lstat_metadata(result: HandlerResult, target: Path) -> None:
    """Assert the whole result mapping equals the target's ``lstat`` view."""
    info = target.lstat()
    assert set(result.data) == EXPECTED_DATA_KEYS
    assert result.data["path"] == str(target)
    assert result.data["type"] == "file"
    assert result.data["mode"] == info.st_mode
    assert result.data["size"] == info.st_size
    assert result.data["uid"] == info.st_uid
    assert result.data["gid"] == info.st_gid
    assert result.data["mtime"] == info.st_mtime
    assert result.data["ctime"] == info.st_ctime
    assert result.data["atime"] == info.st_atime
    assert result.data["is_file"] is True
    assert result.data["is_dir"] is False
    assert result.data["is_symlink"] is False
    assert result.data["is_fifo"] is False
    assert result.data["is_socket"] is False
    assert result.data["is_device"] is False
    assert result.truncated is False
    assert result.skipped == 0
    assert result.errors == 0


# ---------------------------------------------------------------------------
# Metadata shape
# ---------------------------------------------------------------------------


def test_stat_path_returns_lstat_metadata_for_a_file(tmp_path: Path) -> None:
    """A regular file's mode, owner, size and timestamps come from ``lstat``."""
    target = make_file(tmp_path / "data.txt", b"hello")
    os.utime(target, ns=(1_000_000_000_123, 2_000_000_000_456))

    result = run_stat(target)

    assert_file_carries_lstat_metadata(result, target)
    assert result.data["size"] == 5
    expected = json.dumps(result.data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert result.bytes_out == len(expected)


def test_stat_path_reports_a_directory(tmp_path: Path) -> None:
    """A directory is described by its own mode, not its contents."""
    root = tmp_path / "root"
    root.mkdir()

    result = run_stat(root)

    info = root.lstat()
    assert result.data["path"] == str(root)
    assert result.data["type"] == "dir"
    assert result.data["mode"] == info.st_mode
    assert result.data["size"] == info.st_size
    assert result.data["is_dir"] is True
    assert result.data["is_file"] is False
    assert result.data["is_symlink"] is False


def test_stat_path_is_repeatable(tmp_path: Path) -> None:
    """Two calls on the same unchanged path return identical data."""
    target = make_file(tmp_path / "data.txt", b"same")

    first = run_stat(target)
    second = run_stat(target)

    assert first.data == second.data


def test_stat_path_reports_fifo_and_socket_types(tmp_path: Path) -> None:
    """The closed type vocabulary covers FIFOs and Unix sockets."""
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    socket_path = tmp_path / "socket"
    unix_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        unix_socket.bind(str(socket_path))
        fifo_result = run_stat(fifo)
        socket_result = run_stat(socket_path)
    finally:
        unix_socket.close()

    assert fifo_result.data["type"] == "fifo"
    assert fifo_result.data["is_fifo"] is True
    assert fifo_result.data["is_file"] is False
    assert fifo_result.data["is_socket"] is False

    assert socket_result.data["type"] == "socket"
    assert socket_result.data["is_socket"] is True
    assert socket_result.data["is_fifo"] is False


@pytest.mark.skipif(not os.path.exists("/dev/null"), reason="no character device available")
def test_stat_path_reports_a_character_device() -> None:
    """/dev/null is a character device: neither file nor directory."""
    device = Path("/dev/null")

    result = stat_path(raw_context({"path": str(device)}))

    assert result.data["type"] == "device"
    assert result.data["is_device"] is True
    assert result.data["is_file"] is False
    assert result.data["is_dir"] is False


# ---------------------------------------------------------------------------
# Symlink rule (R5)
# ---------------------------------------------------------------------------


def test_stat_path_refuses_a_final_symlink(tmp_path: Path) -> None:
    """A path that is a symlink is refused, never resolved to its target."""
    target = make_file(tmp_path / "target.txt", b"payload")
    link = tmp_path / "link"
    os.symlink(str(target), str(link))

    with pytest.raises(ExecutionError) as caught:
        stat_path(raw_context({"path": str(link)}))

    assert caught.value.code is ErrorCode.E_PATH_REFUSED
    assert caught.value.reason == "symlink_component"
    assert caught.value.detail == "final_component"


def test_stat_path_refuses_a_dangling_symlink(tmp_path: Path) -> None:
    """A dangling link is still a link, not an ``ENOENT``."""
    link = tmp_path / "dangling"
    os.symlink(str(tmp_path / "missing"), str(link))

    with pytest.raises(ExecutionError) as caught:
        stat_path(raw_context({"path": str(link)}))

    assert caught.value.code is ErrorCode.E_PATH_REFUSED
    assert caught.value.reason == "symlink_component"


def test_stat_path_validator_refuses_a_symlink_component(tmp_path: Path) -> None:
    """The sandboxed-path validator owns the full component walk."""
    target = make_file(tmp_path / "target.txt", b"payload")
    link = tmp_path / "link"
    os.symlink(str(target), str(link))

    with pytest.raises(PathRefused) as caught:
        build_context(link)

    assert caught.value.reason is RefusalReason.SYMLINK_COMPONENT


# ---------------------------------------------------------------------------
# Owner and group names (finding M15, T15)
# ---------------------------------------------------------------------------


def test_stat_path_does_not_resolve_names_by_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The default path performs no NSS lookup and reports null names."""
    target = make_file(tmp_path / "data.txt", b"x")

    def forbidden(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("name-service lookup on the default path")

    monkeypatch.setattr(pwd, "getpwuid", forbidden)
    monkeypatch.setattr(grp, "getgrgid", forbidden)

    result = run_stat(target)

    assert result.data["user"] is None
    assert result.data["group"] is None


def test_stat_path_resolves_names_when_requested(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``resolve_names`` true consults ``pwd``/``grp`` for the ids."""
    target = make_file(tmp_path / "data.txt", b"x")
    seen: list[tuple[int, int]] = []

    def fake_getpwuid(uid: int) -> SimpleNamespace:
        seen.append((uid, -1))
        return SimpleNamespace(pw_name="alice")

    def fake_getgrgid(gid: int) -> SimpleNamespace:
        seen.append((-1, gid))
        return SimpleNamespace(gr_name="staff")

    monkeypatch.setattr(pwd, "getpwuid", fake_getpwuid)
    monkeypatch.setattr(grp, "getgrgid", fake_getgrgid)

    result = run_stat(target, resolve_names=True)

    info = target.lstat()
    assert result.data["user"] == "alice"
    assert result.data["group"] == "staff"
    assert seen == [(info.st_uid, -1), (-1, info.st_gid)]


@pytest.mark.parametrize(
    "failure",
    [KeyError("no such id"), OSError(errno.EIO, "name service unavailable")],
)
def test_stat_path_unresolvable_names_are_null(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
) -> None:
    """A missing entry or an NSS failure leaves the names null, not an error."""
    target = make_file(tmp_path / "data.txt", b"x")

    def failing(*_args: object, **_kwargs: object) -> object:
        raise failure

    monkeypatch.setattr(pwd, "getpwuid", failing)
    monkeypatch.setattr(grp, "getgrgid", failing)

    result = run_stat(target, resolve_names=True)

    assert result.data["user"] is None
    assert result.data["group"] is None
    assert result.data["uid"] == target.lstat().st_uid
    assert result.data["gid"] == target.lstat().st_gid


# ---------------------------------------------------------------------------
# Failure paths
# ---------------------------------------------------------------------------


def test_stat_path_propagates_a_missing_path(tmp_path: Path) -> None:
    """``ENOENT`` propagates for the executor's errno table to map."""
    missing = tmp_path / "missing"

    with pytest.raises(FileNotFoundError) as caught:
        stat_path(raw_context({"path": str(missing)}))

    assert caught.value.errno == errno.ENOENT


def test_stat_path_propagates_a_permission_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``EACCES`` propagates so the executor can report ``E_PERMISSION_DENIED``."""
    target = make_file(tmp_path / "data.txt", b"x")

    def denied(_path: str) -> os.stat_result:
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(os, "lstat", denied)

    with pytest.raises(PermissionError) as caught:
        stat_path(raw_context({"path": str(target)}))

    assert caught.value.errno == errno.EACCES


def test_stat_path_honours_the_deadline(tmp_path: Path) -> None:
    """An expired deadline abandons the call with ``E_DEADLINE_EXCEEDED``."""
    target = make_file(tmp_path / "data.txt", b"x")

    with pytest.raises(ExecutionError) as caught:
        run_stat(target, deadline=Deadline(seconds=0))

    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"path": 5},
        {"path": ""},
        {"path": str(TEST_DIR), "resolve_names": "yes"},
        {"path": str(TEST_DIR), "resolve_names": 1},
    ],
)
def test_stat_path_rejects_invalid_argument_types(arguments: dict[str, Any]) -> None:
    """A wiring bug fails through the closed enum, never a raw exception."""
    with pytest.raises(ExecutionError) as caught:
        stat_path(raw_context(arguments))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


def test_stat_path_applies_argument_fallbacks(tmp_path: Path) -> None:
    """A bare context without ``resolve_names`` or limits uses the defaults."""
    target = make_file(tmp_path / "data.txt", b"x")

    result = stat_path(raw_context({"path": str(target)}, limits={}))

    assert isinstance(result, HandlerResult)
    assert result.data["path"] == str(target)
    assert result.data["user"] is None
    assert result.data["group"] is None


# ---------------------------------------------------------------------------
# Wiring and executor integration
# ---------------------------------------------------------------------------


def test_handlers_mapping_includes_stat_path() -> None:
    """The module exposes the handler under the catalog's logical id."""
    assert HANDLERS[STAT_PATH_HANDLER_ID] is stat_path
    assert STAT_PATH_HANDLER_ID == "filesystem.stat_path"


def test_stat_path_through_executor_returns_envelope(tmp_path: Path) -> None:
    """The handler runs through the real dispatch pipeline."""
    root = tmp_path / "root"
    target = make_file(root / "data.txt", b"abc")
    executor = build_executor(root)

    envelope = executor.dispatch("stat_path", {"path": str(target)})

    assert envelope.ok is True
    assert envelope.tool == "stat_path"
    info = target.lstat()
    assert envelope.data["path"] == str(target)
    assert envelope.data["type"] == "file"
    assert envelope.data["mode"] == info.st_mode
    assert envelope.data["size"] == 3
    assert envelope.data["uid"] == info.st_uid
    assert envelope.data["gid"] == info.st_gid
    assert envelope.data["is_file"] is True
    assert envelope.data["user"] is None
    assert envelope.data["group"] is None
    assert envelope.meta.truncated is False
    assert envelope.meta.skipped == 0
    assert envelope.meta.errors == 0

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.paths == {"path": str(target)}


def test_stat_path_through_executor_refuses_a_symlink(tmp_path: Path) -> None:
    """A final symlink is an ``E_PATH_REFUSED`` rejection at the policy layer."""
    root = tmp_path / "root"
    target = make_file(root / "data.txt", b"abc")
    link = root / "link"
    os.symlink(str(target), str(link))
    executor = build_executor(root)

    envelope = executor.dispatch("stat_path", {"path": str(link)})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.REJECTED
    assert record.error_code is ErrorCode.E_PATH_REFUSED


def test_stat_path_through_executor_refuses_a_denied_path(tmp_path: Path) -> None:
    """A deny-listed path never reaches the handler."""
    root = tmp_path / "root"
    target = make_file(root / "secret.pem", b"not-really-a-secret")
    executor = build_executor(root, denied_paths=("**/*.pem",))

    envelope = executor.dispatch("stat_path", {"path": str(target)})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED


def test_stat_path_through_executor_reports_a_missing_path_as_refused(
    tmp_path: Path,
) -> None:
    """The sandboxed-path validator collapses a missing path to one code."""
    root = tmp_path / "root"
    root.mkdir()
    executor = build_executor(root)

    envelope = executor.dispatch("stat_path", {"path": str(root / "missing")})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED
