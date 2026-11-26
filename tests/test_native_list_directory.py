"""Unit tests for the ``list_directory`` native handler (plan §6, TODO row 12).

The contracts pinned here are the ones the plan calls out explicitly:

* deterministic ordering — every directory is sorted before the limit applies,
  and the raw ``scandir`` list is name-sorted before a ``max_visited`` cut;
* denied entries are omitted and counted in ``meta.skipped``, including a
  denied directory whose contents are therefore never visited;
* symlink entries are listed as ``type: "symlink"`` but never descended;
* the budgets (``limit``/``max_entries``, ``depth``/``max_depth``,
  ``max_visited``, ``max_output_bytes`` and the cooperative deadline) all stop
  work rather than letting a large tree run unbounded.

The fixtures are built under ``tmp_path`` because FIFOs, sockets and symlinks
are not reliably representable in a committed tree.
"""

from __future__ import annotations

import errno
import json
import os
import socket
from collections.abc import Iterator, Mapping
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
    LIST_DIRECTORY_HANDLER_ID,
    list_directory,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry

TEST_DIR = Path(__file__).resolve().parent
CATALOG_FIXTURE = TEST_DIR / "fixtures" / "catalog" / "valid_minimal.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "max_entries": 1000,
    "max_visited": 50000,
    "max_depth": 8,
    "deadline_seconds": 5,
}

#: The catalog entry a list_directory handler is dispatched through. Kept in
#: the test so the handler cannot depend on a fixture it is supposed to define.
LIST_DIRECTORY_TOOL: dict[str, Any] = {
    "name": "list_directory",
    "title": "List directory",
    "category": "filesystem",
    "read_only": True,
    "description": "Lists a directory breadth-first with deterministic ordering.",
    "exec": {"kind": "native", "handler": "filesystem.list_directory"},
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
                "description": "Absolute or ~-relative directory path.",
            },
            "depth": {
                "type": "integer",
                "minimum": 1,
                "maximum": 8,
                "default": 1,
                "x-validator": "bounded-int",
                "description": "Levels of entries to emit, root children = 1.",
            },
            "include_hidden": {
                "type": "boolean",
                "default": False,
                "description": "Include names beginning with a dot.",
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 1000,
                "default": 1000,
                "x-validator": "bounded-int",
                "description": "Maximum number of entries to emit.",
            },
            "sort": {
                "type": "string",
                "enum": ["name", "mtime", "size"],
                "default": "name",
                "x-validator": "enum-token",
                "description": "Primary entry sort key.",
            },
            "order": {
                "type": "string",
                "enum": ["asc", "desc"],
                "default": "asc",
                "x-validator": "enum-token",
                "description": "Sort direction.",
            },
        },
    },
    "returns": {
        "type": "object",
        "required": ["path", "entries", "count", "truncated"],
        "properties": {
            "path": {"type": "string"},
            "entries": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "name": {"type": "string"},
                        "path": {"type": "string"},
                        "type": {"type": "string"},
                        "size": {"type": "integer"},
                        "mtime": {"type": "number"},
                        "mode": {"type": "integer"},
                    },
                },
            },
            "count": {"type": "integer"},
            "truncated": {"type": "boolean"},
        },
    },
    "limits": {"max_entries": 1000, "max_depth": 8, "max_visited": 50000},
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def build_policy(root: Path, denied_paths: tuple[str, ...] = ()) -> Policy:
    """Return a policy whose only allowed root is ``root``."""
    return Policy(allowed_roots=(str(root),), denied_paths=denied_paths, cwd=str(root))


def build_context(
    path: Path,
    *,
    root: Path | None = None,
    denied_paths: tuple[str, ...] = (),
    depth: int = 1,
    include_hidden: bool = False,
    limit: int = 1000,
    sort: str = "name",
    order: str = "asc",
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    allowed_root = root if root is not None else path
    policy = build_policy(allowed_root, denied_paths)
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    return DispatchContext(
        tool="list_directory",
        arguments={
            "path": policy.validate_path(str(path)),
            "depth": depth,
            "include_hidden": include_hidden,
            "limit": limit,
            "sort": sort,
            "order": order,
        },
        limits=effective,
        policy=policy,
        handler_id=LIST_DIRECTORY_HANDLER_ID,
        deadline=deadline if deadline is not None else Deadline.from_limits(effective),
    )


def raw_context(
    arguments: Mapping[str, Any],
    *,
    limits: Mapping[str, int] | None = None,
) -> DispatchContext:
    """Build a context without validating arguments (for wiring-guard tests)."""
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.clear()
        effective.update(limits)
    return DispatchContext(
        tool="list_directory",
        arguments=arguments,
        limits=effective,
        policy=build_policy(TEST_DIR),
        handler_id=LIST_DIRECTORY_HANDLER_ID,
        deadline=Deadline.from_limits(effective),
    )


def run_list(path: Path, **kwargs: Any) -> HandlerResult:
    """Call the handler directly with a context built from ``path``."""
    result = list_directory(build_context(path, **kwargs))
    assert isinstance(result, HandlerResult)
    return result


def names(result: HandlerResult) -> list[str]:
    """Return the entry names in result order."""
    return [entry["name"] for entry in result.data["entries"]]


def entries_by_name(result: HandlerResult) -> dict[str, Mapping[str, Any]]:
    """Return entries keyed by name for shape assertions."""
    return {entry["name"]: entry for entry in result.data["entries"]}


def make_file(path: Path, content: bytes = b"x", mtime_ns: int | None = None) -> Path:
    """Create a regular file, optionally with an exact mtime."""
    path.write_bytes(content)
    if mtime_ns is not None:
        os.utime(path, ns=(mtime_ns, mtime_ns))
    return path


def make_sort_tree(tmp_path: Path) -> Path:
    """Create three files with distinct names, sizes and mtimes."""
    root = tmp_path / "sort"
    root.mkdir()
    make_file(root / "alpha.txt", b"aaa", mtime_ns=300_000_000_000)
    make_file(root / "beta.txt", b"b", mtime_ns=100_000_000_000)
    make_file(root / "gamma.txt", b"gg", mtime_ns=200_000_000_000)
    return root


def build_catalog(root: Path, denied_paths: tuple[str, ...]) -> Catalog:
    """Build a one-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = list(denied_paths)
    document["tools"] = [LIST_DIRECTORY_TOOL]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=1)


# ---------------------------------------------------------------------------
# Ordering
# ---------------------------------------------------------------------------


def test_list_directory_returns_entries_sorted_by_name(tmp_path: Path) -> None:
    """The default order is name-ascending and the entry shape is complete."""
    root = make_sort_tree(tmp_path)

    result = run_list(root)

    assert names(result) == ["alpha.txt", "beta.txt", "gamma.txt"]
    assert result.data["path"] == str(root)
    assert result.data["count"] == 3
    assert result.data["truncated"] is False
    assert result.truncated is False
    assert result.skipped == 0
    assert result.errors == 0

    alpha = entries_by_name(result)["alpha.txt"]
    info = (root / "alpha.txt").lstat()
    assert alpha == {
        "name": "alpha.txt",
        "path": str(root / "alpha.txt"),
        "type": "file",
        "size": 3,
        "mtime": info.st_mtime,
        "mode": info.st_mode,
    }


@pytest.mark.parametrize(
    ("sort", "order", "expected"),
    [
        ("name", "asc", ["alpha.txt", "beta.txt", "gamma.txt"]),
        ("name", "desc", ["gamma.txt", "beta.txt", "alpha.txt"]),
        ("size", "asc", ["beta.txt", "gamma.txt", "alpha.txt"]),
        ("size", "desc", ["alpha.txt", "gamma.txt", "beta.txt"]),
        ("mtime", "asc", ["beta.txt", "gamma.txt", "alpha.txt"]),
        ("mtime", "desc", ["alpha.txt", "gamma.txt", "beta.txt"]),
    ],
)
def test_list_directory_sort_keys_and_direction(
    tmp_path: Path,
    sort: str,
    order: str,
    expected: list[str],
) -> None:
    """Every declared sort key and both directions are honoured."""
    root = make_sort_tree(tmp_path)

    result = run_list(root, sort=sort, order=order)

    assert names(result) == expected


def test_list_directory_is_repeatable(tmp_path: Path) -> None:
    """Two calls on the same tree return byte-identical data."""
    root = make_sort_tree(tmp_path)

    first = run_list(root, sort="size", order="desc")
    second = run_list(root, sort="size", order="desc")

    assert first.data == second.data


def test_list_directory_walks_breadth_first(tmp_path: Path) -> None:
    """Each level is complete before the next level starts."""
    root = tmp_path / "tree"
    (root / "b_dir").mkdir(parents=True)
    (root / "a_dir").mkdir()
    make_file(root / "z.txt")
    make_file(root / "a_dir" / "a1.txt")
    make_file(root / "b_dir" / "b1.txt")

    result = run_list(root, depth=2)

    assert names(result) == ["a_dir", "b_dir", "z.txt", "a1.txt", "b1.txt"]


# ---------------------------------------------------------------------------
# Depth and hidden entries
# ---------------------------------------------------------------------------


def test_list_directory_depth_counts_root_children_as_level_one(tmp_path: Path) -> None:
    """``depth`` controls how many BFS levels are emitted."""
    root = tmp_path / "tree"
    (root / "sub" / "deep").mkdir(parents=True)
    make_file(root / "root.txt")
    make_file(root / "sub" / "nested.txt")
    make_file(root / "sub" / "deep" / "leaf.txt")

    assert names(run_list(root, depth=1)) == ["root.txt", "sub"]
    assert names(run_list(root, depth=2)) == ["root.txt", "sub", "deep", "nested.txt"]
    assert names(run_list(root, depth=3)) == [
        "root.txt",
        "sub",
        "deep",
        "nested.txt",
        "leaf.txt",
    ]


def test_list_directory_max_depth_limit_clips_the_request(tmp_path: Path) -> None:
    """A merged ``max_depth`` lower than ``depth`` bounds recursion."""
    root = tmp_path / "tree"
    (root / "sub" / "deep").mkdir(parents=True)
    make_file(root / "root.txt")
    make_file(root / "sub" / "nested.txt")
    make_file(root / "sub" / "deep" / "leaf.txt")

    result = run_list(root, depth=3, limits={"max_depth": 1})

    assert names(result) == ["root.txt", "sub"]
    assert result.truncated is False


def test_list_directory_hidden_entries_are_optional(tmp_path: Path) -> None:
    """Dot names are omitted by default and included on request."""
    root = tmp_path / "tree"
    (root / ".hiddendir").mkdir(parents=True)
    make_file(root / ".hidden")
    make_file(root / ".hiddendir" / "nested.txt")
    make_file(root / "visible.txt")

    assert names(run_list(root, depth=2)) == ["visible.txt"]
    assert names(run_list(root, depth=2, include_hidden=True)) == [
        ".hidden",
        ".hiddendir",
        "visible.txt",
        "nested.txt",
    ]


# ---------------------------------------------------------------------------
# Bounds
# ---------------------------------------------------------------------------


def test_list_directory_limit_and_max_entries(tmp_path: Path) -> None:
    """``limit`` and ``max_entries`` both cap emitted entries."""
    root = make_sort_tree(tmp_path)

    limited = run_list(root, limit=2)
    assert names(limited) == ["alpha.txt", "beta.txt"]
    assert limited.data["count"] == 2
    assert limited.data["truncated"] is True

    exact = run_list(root, limit=3)
    assert names(exact) == ["alpha.txt", "beta.txt", "gamma.txt"]
    assert exact.data["truncated"] is False

    capped = run_list(root, limit=1000, limits={"max_entries": 2})
    assert names(capped) == ["alpha.txt", "beta.txt"]
    assert capped.data["truncated"] is True


def test_list_directory_max_output_bytes_stops_emission(tmp_path: Path) -> None:
    """A result payload cap smaller than one entry emits nothing."""
    root = make_sort_tree(tmp_path)

    result = run_list(root, limits={"max_output_bytes": 1})

    assert result.data["entries"] == []
    assert result.data["count"] == 0
    assert result.data["truncated"] is True
    assert result.bytes_out == 0


@pytest.mark.parametrize(
    ("max_visited", "expected", "truncated"),
    [
        (1, ["alpha.txt"], True),
        (2, ["alpha.txt", "beta.txt"], True),
        (3, ["alpha.txt", "beta.txt", "gamma.txt"], False),
    ],
)
def test_list_directory_max_visited_is_deterministic(
    tmp_path: Path,
    max_visited: int,
    expected: list[str],
    truncated: bool,
) -> None:
    """A visited budget cuts the name-sorted stream, never a random subset."""
    root = make_sort_tree(tmp_path)

    result = run_list(root, limits={"max_visited": max_visited})

    assert names(result) == expected
    assert result.data["truncated"] is truncated


# ---------------------------------------------------------------------------
# Deny list and symlinks
# ---------------------------------------------------------------------------


def test_list_directory_omits_denied_entries_and_counts_skips(tmp_path: Path) -> None:
    """Denied files and a denied directory are omitted and counted."""
    root = tmp_path / "root"
    (root / "denied_dir").mkdir(parents=True)
    make_file(root / "a.txt")
    make_file(root / ".env")
    make_file(root / "secret.pem")
    make_file(root / "denied_dir" / "inside.txt")
    denied = ("**/.env", "**/*.pem", "**/denied_dir/**")

    result = run_list(
        root,
        root=root,
        denied_paths=denied,
        include_hidden=True,
        depth=2,
    )

    assert names(result) == ["a.txt"]
    assert result.skipped == 3
    assert result.errors == 0
    assert result.data["count"] == 1


def test_list_directory_counts_a_denied_hidden_entry_even_when_hidden(
    tmp_path: Path,
) -> None:
    """The deny check runs before the hidden filter, so the skip is visible."""
    root = tmp_path / "root"
    root.mkdir()
    make_file(root / ".secret")
    make_file(root / "visible.txt")

    result = run_list(root, root=root, denied_paths=("**/.secret",))

    assert names(result) == ["visible.txt"]
    assert result.skipped == 1


def test_list_directory_lists_symlinks_without_descending(tmp_path: Path) -> None:
    """Symlinks are entries, not traversal edges."""
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    (root / "sub").mkdir(parents=True)
    outside.mkdir()
    make_file(root / "a.txt")
    make_file(root / "sub" / "nested.txt")
    make_file(outside / "outside.txt")
    os.symlink(str(root / "sub"), str(root / "link_to_sub"))
    os.symlink(str(outside), str(root / "link_to_outside"))
    os.symlink(str(root / "a.txt"), str(root / "link_to_file"))

    result = run_list(root, root=root, depth=3)
    by_name = entries_by_name(result)

    assert by_name["link_to_sub"]["type"] == "symlink"
    assert by_name["link_to_outside"]["type"] == "symlink"
    assert by_name["link_to_file"]["type"] == "symlink"
    assert by_name["link_to_outside"]["size"] == len(str(outside))
    assert by_name["link_to_file"]["size"] == len(str(root / "a.txt"))
    assert "outside.txt" not in names(result)
    # The real ``sub`` directory is still walked; only the links are not.
    assert "nested.txt" in names(result)


def test_list_directory_reports_the_plan_entry_types(tmp_path: Path) -> None:
    """The closed entry-type vocabulary covers file, dir, symlink, FIFO, socket."""
    root = tmp_path / "root"
    root.mkdir()
    make_file(root / "regular.txt")
    (root / "directory").mkdir()
    os.symlink(str(root / "regular.txt"), str(root / "link"))
    os.mkfifo(root / "fifo")
    unix_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        unix_socket.bind(str(root / "socket"))
        result = run_list(root, root=root)
    finally:
        unix_socket.close()

    by_name = entries_by_name(result)
    assert by_name["regular.txt"]["type"] == "file"
    assert by_name["directory"]["type"] == "dir"
    assert by_name["link"]["type"] == "symlink"
    assert by_name["fifo"]["type"] == "fifo"
    assert by_name["socket"]["type"] == "socket"


# ---------------------------------------------------------------------------
# Failure and budget behaviour
# ---------------------------------------------------------------------------


def test_list_directory_counts_an_unreadable_nested_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A nested ``scandir`` failure increments ``errors`` and continues."""
    root = tmp_path / "root"
    blocked = root / "sub" / "blocked"
    blocked.mkdir(parents=True)
    make_file(root / "sub" / "nested.txt")
    real_scandir = os.scandir

    def fake_scandir(path: os.PathLike[str] | str) -> Iterator[os.DirEntry[str]]:
        if os.fspath(path) == str(blocked):
            raise PermissionError(errno.EACCES, "denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)

    result = run_list(root, depth=3)

    assert result.errors == 1
    assert "sub" in names(result)
    assert "blocked" in names(result)


def test_list_directory_propagates_a_root_scandir_failure(tmp_path: Path) -> None:
    """A file root raises ``ENOTDIR`` for the executor to map."""
    root = tmp_path / "root"
    root.mkdir()
    target = make_file(root / "a.txt")

    with pytest.raises(NotADirectoryError):
        run_list(target, root=root)


def test_list_directory_honours_the_deadline(tmp_path: Path) -> None:
    """An expired deadline abandons the walk with ``E_DEADLINE_EXCEEDED``."""
    root = make_sort_tree(tmp_path)

    with pytest.raises(ExecutionError) as caught:
        run_list(root, deadline=Deadline(seconds=0))

    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED


@pytest.mark.parametrize(
    "arguments",
    [
        {"path": 5},
        {"path": str(TEST_DIR), "depth": 0},
        {"path": str(TEST_DIR), "depth": True},
        {"path": str(TEST_DIR), "include_hidden": "yes"},
        {"path": str(TEST_DIR), "limit": 0},
        {"path": str(TEST_DIR), "sort": "none"},
        {"path": str(TEST_DIR), "order": "sideways"},
    ],
)
def test_list_directory_rejects_invalid_argument_types(arguments: dict[str, Any]) -> None:
    """A wiring bug fails through the closed enum, never a raw exception."""
    with pytest.raises(ExecutionError) as caught:
        list_directory(raw_context(arguments))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


def test_list_directory_applies_argument_and_limit_fallbacks(tmp_path: Path) -> None:
    """A bare context uses the handler's defaults for every optional argument."""
    root = make_sort_tree(tmp_path)

    result = list_directory(raw_context({"path": str(root)}, limits={}))

    assert isinstance(result, HandlerResult)
    assert names(result) == ["alpha.txt", "beta.txt", "gamma.txt"]
    assert result.data["truncated"] is False


# ---------------------------------------------------------------------------
# Wiring and executor integration
# ---------------------------------------------------------------------------


def test_handlers_mapping_includes_list_directory() -> None:
    """The module exposes the handler under the catalog's logical id."""
    assert HANDLERS[LIST_DIRECTORY_HANDLER_ID] is list_directory
    assert LIST_DIRECTORY_HANDLER_ID == "filesystem.list_directory"


def test_list_directory_through_executor_returns_envelope(tmp_path: Path) -> None:
    """The handler runs through the real dispatch pipeline and reports skips."""
    root = tmp_path / "root"
    (root / "denied_dir").mkdir(parents=True)
    make_file(root / "a.txt")
    make_file(root / ".env")
    make_file(root / "secret.pem")
    make_file(root / "denied_dir" / "inside.txt")
    denied = ("**/.env", "**/*.pem", "**/denied_dir/**")
    catalog = build_catalog(root, denied)
    executor = Executor(
        catalog,
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch(
        "list_directory",
        {"path": str(root), "include_hidden": True, "depth": 2},
    )

    assert envelope.ok is True
    assert envelope.tool == "list_directory"
    assert envelope.data["path"] == str(root)
    assert [entry["name"] for entry in envelope.data["entries"]] == ["a.txt"]
    assert envelope.data["count"] == 1
    assert envelope.data["truncated"] is False
    assert envelope.meta.skipped == 3
    assert envelope.meta.errors == 0
    assert envelope.meta.truncated is False

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.skipped == 3
    assert record.paths == {"path": str(root)}
