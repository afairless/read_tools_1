"""Unit tests for the ``find_paths`` handler and its walker (plan §6, TODO row 15).

The contracts pinned here are the ones the plan states explicitly:

* glob expansion happens **in-process** against our own walk: ``*`` and ``?``
  stay inside one segment, a ``**`` segment spans whole segments, classes are
  inclusive code-point ranges, and a glob-injection payload never reaches a
  shell or a binary (plan T3);
* ``name_pattern`` matches the basename and ``path_pattern`` matches the
  ``/``-joined path relative to ``root`` (finding M10);
* the walk is deterministic — breadth-first, each directory name-sorted before
  the visited budget applies — so a budget cut yields a reproducible prefix;
* every budget stops work: ``max_depth``, ``max_visited`` (nodes examined,
  matches or not), ``limit``/``max_entries``, ``max_output_bytes`` and the
  cooperative deadline;
* denied paths are pruned and counted in ``meta.skipped``; symlinks are
  reported but never descended; per-directory failures increment
  ``meta.errors`` instead of aborting the walk.

The tree shapes are built under ``tmp_path``: symlinks and shell-metacharacter
names are not reliably representable in a committed fixture tree.
"""

from __future__ import annotations

import errno
import json
import os
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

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
from read_tools.native.search import (
    FIND_KINDS,
    FIND_PATHS_HANDLER_ID,
    HANDLERS,
    WalkStats,
    find_paths,
    walk_tree,
)
from read_tools.policy import Policy
from read_tools.registry import HandlerRegistry

TEST_DIR = Path(__file__).resolve().parent
CATALOG_FIXTURE = TEST_DIR / "fixtures" / "catalog" / "valid_minimal.json"

DEFAULT_LIMITS: dict[str, int] = {
    "max_output_bytes": 262144,
    "max_input_bytes": 1048576,
    "max_lines": 2000,
    "max_entries": 1000,
    "max_visited": 50000,
    "max_depth": 8,
    "max_matches": 500,
    "deadline_seconds": 5,
}

#: Every entry of :func:`make_tree` in walk order (include_hidden=True). The
#: walk is breadth-first and each directory is name-sorted, so this list is the
#: deterministic prefix every budget cut must agree with.
ALL_RELATIVE_PATHS: list[str] = [
    ".hidden.txt",
    ".hiddendir",
    "Beta.md",
    "alpha.txt",
    "gamma.log",
    "sub",
    ".hiddendir/inside.txt",
    "sub/a.txt",
    "sub/b.md",
    "sub/deep",
    "sub/deep/.dot.txt",
    "sub/deep/c.txt",
]

#: The catalog entry ``find_paths`` is dispatched through. Defining it here
#: (not in the shipped document, which row 26 owns) gives the integration test
#: the real schema and linter without depending on a later row.
FIND_PATHS_TOOL: dict[str, Any] = {
    "name": "find_paths",
    "title": "Find paths",
    "category": "search",
    "read_only": True,
    "description": "Finds entries under a root whose basename, relative path and kind match.",
    "exec": {"kind": "native", "handler": "filesystem.find_paths"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["root", "name_pattern"],
        "properties": {
            "root": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Absolute or ~-relative directory to search.",
            },
            "name_pattern": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "x-validator": "glob-pattern",
                "description": "Glob matched against each entry's basename.",
            },
            "path_pattern": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "x-validator": "glob-pattern",
                "description": "Optional glob matched against the path relative to root.",
            },
            "kind": {
                "type": "string",
                "enum": list(FIND_KINDS),
                "default": "any",
                "x-validator": "enum-token",
                "description": "Restrict matches to files, directories or symlinks.",
            },
            "max_depth": {
                "type": "integer",
                "minimum": 1,
                "maximum": 8,
                "default": 8,
                "x-validator": "bounded-int",
                "description": "Directory recursion depth, root children = 1.",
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
                "description": "Maximum number of matches to return.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": ["root", "entries", "count", "truncated"],
        "properties": {
            "root": {"type": "string"},
            "entries": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "name",
                        "path",
                        "relative_path",
                        "type",
                        "size",
                        "mtime",
                        "mode",
                    ],
                    "properties": {
                        "name": {"type": "string"},
                        "path": {"type": "string"},
                        "relative_path": {"type": "string"},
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
    "limits": {
        "max_entries": 1000,
        "max_visited": 50000,
        "max_depth": 8,
        "max_output_bytes": 262144,
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def build_policy(root: Path, denied_paths: tuple[str, ...] = ()) -> Policy:
    """Return a policy whose only allowed root is ``root``."""
    return Policy(allowed_roots=(str(root),), denied_paths=denied_paths, cwd=str(root))


def build_context(
    root: Path,
    *,
    policy_root: Path | None = None,
    denied_paths: tuple[str, ...] = (),
    name_pattern: str = "*",
    path_pattern: str | None = None,
    kind: str = "any",
    max_depth: int = 8,
    include_hidden: bool = False,
    limit: int = 1000,
    limits: Mapping[str, int] | None = None,
    deadline: Deadline | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the handler."""
    allowed_root = policy_root if policy_root is not None else root
    policy = build_policy(allowed_root, denied_paths)
    effective = dict(DEFAULT_LIMITS)
    if limits is not None:
        effective.update(limits)
    arguments: dict[str, Any] = {
        "root": policy.validate_path(str(root)),
        "name_pattern": name_pattern,
        "kind": kind,
        "max_depth": max_depth,
        "include_hidden": include_hidden,
        "limit": limit,
    }
    if path_pattern is not None:
        arguments["path_pattern"] = path_pattern
    return DispatchContext(
        tool="find_paths",
        arguments=arguments,
        limits=effective,
        policy=policy,
        handler_id=FIND_PATHS_HANDLER_ID,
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
        tool="find_paths",
        arguments=arguments,
        limits=effective,
        policy=build_policy(TEST_DIR),
        handler_id=FIND_PATHS_HANDLER_ID,
        deadline=Deadline.from_limits(effective),
    )


def run_find(root: Path, **kwargs: Any) -> HandlerResult:
    """Call the handler directly with a context built from ``root``."""
    result = find_paths(build_context(root, **kwargs))
    assert isinstance(result, HandlerResult)
    return result


def relative_paths(result: HandlerResult) -> list[str]:
    """Return the matched paths relative to the root, in result order."""
    return [entry["relative_path"] for entry in result.data["entries"]]


def entries_by_path(result: HandlerResult) -> dict[str, Mapping[str, Any]]:
    """Return entries keyed by relative path for shape assertions."""
    return {entry["relative_path"]: entry for entry in result.data["entries"]}


def make_file(path: Path, content: bytes = b"x") -> Path:
    """Create a regular file, creating nothing else."""
    path.write_bytes(content)
    return path


def make_tree(tmp_path: Path) -> Path:
    """Build the shared tree: nested directories, hidden entries, mixed suffixes."""
    root = tmp_path / "tree"
    (root / "sub" / "deep").mkdir(parents=True)
    (root / ".hiddendir").mkdir()
    make_file(root / "alpha.txt")
    make_file(root / "Beta.md")
    make_file(root / "gamma.log")
    make_file(root / ".hidden.txt")
    make_file(root / "sub" / "a.txt")
    make_file(root / "sub" / "b.md")
    make_file(root / "sub" / "deep" / "c.txt")
    make_file(root / "sub" / "deep" / ".dot.txt")
    make_file(root / ".hiddendir" / "inside.txt")
    return root


def build_catalog(root: Path, denied_paths: tuple[str, ...] = ()) -> Catalog:
    """Build a one-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = list(denied_paths)
    document["tools"] = [json.loads(json.dumps(FIND_PATHS_TOOL))]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=1)


# ---------------------------------------------------------------------------
# The walker
# ---------------------------------------------------------------------------


def test_walk_tree_is_breadth_first_and_name_sorted(tmp_path: Path) -> None:
    """Levels are complete before the next level and siblings are name-sorted."""
    root = make_tree(tmp_path)
    stats = WalkStats()

    entries = list(
        walk_tree(
            str(root),
            max_depth=8,
            include_hidden=True,
            max_visited=50000,
            policy=build_policy(root),
            stats=stats,
        )
    )

    assert [entry.relative_path for entry in entries] == ALL_RELATIVE_PATHS
    expected_names = [path.rsplit("/", 1)[-1] for path in ALL_RELATIVE_PATHS]
    assert [entry.name for entry in entries] == expected_names
    assert all(entry.path.startswith(str(root)) for entry in entries)
    assert stats.visited == len(ALL_RELATIVE_PATHS)
    assert (stats.skipped, stats.errors, stats.truncated) == (0, 0, False)


def test_walk_tree_works_without_a_stats_object(tmp_path: Path) -> None:
    """``stats`` is optional; a caller that only wants entries can omit it."""
    root = make_tree(tmp_path)

    entries = list(
        walk_tree(
            str(root),
            max_depth=8,
            include_hidden=True,
            max_visited=50000,
            policy=build_policy(root),
        )
    )

    assert [entry.relative_path for entry in entries] == ALL_RELATIVE_PATHS


@pytest.mark.parametrize(
    ("max_visited", "expected", "truncated"),
    [
        (1, [".hidden.txt"], True),
        (2, [".hidden.txt", ".hiddendir"], True),
        (11, ALL_RELATIVE_PATHS[:-1], True),
        (12, ALL_RELATIVE_PATHS, False),
    ],
)
def test_walk_tree_max_visited_cuts_a_reproducible_prefix(
    tmp_path: Path,
    max_visited: int,
    expected: list[str],
    truncated: bool,
) -> None:
    """The visited budget cuts the deterministic stream, never a random subset."""
    root = make_tree(tmp_path)
    stats = WalkStats()

    entries = list(
        walk_tree(
            str(root),
            max_depth=8,
            include_hidden=True,
            max_visited=max_visited,
            policy=build_policy(root),
            stats=stats,
        )
    )

    assert [entry.relative_path for entry in entries] == expected
    assert stats.visited == max_visited
    assert stats.truncated is truncated


def test_walk_tree_reports_denied_and_unreadable_directories(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Denied entries are pruned without ``stat``; a nested failure is counted."""
    root = make_tree(tmp_path)
    blocked = root / "sub" / "deep"
    real_scandir = os.scandir

    def fake_scandir(path: os.PathLike[str] | str) -> Iterator[os.DirEntry[str]]:
        if os.fspath(path) == str(blocked):
            raise PermissionError(errno.EACCES, "denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)
    stats = WalkStats()

    entries = list(
        walk_tree(
            str(root),
            max_depth=8,
            include_hidden=False,
            max_visited=50000,
            policy=build_policy(root, ("**/*.md",)),
            stats=stats,
        )
    )

    assert stats.skipped == 2  # Beta.md and sub/b.md
    assert stats.errors == 1
    assert stats.truncated is False
    assert "sub/b.md" not in [entry.relative_path for entry in entries]
    assert "sub/deep" in [entry.relative_path for entry in entries]
    assert "sub/deep/c.txt" not in [entry.relative_path for entry in entries]


# ---------------------------------------------------------------------------
# Name pattern semantics
# ---------------------------------------------------------------------------


def test_find_paths_matches_basenames_at_every_depth(tmp_path: Path) -> None:
    """``name_pattern`` is applied to basenames, so depth does not affect it."""
    root = make_tree(tmp_path)

    result = run_find(root, name_pattern="*.txt")

    assert relative_paths(result) == ["alpha.txt", "sub/a.txt", "sub/deep/c.txt"]
    assert result.data["root"] == str(root)
    assert result.data["count"] == 3
    assert result.data["truncated"] is False
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)


def test_find_paths_entry_shape_is_the_declared_contract(tmp_path: Path) -> None:
    """Each match carries the documented fields; ``returns`` accepts the payload."""
    root = make_tree(tmp_path)

    result = run_find(root, name_pattern="alpha.txt")
    entry = entries_by_path(result)["alpha.txt"]
    info = (root / "alpha.txt").lstat()

    assert entry == {
        "name": "alpha.txt",
        "path": str(root / "alpha.txt"),
        "relative_path": "alpha.txt",
        "type": "file",
        "size": 1,
        "mtime": info.st_mtime,
        "mode": info.st_mode,
    }
    Draft202012Validator.check_schema(FIND_PATHS_TOOL["returns"])
    Draft202012Validator(FIND_PATHS_TOOL["returns"]).validate(result.data)
    assert result.bytes_out == len(
        json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )


@pytest.mark.parametrize(
    ("name_pattern", "expected"),
    [
        ("a?pha.txt", ["alpha.txt"]),
        ("[a-z]*.txt", ["alpha.txt", "sub/a.txt", "sub/deep/c.txt"]),
        ("[A-Z]*.md", ["Beta.md"]),
        ("[!a-z]*.md", ["Beta.md"]),
        ("*.log", ["gamma.log"]),
        ("nope*", []),
        ("sub/*.txt", []),  # a name pattern with '/' cannot match one basename
    ],
)
def test_find_paths_name_glob_semantics(
    tmp_path: Path,
    name_pattern: str,
    expected: list[str],
) -> None:
    """Classes, ranges, negation and single-segment wildcards follow the grammar."""
    root = make_tree(tmp_path)

    result = run_find(root, name_pattern=name_pattern)

    assert relative_paths(result) == expected


def test_find_paths_default_name_pattern_matches_everything(tmp_path: Path) -> None:
    """An omitted ``name_pattern`` narrows nothing; the other filters still apply."""
    root = make_tree(tmp_path)

    result = find_paths(raw_context({"root": str(root)}, limits={}))

    assert relative_paths(result) == [
        "Beta.md",
        "alpha.txt",
        "gamma.log",
        "sub",
        "sub/a.txt",
        "sub/b.md",
        "sub/deep",
        "sub/deep/c.txt",
    ]
    assert result.data["truncated"] is False
    assert result.skipped == 0
    assert result.errors == 0


# ---------------------------------------------------------------------------
# Path pattern semantics relative to the root
# ---------------------------------------------------------------------------


def test_find_paths_path_pattern_is_relative_to_the_root(tmp_path: Path) -> None:
    """A pattern anchored at the root does not match a nested file (finding M10)."""
    root = make_tree(tmp_path)

    result = run_find(root, name_pattern="*.txt", path_pattern="*.txt")

    assert relative_paths(result) == ["alpha.txt"]

    hidden = run_find(
        root,
        name_pattern="*.txt",
        path_pattern="*.txt",
        include_hidden=True,
    )
    assert relative_paths(hidden) == [".hidden.txt", "alpha.txt"]


@pytest.mark.parametrize(
    ("path_pattern", "expected"),
    [
        ("sub/*", ["sub/a.txt", "sub/b.md", "sub/deep"]),
        ("sub/**/*.txt", ["sub/a.txt", "sub/deep/c.txt"]),
        ("**/deep/**", ["sub/deep", "sub/deep/c.txt"]),
        ("**/*.md", ["Beta.md", "sub/b.md"]),
        ("sub/deep", ["sub/deep"]),
        ("*/deep", ["sub/deep"]),
    ],
)
def test_find_paths_path_pattern_semantics(
    tmp_path: Path,
    path_pattern: str,
    expected: list[str],
) -> None:
    """``**`` spans whole segments; ``*`` never crosses a segment boundary."""
    root = make_tree(tmp_path)

    result = run_find(root, path_pattern=path_pattern)

    assert relative_paths(result) == expected


# ---------------------------------------------------------------------------
# Hidden entries, kinds and symlinks
# ---------------------------------------------------------------------------


def test_find_paths_hidden_entries_are_optional(tmp_path: Path) -> None:
    """Dot names are skipped by default, including a hidden directory's subtree."""
    root = make_tree(tmp_path)

    hidden = run_find(root, name_pattern="*.txt", include_hidden=True)

    assert relative_paths(hidden) == [
        ".hidden.txt",
        "alpha.txt",
        ".hiddendir/inside.txt",
        "sub/a.txt",
        "sub/deep/.dot.txt",
        "sub/deep/c.txt",
    ]
    assert relative_paths(run_find(root, name_pattern="*.txt")) == [
        "alpha.txt",
        "sub/a.txt",
        "sub/deep/c.txt",
    ]


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        (
            "file",
            [
                "Beta.md",
                "alpha.txt",
                "gamma.log",
                "sub/a.txt",
                "sub/b.md",
                "sub/deep/c.txt",
            ],
        ),
        ("dir", ["sub", "sub/deep"]),
        ("symlink", []),
        (
            "any",
            [
                "Beta.md",
                "alpha.txt",
                "gamma.log",
                "sub",
                "sub/a.txt",
                "sub/b.md",
                "sub/deep",
                "sub/deep/c.txt",
            ],
        ),
    ],
)
def test_find_paths_kind_filter(tmp_path: Path, kind: str, expected: list[str]) -> None:
    """The closed ``kind`` enum selects exactly one entry type (or any)."""
    root = make_tree(tmp_path)

    result = run_find(root, kind=kind)

    assert relative_paths(result) == expected


def test_find_paths_reports_symlinks_without_descending(tmp_path: Path) -> None:
    """A symlink is an entry, never a traversal edge — even out of the root."""
    root = tmp_path / "tree"
    (root / "dir").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    make_file(root / "dir" / "inside.txt")
    make_file(root / "a.txt")
    make_file(outside / "secret.txt")
    os.symlink(str(root / "dir"), root / "link_dir")
    os.symlink(str(outside), root / "link_outside")
    os.symlink(str(root / "a.txt"), root / "link_file")

    links = run_find(root, kind="symlink")

    assert relative_paths(links) == ["link_dir", "link_file", "link_outside"]
    by_path = entries_by_path(links)
    assert by_path["link_dir"]["type"] == "symlink"
    assert by_path["link_dir"]["size"] == len(str(root / "dir"))
    assert by_path["link_outside"]["size"] == len(str(outside))

    everything = run_find(root)
    assert "secret.txt" not in relative_paths(everything)
    assert relative_paths(everything).count("dir/inside.txt") == 1


# ---------------------------------------------------------------------------
# Bounds
# ---------------------------------------------------------------------------


def test_find_paths_max_depth_counts_root_children_as_level_one(tmp_path: Path) -> None:
    """``max_depth`` bounds how deep the walk descends."""
    root = make_tree(tmp_path)

    assert relative_paths(run_find(root, max_depth=1)) == [
        "Beta.md",
        "alpha.txt",
        "gamma.log",
        "sub",
    ]
    assert relative_paths(run_find(root, max_depth=2)) == [
        "Beta.md",
        "alpha.txt",
        "gamma.log",
        "sub",
        "sub/a.txt",
        "sub/b.md",
        "sub/deep",
    ]


def test_find_paths_max_depth_limit_clips_the_request(tmp_path: Path) -> None:
    """A merged ``max_depth`` lower than the argument bounds recursion."""
    root = make_tree(tmp_path)

    result = run_find(root, max_depth=8, limits={"max_depth": 1})

    assert relative_paths(result) == ["Beta.md", "alpha.txt", "gamma.log", "sub"]
    assert result.data["truncated"] is False


@pytest.mark.parametrize(
    ("kwargs", "expected", "truncated"),
    [
        ({"limit": 2}, ["alpha.txt", "sub/a.txt"], True),
        ({"limit": 3}, ["alpha.txt", "sub/a.txt", "sub/deep/c.txt"], False),
        ({"limit": 1000, "limits": {"max_entries": 1}}, ["alpha.txt"], True),
    ],
)
def test_find_paths_limit_and_max_entries(
    tmp_path: Path,
    kwargs: dict[str, Any],
    expected: list[str],
    truncated: bool,
) -> None:
    """``limit`` and ``max_entries`` cap emitted matches; extra matches truncate."""
    root = make_tree(tmp_path)

    result = run_find(root, name_pattern="*.txt", **kwargs)

    assert relative_paths(result) == expected
    assert result.data["count"] == len(expected)
    assert result.data["truncated"] is truncated
    assert result.truncated is truncated


@pytest.mark.parametrize(
    ("max_visited", "expected", "truncated", "skipped"),
    [
        (1, [], True, 0),  # the budget is spent on hidden entries, no match seen
        (2, [], True, 0),
        (3, [], True, 0),
        (4, ["alpha.txt"], True, 0),
        (50000, ["alpha.txt", "sub/a.txt", "sub/deep/c.txt"], False, 0),
    ],
)
def test_find_paths_max_visited_exhaustion_is_visible(
    tmp_path: Path,
    max_visited: int,
    expected: list[str],
    truncated: bool,
    skipped: int,
) -> None:
    """``max_visited`` counts examined nodes, so it can exhaust before any match."""
    root = make_tree(tmp_path)

    result = run_find(root, name_pattern="*.txt", limits={"max_visited": max_visited})

    assert relative_paths(result) == expected
    assert result.data["truncated"] is truncated
    assert result.truncated is truncated
    assert result.skipped == skipped


def test_find_paths_max_visited_exactly_exhausted_is_not_truncated(tmp_path: Path) -> None:
    """A budget that matches the tree exactly is a complete answer."""
    root = tmp_path / "tree"
    root.mkdir()
    make_file(root / "one.txt")
    make_file(root / "two.txt")

    result = run_find(root, limits={"max_visited": 2})

    assert relative_paths(result) == ["one.txt", "two.txt"]
    assert result.data["truncated"] is False


def test_find_paths_max_output_bytes_stops_emission(tmp_path: Path) -> None:
    """A payload cap smaller than one match emits nothing and reports truncation."""
    root = make_tree(tmp_path)

    result = run_find(root, name_pattern="*.txt", limits={"max_output_bytes": 1})

    assert result.data["entries"] == []
    assert result.data["count"] == 0
    assert result.data["truncated"] is True
    assert result.bytes_out == 0


# ---------------------------------------------------------------------------
# Deny list
# ---------------------------------------------------------------------------


def test_find_paths_prunes_denied_paths_and_counts_skips(tmp_path: Path) -> None:
    """Denied files are skipped; a denied directory is never opened."""
    root = make_tree(tmp_path)

    result = run_find(
        root,
        denied_paths=("**/*.md", "**/deep/**", "**/.hidden.txt"),
        include_hidden=True,
    )

    matched = relative_paths(result)
    assert matched == [
        ".hiddendir",
        "alpha.txt",
        "gamma.log",
        "sub",
        ".hiddendir/inside.txt",
        "sub/a.txt",
    ]
    assert "sub/deep" not in matched
    assert "sub/deep/c.txt" not in matched
    assert result.skipped == 4  # Beta.md, sub/b.md, .hidden.txt, sub/deep
    assert result.errors == 0


def test_find_paths_counts_a_denied_hidden_entry_even_when_hidden(tmp_path: Path) -> None:
    """The deny check runs before the hidden filter, so the skip is visible."""
    root = make_tree(tmp_path)

    result = run_find(root, name_pattern="*.txt", denied_paths=("**/.hidden.txt",))

    assert relative_paths(result) == ["alpha.txt", "sub/a.txt", "sub/deep/c.txt"]
    assert result.skipped == 1


# ---------------------------------------------------------------------------
# Glob injection and argument validation
# ---------------------------------------------------------------------------


def test_find_paths_expands_globs_in_process_not_in_a_shell(tmp_path: Path) -> None:
    """Metacharacter names are data: nothing is shell-expanded or executed."""
    root = tmp_path / "tree"
    root.mkdir()
    literal_names = ["$(touch pwned).txt", "*.txt", "[a-z].txt", "-rf", "plain.txt"]
    for name in literal_names:
        make_file(root / name)

    result = run_find(root, name_pattern="*.txt")

    assert sorted(relative_paths(result)) == sorted(
        ["$(touch pwned).txt", "*.txt", "[a-z].txt", "plain.txt"]
    )
    assert not (tmp_path / "pwned").exists()
    assert not (Path.cwd() / "pwned").exists()
    # ``[a-z].txt`` is a class, so it matches ``a.txt``-shaped names only. The
    # file literally named ``[a-z].txt`` is not a shell expansion result.
    assert relative_paths(run_find(root, name_pattern="[a-z].txt")) == []


@pytest.mark.parametrize(
    "name_pattern",
    [
        "-rf",
        "../etc",
        "sub/../etc",
        "a b",
        "a\nb",
        "a\x00b",
        "$(touch pwned)",
        "; rm -rf /",
        "`id`",
        "[z-a]",
        "[!]",
        "a" * 257,
        "sub//a",
        "",
    ],
)
def test_find_paths_rejects_invalid_patterns(tmp_path: Path, name_pattern: str) -> None:
    """An unsafe or malformed pattern fails loudly instead of matching everything."""
    root = make_tree(tmp_path)

    with pytest.raises(ExecutionError) as caught:
        find_paths(raw_context({"root": str(root), "name_pattern": name_pattern}))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


def test_find_paths_rejects_an_invalid_path_pattern(tmp_path: Path) -> None:
    """``path_pattern`` gets the same guard as ``name_pattern``."""
    root = make_tree(tmp_path)

    with pytest.raises(ExecutionError) as caught:
        find_paths(raw_context({"root": str(root), "name_pattern": "*", "path_pattern": "../x"}))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"root": 5},
        {"root": ""},
        {"root": TEST_DIR, "name_pattern": 5},
        {"root": TEST_DIR, "name_pattern": ["*"]},
        {"root": TEST_DIR, "name_pattern": "*", "path_pattern": 5},
        {"root": str(TEST_DIR), "name_pattern": "*", "kind": "socket"},
        {"root": str(TEST_DIR), "name_pattern": "*", "max_depth": 0},
        {"root": str(TEST_DIR), "name_pattern": "*", "max_depth": True},
        {"root": str(TEST_DIR), "name_pattern": "*", "include_hidden": "yes"},
        {"root": str(TEST_DIR), "name_pattern": "*", "limit": 0},
    ],
)
def test_find_paths_rejects_invalid_argument_types(arguments: dict[str, Any]) -> None:
    """A wiring bug fails through the closed enum, never a raw exception."""
    with pytest.raises(ExecutionError) as caught:
        find_paths(raw_context(arguments))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


# ---------------------------------------------------------------------------
# Failure and budget behaviour
# ---------------------------------------------------------------------------


def test_find_paths_honours_the_deadline(tmp_path: Path) -> None:
    """An expired deadline abandons the walk with ``E_DEADLINE_EXCEEDED``."""
    root = make_tree(tmp_path)

    with pytest.raises(ExecutionError) as caught:
        run_find(root, deadline=Deadline(seconds=0))

    assert caught.value.code is ErrorCode.E_DEADLINE_EXCEEDED


def test_find_paths_propagates_a_file_root(tmp_path: Path) -> None:
    """A non-directory root raises ``ENOTDIR`` for the executor to map."""
    root = make_tree(tmp_path)

    with pytest.raises(NotADirectoryError):
        find_paths(raw_context({"root": str(root / "alpha.txt"), "name_pattern": "*"}))


def test_find_paths_propagates_a_missing_root(tmp_path: Path) -> None:
    """A root removed after validation raises ``ENOENT`` for the executor."""
    missing = tmp_path / "gone"

    with pytest.raises(FileNotFoundError):
        find_paths(raw_context({"root": str(missing), "name_pattern": "*"}))


class _VanishingEntry:
    """A ``scandir`` entry whose ``stat`` fails, as after a concurrent unlink."""

    def __init__(self, name: str) -> None:
        """Remember the name the entry would have had."""
        self.name = name

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        """Fail the way a raced ``lstat`` does."""
        raise FileNotFoundError(errno.ENOENT, "vanished")


class _ScandirResult:
    """Minimal stand-in for the ``ScandirIterator`` context manager."""

    def __init__(self, entries: list[Any]) -> None:
        """Wrap the entries this fake directory reports."""
        self._entries = entries

    def __enter__(self) -> Iterator[Any]:
        """Return the entries as an iterator, as ``scandir`` does."""
        return iter(self._entries)

    def __exit__(self, *exc_info: object) -> bool:
        """Close nothing; a real scandir releases its descriptor here."""
        return False


def test_find_paths_counts_an_entry_that_vanished_before_stat(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A raced ``lstat`` is counted in ``errors``, never dropped silently (M23)."""
    root = tmp_path / "tree"
    root.mkdir()
    make_file(root / "kept.txt")
    real_scandir = os.scandir

    def fake_scandir(path: Any) -> Any:
        if os.fspath(path) == str(root):
            return _ScandirResult([_VanishingEntry("gone.txt")])
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)

    result = run_find(root, name_pattern="*")

    assert result.errors == 1
    assert result.data["entries"] == []
    assert result.data["truncated"] is False


def test_find_paths_counts_an_unreadable_nested_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A nested ``scandir`` failure increments ``errors`` and the walk continues."""
    root = make_tree(tmp_path)
    blocked = root / "sub"
    real_scandir = os.scandir

    def fake_scandir(path: os.PathLike[str] | str) -> Iterator[os.DirEntry[str]]:
        if os.fspath(path) == str(blocked):
            raise PermissionError(errno.EACCES, "denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)

    result = run_find(root, name_pattern="*.txt")

    assert result.errors == 1
    assert relative_paths(result) == ["alpha.txt"]


# ---------------------------------------------------------------------------
# Wiring and executor integration
# ---------------------------------------------------------------------------


def test_handlers_mapping_includes_find_paths() -> None:
    """The module exposes the handler under the catalog's logical id."""
    assert HANDLERS[FIND_PATHS_HANDLER_ID] is find_paths
    assert FIND_PATHS_HANDLER_ID == "filesystem.find_paths"


def test_find_paths_through_executor_returns_envelope(tmp_path: Path) -> None:
    """The handler runs through the real dispatch pipeline and reports skips."""
    root = make_tree(tmp_path)
    catalog = build_catalog(root, ("**/*.md",))
    executor = Executor(
        catalog,
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch(
        "find_paths",
        {"root": str(root), "name_pattern": "*.md", "limit": 10},
    )

    assert envelope.ok is True
    assert envelope.tool == "find_paths"
    assert envelope.data["root"] == str(root)
    assert [entry["relative_path"] for entry in envelope.data["entries"]] == []
    assert envelope.data["count"] == 0
    assert envelope.data["truncated"] is False
    assert envelope.meta.skipped == 2
    assert envelope.meta.errors == 0
    assert envelope.meta.truncated is False

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.skipped == 2
    assert record.paths == {"root": str(root)}


def test_find_paths_through_executor_matches_and_truncates(tmp_path: Path) -> None:
    """A ``limit`` reached inside the real pipeline surfaces as ``meta.truncated``."""
    root = make_tree(tmp_path)
    executor = Executor(
        build_catalog(root),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch(
        "find_paths",
        {"root": str(root), "name_pattern": "*.txt", "limit": 1, "include_hidden": True},
    )

    assert envelope.ok is True
    assert [entry["relative_path"] for entry in envelope.data["entries"]] == [".hidden.txt"]
    assert envelope.data["truncated"] is True
    assert envelope.meta.truncated is True


def test_find_paths_through_executor_refuses_an_outside_root(tmp_path: Path) -> None:
    """The sandboxed-path validator refuses a root outside ``allowed_roots``."""
    root = make_tree(tmp_path)
    executor = Executor(
        build_catalog(root / "sub"),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch("find_paths", {"root": str(root), "name_pattern": "*"})

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.REJECTED
    assert record.error_code is ErrorCode.E_PATH_REFUSED
