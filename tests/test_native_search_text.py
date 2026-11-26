"""Unit tests for the ``search_text`` handler (plan §6, TODO row 16).

The contracts pinned here are the ones the plan states explicitly:

* enumeration uses the ``find_paths`` walker, so pruning, ordering and the
  ``max_visited`` / ``max_depth`` / deny-list rules are the same (finding M10,
  plan T3);
* only regular files whose basename matches ``files_pattern`` are opened;
  symlinks are never followed and denied paths are never read;
* literal mode treats the query as data (``re.escape``) while ``regex`` mode
  compiles it as written; ``case_sensitive`` only removes ``re.IGNORECASE``;
* every budget stops work: ``max_matches``, ``max_output_bytes``,
  ``max_visited``, the per-file ``max_input_bytes``, the 64 MiB total input
  budget, and the cooperative deadline — which for this handler returns
  partial results with ``truncated: true`` instead of raising (plan §6);
* an invalid regex or over-long pattern is ``E_INVALID_ARGUMENT``, never a
  traceback.

The tree shapes are built under ``tmp_path``: symlinks, FIFOs and non-UTF-8
content are not reliably representable in a committed fixture tree.
"""

from __future__ import annotations

import errno
import json
import os
from collections.abc import Mapping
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
from read_tools.native import search as search_module
from read_tools.native.search import (
    DEFAULT_MAX_TOTAL_INPUT_BYTES,
    HANDLERS,
    SEARCH_TEXT_HANDLER_ID,
    _read_text,
    search_text,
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

#: Every ``alpha`` hit of the shared tree with ``files_pattern: "*"``, in walk
#: order. The hidden file is omitted (``include_hidden`` is not a parameter).
ALL_ALPHA_MATCHES: list[tuple[str, int, int]] = [
    ("a.txt", 1, 1),
    ("a.txt", 4, 1),
    ("b.md", 1, 1),
    ("sub/c.txt", 1, 8),
    ("sub/d.log", 1, 1),
]

#: The catalog entry ``search_text`` is dispatched through. Defining it here
#: (not in the shipped document, which row 26 owns) gives the integration test
#: the real schema and linter without depending on a later row.
SEARCH_TEXT_TOOL: dict[str, Any] = {
    "name": "search_text",
    "title": "Search text",
    "category": "search",
    "read_only": True,
    "description": "Searches regular files under a root for a literal or regex query.",
    "exec": {"kind": "native", "handler": "filesystem.search_text"},
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["root", "files_pattern", "query"],
        "properties": {
            "root": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Absolute or ~-relative directory to search.",
            },
            "files_pattern": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "x-validator": "glob-pattern",
                "description": "Glob matched against each file's basename.",
            },
            "query": {
                "type": "string",
                "minLength": 1,
                "maxLength": 256,
                "x-validator": "query-string",
                "description": "Literal text, or a regular expression when regex is true.",
            },
            "regex": {
                "type": "boolean",
                "default": False,
                "description": "Treat the query as a regular expression.",
            },
            "case_sensitive": {
                "type": "boolean",
                "default": False,
                "description": "Match case exactly instead of case-insensitively.",
            },
            "context_lines": {
                "type": "integer",
                "minimum": 0,
                "maximum": 5,
                "default": 0,
                "x-validator": "bounded-int",
                "description": "Neighbouring lines reported before and after each hit.",
            },
            "max_matches": {
                "type": "integer",
                "minimum": 1,
                "maximum": 500,
                "default": 500,
                "x-validator": "bounded-int",
                "description": "Maximum number of hits to report.",
            },
        },
    },
    "returns": {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "root",
            "query",
            "regex",
            "case_sensitive",
            "matches",
            "count",
            "files_searched",
            "truncated",
        ],
        "properties": {
            "root": {"type": "string"},
            "query": {"type": "string"},
            "regex": {"type": "boolean"},
            "case_sensitive": {"type": "boolean"},
            "matches": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "path",
                        "relative_path",
                        "line",
                        "column",
                        "match",
                        "text",
                        "before",
                        "after",
                    ],
                    "properties": {
                        "path": {"type": "string"},
                        "relative_path": {"type": "string"},
                        "line": {"type": "integer"},
                        "column": {"type": "integer"},
                        "match": {"type": "string"},
                        "text": {"type": "string"},
                        "before": {"type": "array", "items": {"type": "string"}},
                        "after": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            "count": {"type": "integer"},
            "files_searched": {"type": "integer"},
            "truncated": {"type": "boolean"},
        },
    },
    "limits": {
        "max_matches": 500,
        "max_visited": 50000,
        "max_depth": 8,
        "max_input_bytes": 1048576,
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
    files_pattern: str = "*",
    query: str = "alpha",
    regex: bool = False,
    case_sensitive: bool = False,
    context_lines: int = 0,
    max_matches: int = 500,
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
        "files_pattern": files_pattern,
        "query": query,
        "regex": regex,
        "case_sensitive": case_sensitive,
        "context_lines": context_lines,
        "max_matches": max_matches,
    }
    return DispatchContext(
        tool="search_text",
        arguments=arguments,
        limits=effective,
        policy=policy,
        handler_id=SEARCH_TEXT_HANDLER_ID,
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
        tool="search_text",
        arguments=arguments,
        limits=effective,
        policy=build_policy(TEST_DIR),
        handler_id=SEARCH_TEXT_HANDLER_ID,
        deadline=Deadline.from_limits(effective),
    )


def run_search(root: Path, **kwargs: Any) -> HandlerResult:
    """Call the handler directly with a context built from ``root``."""
    result = search_text(build_context(root, **kwargs))
    assert isinstance(result, HandlerResult)
    return result


def triples(result: HandlerResult) -> list[tuple[str, int, int]]:
    """Return ``(relative_path, line, column)`` for every hit, in result order."""
    return [
        (match["relative_path"], match["line"], match["column"]) for match in result.data["matches"]
    ]


def make_tree(tmp_path: Path) -> Path:
    """Build the shared tree: nested directories, a hidden file, mixed suffixes."""
    root = tmp_path / "tree"
    (root / "sub").mkdir(parents=True)
    (root / "a.txt").write_text(
        "alpha one\nBeta two\nliteral a.c here\nalpha again\nabc plain\n",
        encoding="utf-8",
    )
    (root / "b.md").write_text("alpha markdown\n", encoding="utf-8")
    (root / ".hidden.txt").write_text("alpha hidden\n", encoding="utf-8")
    (root / "sub" / "c.txt").write_text("nested alpha\n", encoding="utf-8")
    (root / "sub" / "d.log").write_text("alpha log\n", encoding="utf-8")
    return root


def build_catalog(root: Path, denied_paths: tuple[str, ...] = ()) -> Catalog:
    """Build a one-tool catalog over ``root`` for executor integration."""
    document = json.loads(CATALOG_FIXTURE.read_text(encoding="utf-8"))
    document["policy"]["allowed_roots"] = ["{cwd}"]
    document["policy"]["denied_paths"] = list(denied_paths)
    document["tools"] = [json.loads(json.dumps(SEARCH_TEXT_TOOL))]
    return Catalog.from_document(document, cwd=str(root), expected_tool_count=1)


# ---------------------------------------------------------------------------
# Matching, ordering and the result shape
# ---------------------------------------------------------------------------


def test_search_text_finds_every_hit_in_walk_order(tmp_path: Path) -> None:
    """Files are visited breadth-first and name-sorted, hits by line then column."""
    root = make_tree(tmp_path)

    result = run_search(root, files_pattern="*", query="alpha")

    assert triples(result) == ALL_ALPHA_MATCHES
    assert result.data["root"] == str(root)
    assert result.data["query"] == "alpha"
    assert result.data["regex"] is False
    assert result.data["case_sensitive"] is False
    assert result.data["count"] == 5
    assert result.data["files_searched"] == 4
    assert result.data["truncated"] is False
    assert (result.truncated, result.skipped, result.errors) == (False, 0, 0)


def test_search_text_match_shape_is_the_declared_contract(tmp_path: Path) -> None:
    """Each hit carries the documented fields; ``returns`` accepts the payload."""
    root = make_tree(tmp_path)

    result = run_search(root, files_pattern="a.txt", query="Beta")
    match = result.data["matches"][0]
    payload_size = len(json.dumps(match, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    assert match == {
        "path": str(root / "a.txt"),
        "relative_path": "a.txt",
        "line": 2,
        "column": 1,
        "match": "Beta",
        "text": "Beta two",
        "before": [],
        "after": [],
    }
    assert result.bytes_out == payload_size
    Draft202012Validator.check_schema(SEARCH_TEXT_TOOL["returns"])
    Draft202012Validator(SEARCH_TEXT_TOOL["returns"]).validate(result.data)


def test_search_text_files_pattern_filters_by_basename(tmp_path: Path) -> None:
    """Only regular files matching the basename glob are opened."""
    root = make_tree(tmp_path)

    assert triples(run_search(root, files_pattern="*.txt", query="alpha")) == [
        ("a.txt", 1, 1),
        ("a.txt", 4, 1),
        ("sub/c.txt", 1, 8),
    ]
    markdown = run_search(root, files_pattern="*.md", query="alpha")
    assert triples(markdown) == [("b.md", 1, 1)]
    assert markdown.data["files_searched"] == 1
    # A pattern containing '/' can never match one basename.
    assert triples(run_search(root, files_pattern="sub/*.txt", query="alpha")) == []


def test_search_text_literal_mode_treats_metacharacters_as_data(tmp_path: Path) -> None:
    """``a.c`` is three characters in literal mode and a wildcard in regex mode."""
    root = make_tree(tmp_path)

    literal = run_search(root, files_pattern="a.txt", query="a.c")
    assert triples(literal) == [("a.txt", 3, 9)]
    assert literal.data["matches"][0]["match"] == "a.c"

    pattern = run_search(root, files_pattern="a.txt", query="a.c", regex=True)
    assert triples(pattern) == [("a.txt", 3, 9), ("a.txt", 5, 1)]
    assert [match["match"] for match in pattern.data["matches"]] == ["a.c", "abc"]


def test_search_text_regex_mode_supports_anchors_and_alternation(tmp_path: Path) -> None:
    """A compiled regex is applied per line, not to the whole file."""
    root = make_tree(tmp_path)

    result = run_search(root, files_pattern="a.txt", query="^alpha (one|again)$", regex=True)

    assert triples(result) == [("a.txt", 1, 1), ("a.txt", 4, 1)]
    assert [match["match"] for match in result.data["matches"]] == [
        "alpha one",
        "alpha again",
    ]


def test_search_text_case_sensitivity(tmp_path: Path) -> None:
    """The default folds case; ``case_sensitive`` removes ``re.IGNORECASE``."""
    root = make_tree(tmp_path)

    folded = run_search(root, files_pattern="a.txt", query="ALPHA")
    assert triples(folded) == [("a.txt", 1, 1), ("a.txt", 4, 1)]
    assert [match["match"] for match in folded.data["matches"]] == ["alpha", "alpha"]

    exact = run_search(root, files_pattern="a.txt", query="ALPHA", case_sensitive=True)
    assert exact.data["matches"] == []
    assert exact.data["truncated"] is False


def test_search_text_reports_every_hit_on_one_line(tmp_path: Path) -> None:
    """Columns are 1-based code-point offsets, one hit per non-overlapping match."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "multi.txt").write_text("x alpha alpha\n", encoding="utf-8")

    result = run_search(root, files_pattern="multi.txt", query="alpha")

    assert triples(result) == [("multi.txt", 1, 3), ("multi.txt", 1, 9)]


def test_search_text_decodes_non_utf8_bytes_lossily(tmp_path: Path) -> None:
    """Invalid UTF-8 becomes replacement characters instead of an exception."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "latin1.txt").write_bytes(b"alpha \xff\n")

    result = run_search(root, files_pattern="latin1.txt", query="alpha")

    assert triples(result) == [("latin1.txt", 1, 1)]
    assert "\ufffd" in result.data["matches"][0]["text"]
    Draft202012Validator(SEARCH_TEXT_TOOL["returns"]).validate(result.data)


# ---------------------------------------------------------------------------
# Context lines
# ---------------------------------------------------------------------------


def test_search_text_context_lines_surround_each_hit(tmp_path: Path) -> None:
    """``before``/``after`` hold up to ``context_lines`` neighbours, in order."""
    root = make_tree(tmp_path)

    result = run_search(root, files_pattern="a.txt", query="literal", context_lines=2)
    match = result.data["matches"][0]

    assert match["before"] == ["alpha one", "Beta two"]
    assert match["after"] == ["alpha again", "abc plain"]

    tight = run_search(root, files_pattern="a.txt", query="literal", context_lines=1)
    assert tight.data["matches"][0]["before"] == ["Beta two"]
    assert tight.data["matches"][0]["after"] == ["alpha again"]


def test_search_text_context_is_clamped_at_file_edges(tmp_path: Path) -> None:
    """A hit on the first or last line gets only the context that exists."""
    root = make_tree(tmp_path)

    first = run_search(
        root, files_pattern="a.txt", query="^alpha one$", regex=True, context_lines=5
    )
    assert first.data["matches"][0]["before"] == []
    assert first.data["matches"][0]["after"] == [
        "Beta two",
        "literal a.c here",
        "alpha again",
        "abc plain",
    ]

    last = run_search(root, files_pattern="a.txt", query="^abc", regex=True, context_lines=1)
    assert last.data["matches"][0]["before"] == ["alpha again"]
    assert last.data["matches"][0]["after"] == []


# ---------------------------------------------------------------------------
# Bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("max_matches", "expected", "truncated"),
    [
        (1, ALL_ALPHA_MATCHES[:1], True),
        (2, ALL_ALPHA_MATCHES[:2], True),
        (5, ALL_ALPHA_MATCHES, False),
        (500, ALL_ALPHA_MATCHES, False),
    ],
)
def test_search_text_max_matches_caps_hits(
    tmp_path: Path,
    max_matches: int,
    expected: list[tuple[str, int, int]],
    truncated: bool,
) -> None:
    """Exactly ``max_matches`` hits is complete; one more would truncate."""
    root = make_tree(tmp_path)

    result = run_search(root, files_pattern="*", query="alpha", max_matches=max_matches)

    assert triples(result) == expected
    assert result.data["count"] == len(expected)
    assert result.data["truncated"] is truncated
    assert result.truncated is truncated


def test_search_text_max_matches_limit_clips_the_request(tmp_path: Path) -> None:
    """The merged ``max_matches`` limit bounds the argument, never widens it."""
    root = make_tree(tmp_path)

    result = run_search(
        root,
        files_pattern="*",
        query="alpha",
        max_matches=500,
        limits={"max_matches": 2},
    )

    assert triples(result) == ALL_ALPHA_MATCHES[:2]
    assert result.data["truncated"] is True


def test_search_text_max_output_bytes_stops_emission(tmp_path: Path) -> None:
    """A payload cap smaller than one hit emits nothing and reports truncation."""
    root = make_tree(tmp_path)

    result = run_search(
        root,
        files_pattern="*",
        query="alpha",
        limits={"max_output_bytes": 1},
    )

    assert result.data["matches"] == []
    assert result.data["count"] == 0
    assert result.data["truncated"] is True
    assert result.bytes_out == 0


@pytest.mark.parametrize(
    ("max_visited", "expected_count", "truncated", "files_searched"),
    [
        (1, 0, True, 0),  # the budget is spent on the hidden file
        (2, 2, True, 1),  # a.txt is read, then the walk is cut
        (4, 3, True, 2),  # a.txt and b.md; 'sub' is visited but not descended
        (6, 5, False, 4),
    ],
)
def test_search_text_max_visited_exhaustion_is_visible(
    tmp_path: Path,
    max_visited: int,
    expected_count: int,
    truncated: bool,
    files_searched: int,
) -> None:
    """``max_visited`` counts examined nodes, so it can exhaust before any hit."""
    root = make_tree(tmp_path)

    result = run_search(
        root,
        files_pattern="*",
        query="alpha",
        limits={"max_visited": max_visited},
    )

    assert result.data["count"] == expected_count
    assert triples(result) == ALL_ALPHA_MATCHES[:expected_count]
    assert result.data["files_searched"] == files_searched
    assert result.data["truncated"] is truncated
    assert result.truncated is truncated


def test_search_text_per_file_input_cap_returns_a_partial_file(tmp_path: Path) -> None:
    """A file larger than ``max_input_bytes`` is searched up to the cap only."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "big.txt").write_text("alpha\n" + "x" * 100 + "\nalpha again\n", encoding="utf-8")

    result = run_search(
        root,
        files_pattern="big.txt",
        query="alpha",
        limits={"max_input_bytes": 6},
    )

    assert triples(result) == [("big.txt", 1, 1)]
    assert result.data["truncated"] is True
    assert result.truncated is True


def test_search_text_input_cap_equal_to_the_file_is_complete(tmp_path: Path) -> None:
    """A file that is exactly the cap size is not reported as truncated."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "exact.txt").write_text("alpha\n", encoding="utf-8")

    result = run_search(
        root,
        files_pattern="exact.txt",
        query="alpha",
        limits={"max_input_bytes": 6},
    )

    assert triples(result) == [("exact.txt", 1, 1)]
    assert result.data["truncated"] is False


def test_search_text_total_input_budget_stops_further_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The 64 MiB total input budget bounds the whole call, not just one file."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "a.txt").write_text("alpha\n", encoding="utf-8")
    (root / "b.txt").write_text("alpha\n", encoding="utf-8")
    monkeypatch.setattr(search_module, "DEFAULT_MAX_TOTAL_INPUT_BYTES", 8)

    result = run_search(root, files_pattern="*.txt", query="alpha")

    assert triples(result) == [("a.txt", 1, 1)]
    assert result.data["files_searched"] == 2
    assert result.data["truncated"] is True


def test_search_text_total_input_budget_default_is_64_mib() -> None:
    """The plan's total budget is a module constant outside the limit vocabulary."""
    assert DEFAULT_MAX_TOTAL_INPUT_BYTES == 64 * 1024 * 1024


# ---------------------------------------------------------------------------
# Deadline: partial results instead of an error
# ---------------------------------------------------------------------------


def test_search_text_returns_partial_results_when_already_expired(tmp_path: Path) -> None:
    """An expired deadline is not an error here; the empty answer is truncated."""
    root = make_tree(tmp_path)

    result = run_search(
        root,
        files_pattern="*",
        query="alpha",
        deadline=Deadline(seconds=0),
    )

    assert result.data["matches"] == []
    assert result.data["truncated"] is True
    assert result.truncated is True


def test_search_text_deadline_returns_a_prefix_of_the_hits(tmp_path: Path) -> None:
    """Every deadline check runs between iterations, so a cut is a clean prefix."""
    root = make_tree(tmp_path)
    ticks = iter(range(1000))
    deadline = Deadline(seconds=5, clock=lambda: float(next(ticks)))

    result = run_search(root, files_pattern="*", query="alpha", deadline=deadline)

    assert result.data["truncated"] is True
    assert result.truncated is True
    assert 0 < len(result.data["matches"]) < len(ALL_ALPHA_MATCHES)
    assert triples(result) == ALL_ALPHA_MATCHES[: len(result.data["matches"])]


def test_search_text_holds_the_deadline_across_files(tmp_path: Path) -> None:
    """The per-file read loop checks the budget before every chunk."""
    root = make_tree(tmp_path)
    ticks = iter(range(1, 1000))
    # ``started`` is 0.0 and the budget is one second, so the second check
    # expires — the walk has already produced its first entry by then.
    deadline = Deadline(seconds=1, clock=lambda: float(next(ticks)))

    result = run_search(root, files_pattern="*", query="alpha", deadline=deadline)

    assert result.data["truncated"] is True
    assert result.data["matches"] == []


# ---------------------------------------------------------------------------
# Deny list, symlinks and non-regular files
# ---------------------------------------------------------------------------


def test_search_text_prunes_denied_paths_and_counts_skips(tmp_path: Path) -> None:
    """Denied files are never opened and are visible in ``meta.skipped``."""
    root = make_tree(tmp_path)

    result = run_search(
        root,
        files_pattern="*",
        query="alpha",
        denied_paths=("**/a.txt", "**/*.log"),
    )

    assert triples(result) == [("b.md", 1, 1), ("sub/c.txt", 1, 8)]
    assert result.skipped == 2
    assert result.errors == 0


def test_search_text_does_not_follow_symlinks(tmp_path: Path) -> None:
    """A symlinked directory or file is never read, even when it stays in-root."""
    root = tmp_path / "tree"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "real.txt").write_text("alpha real\n", encoding="utf-8")
    (outside / "secret.txt").write_text("alpha secret\n", encoding="utf-8")
    os.symlink(str(outside), root / "link_dir")
    os.symlink(str(outside / "secret.txt"), root / "link_file")

    result = run_search(root, files_pattern="*", query="alpha")

    assert triples(result) == [("real.txt", 1, 1)]
    assert result.data["files_searched"] == 1


def test_read_text_refuses_a_non_regular_file(tmp_path: Path) -> None:
    """A raced replacement (here a FIFO) is reported as ``None``, not hung on."""
    root = tmp_path / "tree"
    root.mkdir()
    pipe = root / "pipe"
    os.mkfifo(pipe)

    assert _read_text(str(pipe), max_bytes=1024, deadline=None) is None


def test_search_text_counts_a_file_that_vanished_before_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An ``OSError`` after the walk is counted in ``errors``, never fatal (M23)."""
    root = make_tree(tmp_path)
    real_read_text = search_module._read_text
    vanished = str(root / "a.txt")

    def fake_read_text(path: str, *, max_bytes: int, deadline: Deadline | None) -> Any:
        if path == vanished:
            raise FileNotFoundError(errno.ENOENT, "vanished")
        return real_read_text(path, max_bytes=max_bytes, deadline=deadline)

    monkeypatch.setattr(search_module, "_read_text", fake_read_text)

    result = run_search(root, files_pattern="*", query="alpha")

    assert result.errors == 1
    assert triples(result) == [("b.md", 1, 1), ("sub/c.txt", 1, 8), ("sub/d.log", 1, 1)]


# ---------------------------------------------------------------------------
# Query and argument validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "files_pattern",
    [
        "-rf",
        "../etc",
        "a b",
        "a\nb",
        "a\x00b",
        "$(touch pwned)",
        "; rm -rf /",
        "`id`",
        "[z-a]",
        "a" * 257,
        "",
    ],
)
def test_search_text_rejects_invalid_files_patterns(tmp_path: Path, files_pattern: str) -> None:
    """An unsafe or malformed glob fails loudly instead of matching everything."""
    root = make_tree(tmp_path)

    with pytest.raises(ExecutionError) as caught:
        search_text(raw_context({"root": str(root), "files_pattern": files_pattern, "query": "a"}))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


@pytest.mark.parametrize(
    "query",
    ["", "a" * 257],
)
def test_search_text_rejects_a_bad_query_length(tmp_path: Path, query: str) -> None:
    """The catastrophic-backtracking guard caps the pattern at 256 code points."""
    root = make_tree(tmp_path)

    with pytest.raises(ExecutionError) as caught:
        search_text(raw_context({"root": str(root), "files_pattern": "*", "query": query}))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


@pytest.mark.parametrize("query", ["(", "[a-", "(?P<name>", "a{2,1}"])
def test_search_text_rejects_an_invalid_regex(tmp_path: Path, query: str) -> None:
    """An uncompilable regex is ``E_INVALID_ARGUMENT``, never a ``re.error``."""
    root = make_tree(tmp_path)

    with pytest.raises(ExecutionError) as caught:
        search_text(
            raw_context({"root": str(root), "files_pattern": "*", "query": query, "regex": True})
        )

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "invalid_regex"


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"root": 5, "files_pattern": "*", "query": "a"},
        {"root": "", "files_pattern": "*", "query": "a"},
        {"root": str(TEST_DIR), "files_pattern": "*"},
        {"root": str(TEST_DIR), "files_pattern": 5, "query": "a"},
        {"root": str(TEST_DIR), "files_pattern": "*", "query": 5},
        {"root": str(TEST_DIR), "files_pattern": "*", "query": "a", "regex": "yes"},
        {"root": str(TEST_DIR), "files_pattern": "*", "query": "a", "case_sensitive": 1},
        {"root": str(TEST_DIR), "files_pattern": "*", "query": "a", "context_lines": -1},
        {"root": str(TEST_DIR), "files_pattern": "*", "query": "a", "context_lines": 6},
        {"root": str(TEST_DIR), "files_pattern": "*", "query": "a", "context_lines": True},
        {"root": str(TEST_DIR), "files_pattern": "*", "query": "a", "max_matches": 0},
        {"root": str(TEST_DIR), "files_pattern": "*", "query": "a", "max_matches": "5"},
    ],
)
def test_search_text_rejects_invalid_argument_types(arguments: dict[str, Any]) -> None:
    """A wiring bug fails through the closed enum, never a raw exception."""
    with pytest.raises(ExecutionError) as caught:
        search_text(raw_context(arguments))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT


def test_search_text_omitted_optional_arguments_use_defaults(tmp_path: Path) -> None:
    """``files_pattern`` defaults to ``*``; the booleans and caps default too."""
    root = make_tree(tmp_path)

    result = search_text(raw_context({"root": str(root), "query": "alpha"}))

    assert triples(result) == ALL_ALPHA_MATCHES
    assert result.data["regex"] is False
    assert result.data["case_sensitive"] is False


# ---------------------------------------------------------------------------
# Failure propagation
# ---------------------------------------------------------------------------


def test_search_text_propagates_a_file_root(tmp_path: Path) -> None:
    """A non-directory root raises ``ENOTDIR`` for the executor to map."""
    root = make_tree(tmp_path)

    with pytest.raises(NotADirectoryError):
        search_text(raw_context({"root": str(root / "a.txt"), "query": "alpha"}))


def test_search_text_propagates_a_missing_root(tmp_path: Path) -> None:
    """A root removed after validation raises ``ENOENT`` for the executor."""
    with pytest.raises(FileNotFoundError):
        search_text(raw_context({"root": str(tmp_path / "gone"), "query": "alpha"}))


# ---------------------------------------------------------------------------
# Wiring and executor integration
# ---------------------------------------------------------------------------


def test_handlers_mapping_includes_search_text() -> None:
    """The module exposes the handler under the catalog's logical id."""
    assert HANDLERS[SEARCH_TEXT_HANDLER_ID] is search_text
    assert SEARCH_TEXT_HANDLER_ID == "filesystem.search_text"


def test_search_text_through_executor_returns_envelope(tmp_path: Path) -> None:
    """The handler runs through the real dispatch pipeline and audits the root."""
    root = make_tree(tmp_path)
    executor = Executor(
        build_catalog(root),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch(
        "search_text",
        {"root": str(root), "files_pattern": "*.txt", "query": "alpha"},
    )

    assert envelope.ok is True
    assert envelope.tool == "search_text"
    assert [match["relative_path"] for match in envelope.data["matches"]] == [
        "a.txt",
        "a.txt",
        "sub/c.txt",
    ]
    assert envelope.data["count"] == 3
    assert envelope.data["files_searched"] == 2
    assert envelope.data["truncated"] is False
    assert envelope.meta.skipped == 0
    assert envelope.meta.errors == 0
    assert envelope.meta.truncated is False

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.SUCCESS
    assert record.paths == {"root": str(root)}


def test_search_text_through_executor_reports_skips_and_truncation(tmp_path: Path) -> None:
    """Denied files surface as ``meta.skipped``; a hit cap as ``meta.truncated``."""
    root = make_tree(tmp_path)
    executor = Executor(
        build_catalog(root, ("**/*.log",)),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    complete = executor.dispatch(
        "search_text",
        {"root": str(root), "files_pattern": "*", "query": "alpha"},
    )

    assert complete.ok is True
    assert complete.data["count"] == 4  # a.txt x2, b.md, sub/c.txt
    assert complete.data["truncated"] is False
    assert complete.meta.skipped == 1  # sub/d.log

    capped = executor.dispatch(
        "search_text",
        {"root": str(root), "files_pattern": "*", "query": "alpha", "max_matches": 2},
    )

    assert capped.ok is True
    assert capped.data["count"] == 2
    assert capped.data["truncated"] is True
    assert capped.meta.truncated is True

    record = executor.get_audit()[0]
    assert record.skipped == 1


def test_search_text_through_executor_refuses_an_outside_root(tmp_path: Path) -> None:
    """The sandboxed-path validator refuses a root outside ``allowed_roots``."""
    root = make_tree(tmp_path)
    executor = Executor(
        build_catalog(root / "sub"),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch(
        "search_text",
        {"root": str(root), "files_pattern": "*", "query": "alpha"},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_PATH_REFUSED

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.REJECTED
    assert record.error_code is ErrorCode.E_PATH_REFUSED


def test_search_text_through_executor_rejects_an_invalid_regex(tmp_path: Path) -> None:
    """A bad regex is a rejection with the closed code, not an internal error."""
    root = make_tree(tmp_path)
    executor = Executor(
        build_catalog(root),
        HandlerRegistry(dict(HANDLERS)),
        geteuid=lambda: 1000,
    )

    envelope = executor.dispatch(
        "search_text",
        {"root": str(root), "files_pattern": "*", "query": "(", "regex": True},
    )

    assert envelope.ok is False
    assert envelope.error is not None
    assert envelope.error.code is ErrorCode.E_INVALID_ARGUMENT

    record = executor.get_audit()[0]
    assert record.outcome is AuditOutcome.ERROR
    assert record.reason == "invalid_regex"


def test_search_text_does_not_execute_anything(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The query and glob are consumed in-process; no child is ever spawned."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "$(touch pwned).txt").write_text("alpha $(touch pwned)\n", encoding="utf-8")

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("search_text must never spawn a process")

    monkeypatch.setattr(search_module.os, "system", forbidden)
    monkeypatch.setattr(search_module.os, "popen", forbidden, raising=False)

    result = run_search(root, files_pattern="*.txt", query="$(touch pwned)")

    assert triples(result) == [("$(touch pwned).txt", 1, 7)]
    assert not (tmp_path / "pwned").exists()
    assert not (Path.cwd() / "pwned").exists()


def test_search_text_reads_files_in_chunks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A file larger than one chunk is read through the incremental loop."""
    root = tmp_path / "tree"
    root.mkdir()
    (root / "long.txt").write_text("x" * 70000 + " alpha\n", encoding="utf-8")
    monkeypatch.setattr(search_module, "SEARCH_CHUNK_BYTES", 4096)

    result = run_search(root, files_pattern="long.txt", query="alpha")

    assert triples(result) == [("long.txt", 1, 70002)]
    assert result.data["truncated"] is False


def test_read_text_keeps_a_final_line_without_a_newline(tmp_path: Path) -> None:
    """Line splitting matches ``read_file``: a final unterminated line counts."""
    root = tmp_path / "tree"
    root.mkdir()
    path = root / "noeol.txt"
    path.write_text("first\nalpha last", encoding="utf-8")

    content = _read_text(str(path), max_bytes=1024, deadline=None)

    assert content is not None
    assert content.lines == ["first", "alpha last"]
    assert content.incomplete is False
