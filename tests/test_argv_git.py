"""Unit tests for the ``git_log`` argv tool (v1.1 plan §4.1, §6, §7.1).

The security-relevant claims are asserted directly:

* the catalog entry carries the plan's exact template, environment and
  ``cwd_slot``: no caller value is an argv slot, and the base template contains
  no subcommand a parameter can choose;
* the child environment is *exactly* the nine variables of plan §7.1 — the list
  is exhaustive, so an omitted variable is genuinely absent from the child;
* the renderer appends only our formatting of a validated integer and one
  already-validated revision, and refuses a rewritten base;
* a catalog object mutated after load (different name, binary, subcommand,
  ``cwd_slot`` or environment) is an ``E_INTERNAL`` wiring error and nothing is
  spawned;
* a working tree without a ``.git`` entry is ``E_NOT_FOUND``
  (``reason: not_a_repository``) and git never discovers an enclosing
  repository;
* the fixed five-field format is parsed without guessing: a record with a
  non-five field count is dropped and counted in ``meta.errors``;
* one real spawn proves the bounded runner receives a list argv, ``cwd`` = the
  validated ``repo_path``, the template environment, ``stdin=DEVNULL`` and
  ``shell=False``, and that the parsed payload names the real commits.

A fake delegate covers parsing and error plumbing; the spawn-contract test uses
a recording ``Popen`` wrapper that delegates to the real process, against the
generated repository of :func:`tests.conftest.git_repo`.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest
from jsonschema import Draft202012Validator

from read_tools.argv.git import (
    GIT_BINARY,
    GIT_CWD_SLOT,
    GIT_DIFF_BASE_ARGV,
    GIT_DIFF_DEFAULT_STAGED,
    GIT_DIFF_LIMITS,
    GIT_DIFF_PATH_TERMINATOR,
    GIT_DIFF_RETURNS,
    GIT_DIFF_STAGED_TOKEN,
    GIT_DIFF_STDIN,
    GIT_DIFF_TOOL,
    GIT_DIFF_TOOL_NAME,
    GIT_ENV,
    GIT_GLOBAL_ARGV,
    GIT_LOG_BASE_ARGV,
    GIT_LOG_COMMIT_FIELDS,
    GIT_LOG_DEFAULT_COUNT,
    GIT_LOG_FORMAT,
    GIT_LOG_LIMITS,
    GIT_LOG_MAX_COUNT,
    GIT_LOG_MAX_COUNT_TOKEN,
    GIT_LOG_RECORD_SEPARATOR,
    GIT_LOG_RETURNS,
    GIT_LOG_STDIN,
    GIT_LOG_TOOL,
    GIT_LOG_TOOL_NAME,
    GIT_SHOW_BASE_ARGV,
    GIT_SHOW_LIMITS,
    GIT_SHOW_RETURNS,
    GIT_SHOW_STDIN,
    GIT_SHOW_TOOL,
    GIT_SHOW_TOOL_NAME,
    GitDiffRunner,
    GitLogRunner,
    GitShowRunner,
    parse_git_log,
    render_git_diff_argv,
    render_git_log_argv,
    render_git_show_argv,
    require_git_diff_tool,
    require_git_log_tool,
    require_git_show_tool,
)
from read_tools.catalog import Catalog, CatalogTool
from read_tools.cli import CatalogCommandRunner
from read_tools.envelope import ErrorCode
from read_tools.executor import (
    BoundedCommandRunner,
    DispatchContext,
    ExecutionError,
    HandlerResult,
)
from read_tools.policy import Policy
from tools.lint_catalog import lint_catalog

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "tools" / "toolfile.schema.json"

DEFAULT_LIMITS: dict[str, int] = {"max_output_bytes": 262144, "timeout_seconds": 10}

#: One golden record per commit, in output order (newest first).
GOLDEN_RECORDS: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "3" * 40,
        "read-tools",
        "read-tools@example.invalid",
        "2023-01-03T00:00:00+00:00",
        "third commit",
    ),
    (
        "2" * 40,
        "read-tools",
        "read-tools@example.invalid",
        "2023-01-02T00:00:00+00:00",
        "second commit",
    ),
    (
        "1" * 40,
        "read-tools",
        "read-tools@example.invalid",
        "2023-01-01T00:00:00+00:00",
        "first commit",
    ),
)


def record(*fields: str) -> str:
    """Join five format fields exactly as git's ``--format`` does."""
    return GIT_LOG_RECORD_SEPARATOR.join(fields)


GOLDEN_STDOUT = "\n".join(record(*fields) for fields in GOLDEN_RECORDS) + "\n"

GOLDEN_COMMITS: list[dict[str, str]] = [
    dict(zip(GIT_LOG_COMMIT_FIELDS, fields, strict=True)) for fields in GOLDEN_RECORDS
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_tool() -> CatalogTool:
    """Return the shipped catalog entry as an executor-facing tool."""
    return CatalogTool.from_mapping(GIT_LOG_TOOL)


def make_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped entry."""
    return {
        "schema_version": "1.1.0",
        "catalog": {
            "name": "read_tools",
            "description": "Test catalog for the git_log row.",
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
            "binary_allowlist": [GIT_BINARY],
        },
        "limits_defaults": dict(DEFAULT_LIMITS),
        "tools": [copy.deepcopy(dict(GIT_LOG_TOOL))],
    }


def make_catalog() -> Catalog:
    """Load the one-tool document through the real loader and linter."""
    return Catalog.from_document(make_document(), expected_tool_count=1)


def make_diff_tool() -> CatalogTool:
    """Return the shipped ``git_diff`` entry as an executor-facing tool."""
    return CatalogTool.from_mapping(GIT_DIFF_TOOL)


def make_diff_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped diff entry."""
    document = make_document()
    document["catalog"] = {**document["catalog"], "description": "Test catalog for git_diff."}
    document["tools"] = [copy.deepcopy(dict(GIT_DIFF_TOOL))]
    return document


def make_diff_catalog() -> Catalog:
    """Load the one-tool diff document through the real loader and linter."""
    return Catalog.from_document(make_diff_document(), expected_tool_count=1)


def make_show_tool() -> CatalogTool:
    """Return the shipped ``git_show`` entry as an executor-facing tool."""
    return CatalogTool.from_mapping(GIT_SHOW_TOOL)


def make_show_document() -> dict[str, Any]:
    """Return a one-tool catalog document around the shipped show entry."""
    document = make_document()
    document["catalog"] = {**document["catalog"], "description": "Test catalog for git_show."}
    document["tools"] = [copy.deepcopy(dict(GIT_SHOW_TOOL))]
    return document


def make_show_catalog() -> Catalog:
    """Load the one-tool show document through the real loader and linter."""
    return Catalog.from_document(make_show_document(), expected_tool_count=1)


def make_context(
    arguments: Mapping[str, Any],
    *,
    roots: tuple[str, ...] | None = None,
    tool: str = GIT_LOG_TOOL_NAME,
) -> DispatchContext:
    """Build the validated context the executor would hand to the runner."""
    return DispatchContext(
        tool=tool,
        arguments=dict(arguments),
        limits=dict(DEFAULT_LIMITS),
        policy=Policy(allowed_roots=roots if roots is not None else (os.path.expanduser("~"),)),
    )


class FakeRunner:
    """A ``CommandRunner`` that returns (or raises) a prepared result."""

    def __init__(
        self,
        result: HandlerResult | Mapping[str, Any] | None = None,
        error: Exception | None = None,
    ) -> None:
        self.result = result
        self.error = error
        self.calls: list[tuple[CatalogTool, DispatchContext]] = []

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult | Mapping[str, Any]:
        """Record the call and return the prepared result."""
        self.calls.append((tool, context))
        if self.error is not None:
            raise self.error
        assert self.result is not None
        return self.result


class RecordingPopen:
    """A ``Popen`` factory that records the spawn arguments and delegates."""

    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        self.calls.append((args, kwargs))
        return cast(subprocess.Popen[bytes], subprocess.Popen(*args, **kwargs))


def fake_repo(path: Path) -> Path:
    """Create a directory that looks like a working tree (a ``.git`` entry)."""
    path.mkdir(parents=True, exist_ok=True)
    (path / ".git").mkdir(exist_ok=True)
    return path


# ---------------------------------------------------------------------------
# Catalog entry, environment and template
# ---------------------------------------------------------------------------


def test_the_entry_pins_the_plan_template_and_safe_spawn_options() -> None:
    """The entry is the §4.1 template: fixed binary, ``cwd_slot``, no slots."""
    execution = GIT_LOG_TOOL["exec"]

    assert GIT_LOG_TOOL["name"] == GIT_LOG_TOOL_NAME == "git_log"
    assert GIT_LOG_TOOL["read_only"] is True
    assert GIT_LOG_TOOL["category"] == "vcs"
    assert execution["kind"] == "argv"
    assert execution["binary"] == GIT_BINARY == "git"
    assert tuple(execution["argv"]) == GIT_LOG_BASE_ARGV
    assert "slots" not in execution
    assert execution["cwd_slot"] == GIT_CWD_SLOT == "repo_path"
    assert "cwd" not in execution, "cwd and cwd_slot are mutually exclusive"
    assert execution["stdin"] == GIT_LOG_STDIN == "devnull"
    assert GIT_LOG_TOOL["limits"] == GIT_LOG_LIMITS


def test_the_argv_lists_arguments_only_and_never_the_program_name() -> None:
    """``exec.binary`` supplies the program; the template starts with an option."""
    assert GIT_LOG_BASE_ARGV[0] == "--no-pager"
    assert "git" not in GIT_LOG_BASE_ARGV
    assert GIT_BINARY not in GIT_LOG_BASE_ARGV
    assert GIT_LOG_BASE_ARGV[: len(GIT_GLOBAL_ARGV)] == GIT_GLOBAL_ARGV


def test_the_template_carries_no_slot_and_no_terminator_is_needed() -> None:
    """No caller value is an argv slot, so no ``--`` guard has to be relaxed."""
    assert all("{" not in item and "}" not in item for item in GIT_LOG_BASE_ARGV)
    assert "--" not in GIT_LOG_BASE_ARGV
    assert GIT_LOG_BASE_ARGV[-1] == GIT_LOG_FORMAT


def test_the_template_contains_no_write_verb() -> None:
    """Only ``log`` is ever executed; no fetch/commit/checkout verb exists."""
    write_verbs = {
        "add",
        "commit",
        "checkout",
        "switch",
        "restore",
        "reset",
        "clean",
        "fetch",
        "pull",
        "push",
        "merge",
        "rebase",
        "cherry-pick",
        "apply",
        "am",
        "gc",
        "prune",
        "repack",
        "update-index",
        "config",
        "status",
    }
    assert write_verbs.isdisjoint(GIT_LOG_BASE_ARGV)
    assert GIT_LOG_BASE_ARGV.count("log") == 1


def test_the_child_environment_is_exactly_the_plan_list() -> None:
    """Plan §7.1's exhaustive environment, with every door closed by a value."""
    assert dict(GIT_ENV) == {
        "PATH": "/usr/bin:/usr/sbin",
        "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PAGER": "cat",
        "TERM": "dumb",
    }
    assert GIT_LOG_TOOL["exec"]["env"] == dict(GIT_ENV)
    assert "HOME" not in GIT_ENV, "no user configuration may be discoverable"
    assert "GIT_EXTERNAL_DIFF" not in GIT_ENV, "an absent variable cannot run a program"


def test_the_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_loader_keeps_every_template_field_verbatim() -> None:
    """Loading performs no rewrite of argv, env, ``cwd_slot`` or limits."""
    tool = make_catalog().tool(GIT_LOG_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "argv"
    assert tool.binary == GIT_BINARY
    assert tool.argv == GIT_LOG_BASE_ARGV
    assert tool.slots == {}
    assert tool.env == GIT_ENV
    assert tool.cwd is None
    assert tool.cwd_slot == GIT_CWD_SLOT
    assert tool.stdin == GIT_LOG_STDIN
    assert tool.limits == GIT_LOG_LIMITS


def test_the_parameters_declare_the_plan_validators_and_defaults() -> None:
    """``repo_path`` is a validated path; ``revision``/``count`` are bounded."""
    properties = GIT_LOG_TOOL["parameters"]["properties"]

    assert GIT_LOG_TOOL["parameters"]["required"] == ["repo_path"]
    assert properties["repo_path"]["x-validator"] == "sandboxed-path"
    assert properties["revision"]["x-validator"] == "git-revision"
    assert properties["revision"]["default"] == "HEAD"
    assert properties["count"]["x-validator"] == "bounded-int"
    assert properties["count"]["minimum"] == 1
    assert properties["count"]["maximum"] == GIT_LOG_MAX_COUNT == 200
    assert properties["count"]["default"] == GIT_LOG_DEFAULT_COUNT == 25


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def test_the_rendered_argv_is_the_base_plus_two_fixed_appends() -> None:
    """The child's argv is the template, then our count, then the revision."""
    rendered = render_git_log_argv(GIT_LOG_BASE_ARGV, count=7, revision="HEAD~2")

    assert rendered == (*GIT_LOG_BASE_ARGV, "--max-count=7", "HEAD~2")
    assert rendered[:-2] == GIT_LOG_BASE_ARGV
    assert rendered[-2].startswith(GIT_LOG_MAX_COUNT_TOKEN)


@pytest.mark.parametrize("count", [1, 25, 200])
def test_every_in_range_count_is_rendered_by_our_formatting(count: int) -> None:
    """The integer is rendered by ``str``; the caller never supplies the token."""
    assert render_git_log_argv(GIT_LOG_BASE_ARGV, count=count, revision="HEAD")[-2] == (
        f"--max-count={count}"
    )


@pytest.mark.parametrize("count", [0, 201, -1, True, "5", 1.5, None])
def test_an_out_of_range_count_is_refused(count: object) -> None:
    """Outside 1…200 the renderer refuses instead of formatting the value."""
    with pytest.raises(ExecutionError) as caught:
        render_git_log_argv(GIT_LOG_BASE_ARGV, count=cast(Any, count), revision="HEAD")

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "integer_out_of_range"


@pytest.mark.parametrize(
    "revision",
    ["", None, 3, "HEAD\n--all", "HEAD --all", "-n1", "--all", "HEAD:path", "a..b"],
)
def test_an_option_shaped_or_empty_revision_is_refused(revision: object) -> None:
    """Even though the validator already excludes them, the renderer re-checks."""
    with pytest.raises(ExecutionError) as caught:
        render_git_log_argv(GIT_LOG_BASE_ARGV, count=25, revision=cast(Any, revision))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason in {"revision_missing", "revision_invalid"}


@pytest.mark.parametrize(
    "base",
    [
        (*GIT_LOG_BASE_ARGV, "--reverse"),
        ("log",),
        tuple(item for item in GIT_LOG_BASE_ARGV if item != "log"),
        (*GIT_GLOBAL_ARGV, "status"),
    ],
)
def test_a_rewritten_base_is_refused_by_the_renderer(base: tuple[str, ...]) -> None:
    """A different subcommand cannot be expressed through the render path."""
    with pytest.raises(ExecutionError) as caught:
        render_git_log_argv(base, count=25, revision="HEAD")

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == "argv_template_mismatch"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def test_the_field_separator_survives_the_executor_post_processor() -> None:
    """The separator must outlive the control-character strip of v2 step 8.

    The bounded runner decodes child output and removes every C0/C1 control
    character except tab and newline *before* a tool runner sees it, so the
    plan's ``%x00`` field separator would never reach :func:`parse_git_log`.
    This test pins the reason for the tab and would catch a well-meaning
    "restore the plan's NUL" edit.
    """
    # The post-processor is private; importing it is how the test observes the
    # exact behaviour the format has to survive.
    from read_tools.executor import _sanitise_output

    assert _sanitise_output(b"a\x00b") == "ab", "NUL is stripped; it cannot separate fields"
    assert _sanitise_output(record(*GOLDEN_RECORDS[0]).encode()) == record(*GOLDEN_RECORDS[0])
    assert "%x09" in GIT_LOG_FORMAT
    assert GIT_LOG_RECORD_SEPARATOR == "\t"


def test_parse_returns_one_record_per_commit_in_output_order() -> None:
    """Each five-field line becomes exactly the five declared fields."""
    commits, errors = parse_git_log(GOLDEN_STDOUT)

    assert commits == GOLDEN_COMMITS
    assert errors == 0
    assert tuple(commits[0]) == GIT_LOG_COMMIT_FIELDS


def test_parse_drops_a_record_with_the_wrong_field_count_and_counts_it() -> None:
    """A malformed record is visible in ``meta.errors``, never guessed at."""
    stdout = "\n".join(
        [
            record(*GOLDEN_RECORDS[0]),
            record(*GOLDEN_RECORDS[1][:4]),
            record(*GOLDEN_RECORDS[2], "extra"),
            record(*GOLDEN_RECORDS[2]),
        ]
    )

    commits, errors = parse_git_log(stdout)

    assert commits == [GOLDEN_COMMITS[0], GOLDEN_COMMITS[2]]
    assert errors == 2


@pytest.mark.parametrize("stdout", ["", "\n", "\n\n"])
def test_parse_of_an_empty_document_yields_no_commit_and_no_error(stdout: str) -> None:
    """Empty output is an empty list, not a parse failure (None-One-Many)."""
    assert parse_git_log(stdout) == ([], 0)


def test_parse_keeps_a_carriage_return_inside_a_field() -> None:
    """The parser splits on ``\\n`` only, so ``\\r`` is data, not a separator."""
    commits, errors = parse_git_log(record("a" * 40, "n", "e", "d", "subject\rwith cr"))

    assert errors == 0
    assert commits[0]["subject"] == "subject\rwith cr"


def test_parse_keeps_an_empty_subject_as_an_empty_string() -> None:
    """An empty field is ``""``; only a wrong field count is an error."""
    commits, errors = parse_git_log(record("a" * 40, "n", "e", "d", ""))

    assert errors == 0
    assert commits == [{"sha": "a" * 40, "author": "n", "email": "e", "date": "d", "subject": ""}]


def test_parse_rejects_a_non_string_document() -> None:
    """The parser accepts decoded text only; bytes are a caller bug."""
    with pytest.raises(TypeError):
        parse_git_log(b"a\tb\tc\td\te\n")  # pyright: ignore[reportArgumentType]


def test_the_payload_matches_the_declared_returns_schema() -> None:
    """Both a full and an empty payload satisfy the published ``returns``."""
    validator = Draft202012Validator(GIT_LOG_RETURNS)
    payload = {
        "repo_path": "/tmp/repo",
        "revision": "HEAD",
        "count": len(GOLDEN_COMMITS),
        "commits": GOLDEN_COMMITS,
        "truncated": False,
    }

    assert list(validator.iter_errors(payload)) == []
    assert list(validator.iter_errors({**payload, "count": 0, "commits": []})) == []


# ---------------------------------------------------------------------------
# Runner: parsing and protocol
# ---------------------------------------------------------------------------


def test_the_runner_parses_the_delegate_stdout_and_preserves_counters(
    tmp_path: Path,
) -> None:
    """The child's raw stdout becomes the payload; counters survive unchanged."""
    repo = fake_repo(tmp_path / "repo")
    stdout = GOLDEN_STDOUT
    delegate = FakeRunner(
        HandlerResult(
            data={"stdout": stdout, "stderr": ""},
            exit_code=0,
            bytes_out=len(stdout.encode()),
            skipped=2,
            errors=1,
        )
    )
    context = make_context({"repo_path": str(repo), "revision": "HEAD", "count": 2})

    result = GitLogRunner(delegate).run(make_tool(), context)

    assert result.data == {
        "repo_path": str(repo),
        "revision": "HEAD",
        "count": 3,
        "commits": GOLDEN_COMMITS,
        "truncated": False,
    }
    assert result.exit_code == 0
    assert result.bytes_out == len(stdout.encode())
    assert result.skipped == 2
    assert result.errors == 1
    assert delegate.calls and delegate.calls[0][0].argv[-2:] == ("--max-count=2", "HEAD")


def test_the_runner_propagates_truncation_and_parse_errors(tmp_path: Path) -> None:
    """Truncation is reported, and a partial record is counted, not invented."""
    repo = fake_repo(tmp_path / "repo")
    stdout = record(*GOLDEN_RECORDS[0]) + "\n" + record("partial")
    delegate = FakeRunner(
        HandlerResult(data={"stdout": stdout, "stderr": ""}, truncated=True, exit_code=0)
    )

    result = GitLogRunner(delegate).run(make_tool(), make_context({"repo_path": str(repo)}))

    assert result.truncated is True
    assert result.data["truncated"] is True
    assert result.data["count"] == 1
    assert result.errors == 1


def test_the_runner_defaults_to_head_and_the_default_count(tmp_path: Path) -> None:
    """An omitted ``revision``/``count`` still renders both fixed appends."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    result = GitLogRunner(delegate).run(make_tool(), make_context({"repo_path": str(repo)}))

    assert result.data["revision"] == "HEAD"
    assert result.data["count"] == 0
    assert result.data["commits"] == []
    rendered = delegate.calls[0][0].argv
    assert rendered[-2:] == (f"--max-count={GIT_LOG_DEFAULT_COUNT}", "HEAD")


def test_a_raw_mapping_from_the_delegate_is_accepted(tmp_path: Path) -> None:
    """A delegate may return the bare ``{"stdout", "stderr"}`` mapping."""
    repo = fake_repo(tmp_path / "repo")

    result = GitLogRunner(FakeRunner({"stdout": GOLDEN_STDOUT, "stderr": ""})).run(
        make_tool(), make_context({"repo_path": str(repo)})
    )

    assert result.data["count"] == 3


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (HandlerResult(data=["stdout"]), "argv_result_not_mapping"),
        (HandlerResult(data={}), "argv_stdout_not_string"),
        (HandlerResult(data={"stdout": None}), "argv_stdout_not_string"),
        (HandlerResult(data={"stdout": b"bytes"}), "argv_stdout_not_string"),
    ],
)
def test_the_runner_refuses_a_delegate_that_breaks_the_result_protocol(
    tmp_path: Path,
    raw: object,
    reason: str,
) -> None:
    """A malformed runner result is a wiring error, not a parsed payload."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner(cast(Any, raw))

    with pytest.raises(ExecutionError) as caught:
        GitLogRunner(delegate).run(make_tool(), make_context({"repo_path": str(repo)}))

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason


def test_the_runner_rejects_a_delegate_without_a_run_method() -> None:
    """A misconfigured host fails at construction, not mid-call."""
    with pytest.raises(TypeError):
        GitLogRunner(object())  # pyright: ignore[reportArgumentType]


# ---------------------------------------------------------------------------
# Runner: argument re-checks and defence in depth
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ({"repo_path": 1}, "argument_not_string"),
        ({"count": 0}, "integer_out_of_range"),
        ({"count": 201}, "integer_out_of_range"),
        ({"count": True}, "integer_out_of_range"),
        ({"count": "5"}, "integer_out_of_range"),
        ({"revision": ""}, "revision_missing"),
        ({"revision": 3}, "revision_missing"),
        ({"revision": "--all"}, "revision_invalid"),
        ({"revision": "HEAD\n--all"}, "revision_invalid"),
    ],
)
def test_the_runner_re_checks_its_arguments_before_spawning(
    tmp_path: Path,
    arguments: dict[str, Any],
    reason: str,
) -> None:
    """A context mutated after validation cannot widen the two appends."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": "", "stderr": ""})
    supplied = {"repo_path": str(repo), **arguments}

    with pytest.raises(ExecutionError) as caught:
        GitLogRunner(delegate).run(make_tool(), make_context(supplied))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == reason
    assert delegate.calls == []


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"name": "git_diff"}, "git_log_tool_name_mismatch"),
        ({"exec_kind": "native"}, "git_log_not_argv"),
        ({"binary": "systemctl"}, "git_binary_mismatch"),
        ({"argv": (*GIT_LOG_BASE_ARGV, "--reverse")}, "git_argv_mismatch"),
        ({"argv": (*GIT_GLOBAL_ARGV, "status")}, "git_argv_mismatch"),
        ({"cwd_slot": None}, "git_cwd_slot_mismatch"),
        ({"cwd_slot": "path"}, "git_cwd_slot_mismatch"),
        ({"env": {}}, "git_env_mismatch"),
        ({"env": {**GIT_ENV, "GIT_PAGER": "less"}}, "git_env_mismatch"),
    ],
)
def test_the_runner_refuses_a_catalog_tool_mutated_after_load(
    tmp_path: Path,
    changes: dict[str, Any],
    reason: str,
) -> None:
    """A rewritten template is refused before anything is spawned (plan §6)."""
    repo = fake_repo(tmp_path / "repo")
    tool = replace(make_tool(), **changes)
    delegate = FakeRunner({"stdout": GOLDEN_STDOUT, "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        GitLogRunner(delegate).run(tool, make_context({"repo_path": str(repo)}))

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason
    assert delegate.calls == []


def test_require_git_log_tool_accepts_the_shipped_entry() -> None:
    """The re-check is not vacuous: the shipped tool passes it."""
    require_git_log_tool(make_tool())


@pytest.mark.parametrize("git_entry", ["dir", "file"])
def test_a_working_tree_needs_a_dot_git_entry(
    tmp_path: Path,
    git_entry: str,
) -> None:
    """A directory *or* a worktree ``.git`` file is accepted."""
    repo = tmp_path / "repo"
    repo.mkdir()
    if git_entry == "dir":
        (repo / ".git").mkdir()
    else:
        (repo / ".git").write_text("gitdir: /elsewhere\n", encoding="utf-8")
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    GitLogRunner(delegate).run(make_tool(), make_context({"repo_path": str(repo)}))

    assert len(delegate.calls) == 1


def test_a_directory_without_dot_git_is_not_a_repository(tmp_path: Path) -> None:
    """Upward discovery is prevented: no ``.git`` here means ``E_NOT_FOUND``."""
    repo = tmp_path / "repo"
    repo.mkdir()
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        GitLogRunner(delegate).run(make_tool(), make_context({"repo_path": str(repo)}))

    assert caught.value.code is ErrorCode.E_NOT_FOUND
    assert caught.value.reason == "not_a_repository"
    assert delegate.calls == []


# ---------------------------------------------------------------------------
# Runner: real spawn contract against the generated repository
# ---------------------------------------------------------------------------


def _child_git() -> str:
    """Return the git the plan's child PATH resolves, or skip the test."""
    git = shutil.which(GIT_BINARY, path=GIT_ENV["PATH"])
    if git is None:
        pytest.skip("git is not visible on the plan's child PATH")
    return git


def test_the_real_spawn_uses_the_repository_template_and_safe_popen_surface(
    git_repo: Path,
) -> None:
    """List argv, ``cwd`` = repo, template env, devnull stdin, ``shell=False``."""
    executable = _child_git()
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(popen=popen)
    context = make_context({"repo_path": str(git_repo)}, roots=(str(git_repo),))

    result = GitLogRunner(delegate).run(make_tool(), context)

    expected_argv = [*GIT_LOG_BASE_ARGV, f"--max-count={GIT_LOG_DEFAULT_COUNT}", "HEAD"]
    args, kwargs = popen.calls[0]
    assert args[0] == expected_argv
    assert isinstance(args[0], list)
    assert kwargs["executable"] == executable
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["cwd"] == str(git_repo)
    assert kwargs["env"] == dict(GIT_ENV)
    assert kwargs["start_new_session"] is True
    assert kwargs["close_fds"] is True

    assert result.truncated is False
    assert result.errors == 0
    assert result.exit_code == 0
    assert result.data["repo_path"] == str(git_repo)
    assert result.data["revision"] == "HEAD"
    assert result.data["count"] == 3
    commits = result.data["commits"]
    assert isinstance(commits, list)
    assert [commit["subject"] for commit in commits] == [
        "third commit",
        "second commit",
        "first commit",
    ]
    assert [commit["author"] for commit in commits] == ["read-tools"] * 3
    assert [commit["email"] for commit in commits] == ["read-tools@example.invalid"] * 3
    assert [commit["date"] for commit in commits] == [
        "2023-01-03T00:00:00+00:00",
        "2023-01-02T00:00:00+00:00",
        "2023-01-01T00:00:00+00:00",
    ]
    assert all(len(commit["sha"]) == 40 for commit in commits)


@pytest.mark.parametrize(("revision", "count", "expected"), [("HEAD~1", 1, ["second commit"])])
def test_the_real_spawn_honours_both_fixed_appends(
    git_repo: Path,
    revision: str,
    count: int,
    expected: list[str],
) -> None:
    """``--max-count`` and the positional revision reach git as arguments."""
    _child_git()
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(popen=popen)
    context = make_context(
        {"repo_path": str(git_repo), "revision": revision, "count": count},
        roots=(str(git_repo),),
    )

    result = GitLogRunner(delegate).run(make_tool(), context)

    assert popen.calls[0][0][0][-2:] == [f"--max-count={count}", revision]
    commits = result.data["commits"]
    assert isinstance(commits, list)
    assert [commit["subject"] for commit in commits] == expected
    assert result.data["count"] == len(expected)


def test_a_missing_binary_is_e_binary_missing_and_nothing_is_spawned(
    git_repo: Path,
) -> None:
    """Resolution happens before ``Popen``; a missing program is not ENOENT."""
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(popen=popen, which=lambda _binary, path=None: None)

    with pytest.raises(ExecutionError) as caught:
        GitLogRunner(delegate).run(
            make_tool(),
            make_context({"repo_path": str(git_repo)}, roots=(str(git_repo),)),
        )

    assert caught.value.code is ErrorCode.E_BINARY_MISSING
    assert popen.calls == []


# ---------------------------------------------------------------------------
# CLI routing
# ---------------------------------------------------------------------------


def test_the_cli_router_sends_git_log_to_the_git_runner(tmp_path: Path) -> None:
    """``CatalogCommandRunner`` parses a git log instead of returning raw stdout."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": GOLDEN_STDOUT, "stderr": ""})

    result = CatalogCommandRunner(delegate).run(make_tool(), make_context({"repo_path": str(repo)}))

    assert isinstance(result, HandlerResult)
    assert result.data["count"] == 3
    assert delegate.calls[0][0].argv[-2:] == (
        f"--max-count={GIT_LOG_DEFAULT_COUNT}",
        "HEAD",
    )


def test_the_cli_router_leaves_other_argv_tools_untouched(tmp_path: Path) -> None:
    """A tool the router does not know still goes to the bounded runner."""
    delegate = FakeRunner({"stdout": "raw", "stderr": ""})
    tool = CatalogTool(
        name="package_probe",
        category="system_state",
        description="router fall-through probe",
        parameters={"type": "object", "additionalProperties": True},
        exec_kind="argv",
        binary=sys.executable,
        argv=(sys.executable, "-c", "print()"),
        env={},
        cwd="/",
        stdin="devnull",
    )

    result = CatalogCommandRunner(delegate).run(tool, make_context({}))

    assert isinstance(result, Mapping)
    assert result["stdout"] == "raw"
    assert delegate.calls[0][0] is tool


# ---------------------------------------------------------------------------
# git_diff: catalog entry, environment and template (v1.1 plan §4.2)
# ---------------------------------------------------------------------------


def test_the_diff_entry_pins_the_plan_template_and_safe_spawn_options() -> None:
    """The entry is the §4.2 template: fixed binary, ``cwd_slot``, no slots."""
    execution = GIT_DIFF_TOOL["exec"]

    assert GIT_DIFF_TOOL["name"] == GIT_DIFF_TOOL_NAME == "git_diff"
    assert GIT_DIFF_TOOL["read_only"] is True
    assert GIT_DIFF_TOOL["category"] == "vcs"
    assert execution["kind"] == "argv"
    assert execution["binary"] == GIT_BINARY == "git"
    assert tuple(execution["argv"]) == GIT_DIFF_BASE_ARGV
    assert "slots" not in execution
    assert execution["cwd_slot"] == GIT_CWD_SLOT == "repo_path"
    assert "cwd" not in execution, "cwd and cwd_slot are mutually exclusive"
    assert execution["stdin"] == GIT_DIFF_STDIN == "devnull"
    assert GIT_DIFF_TOOL["limits"] == dict(GIT_DIFF_LIMITS)


def test_the_diff_template_is_exactly_the_plan_tokens_in_order() -> None:
    """The base template is byte-identical to plan §4.2, in order."""
    assert GIT_DIFF_BASE_ARGV == (
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-renames",
    )
    assert GIT_DIFF_BASE_ARGV[: len(GIT_GLOBAL_ARGV)] == GIT_GLOBAL_ARGV


def test_the_diff_template_has_no_slot_placeholder_and_no_write_verb() -> None:
    """No caller value is a slot, and no write verb is reachable through it."""
    write_verbs = {
        "add",
        "commit",
        "checkout",
        "switch",
        "restore",
        "reset",
        "clean",
        "fetch",
        "pull",
        "push",
        "merge",
        "rebase",
        "cherry-pick",
        "apply",
        "am",
        "gc",
        "prune",
        "repack",
        "update-index",
        "config",
        "status",
    }
    assert all("{" not in item and "}" not in item for item in GIT_DIFF_BASE_ARGV)
    assert write_verbs.isdisjoint(GIT_DIFF_BASE_ARGV)
    assert GIT_DIFF_BASE_ARGV.count("diff") == 1
    assert GIT_DIFF_PATH_TERMINATOR not in GIT_DIFF_BASE_ARGV, "the terminator is appended"


def test_the_diff_child_environment_is_the_git_plan_list() -> None:
    """The diff entry repeats §7.1 verbatim; the child env is not additive."""
    assert GIT_DIFF_TOOL["exec"]["env"] == dict(GIT_ENV)
    assert "GIT_EXTERNAL_DIFF" not in GIT_DIFF_TOOL["exec"]["env"]


def test_the_diff_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_diff_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_diff_loader_keeps_every_template_field_verbatim() -> None:
    """Loading performs no rewrite of argv, env, ``cwd_slot`` or limits."""
    tool = make_diff_catalog().tool(GIT_DIFF_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "argv"
    assert tool.binary == GIT_BINARY
    assert tool.argv == GIT_DIFF_BASE_ARGV
    assert tool.slots == {}
    assert tool.env == GIT_ENV
    assert tool.cwd is None
    assert tool.cwd_slot == GIT_CWD_SLOT
    assert tool.stdin == GIT_DIFF_STDIN
    assert tool.limits == GIT_DIFF_LIMITS


def test_the_diff_parameters_declare_the_plan_validators_and_defaults() -> None:
    """``repo_path``/``path`` are validated; ``staged`` is a plain boolean."""
    properties = GIT_DIFF_TOOL["parameters"]["properties"]

    assert GIT_DIFF_TOOL["parameters"]["required"] == ["repo_path"]
    assert properties["repo_path"]["x-validator"] == "sandboxed-path"
    assert properties["staged"]["type"] == "boolean"
    assert properties["staged"]["default"] is False is GIT_DIFF_DEFAULT_STAGED
    assert "x-validator" not in properties["staged"]
    assert properties["path"]["x-validator"] == "repo-relative-path"
    assert "default" not in properties["path"], "absence means the whole worktree"


def test_the_diff_returns_declare_a_nullable_path() -> None:
    """``path`` is ``null`` for the whole worktree, never an empty string."""
    assert GIT_DIFF_RETURNS["required"] == [
        "repo_path",
        "staged",
        "path",
        "text",
        "bytes",
        "lines",
        "truncated",
    ]
    assert GIT_DIFF_RETURNS["properties"]["path"]["type"] == ["string", "null"]

    validator = Draft202012Validator(GIT_DIFF_RETURNS)
    for path in (None, "src/app.py"):
        payload = {
            "repo_path": "/tmp/repo",
            "staged": False,
            "path": path,
            "text": "",
            "bytes": 0,
            "lines": 0,
            "truncated": False,
        }
        assert list(validator.iter_errors(payload)) == [], path


# ---------------------------------------------------------------------------
# git_diff: rendering the closed append set
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("staged", "path", "expected"),
    [
        (False, None, GIT_DIFF_BASE_ARGV),
        (True, None, (*GIT_DIFF_BASE_ARGV, GIT_DIFF_STAGED_TOKEN)),
        (False, "first.txt", (*GIT_DIFF_BASE_ARGV, GIT_DIFF_PATH_TERMINATOR, "first.txt")),
        (
            True,
            "a/b.txt",
            (*GIT_DIFF_BASE_ARGV, GIT_DIFF_STAGED_TOKEN, GIT_DIFF_PATH_TERMINATOR, "a/b.txt"),
        ),
        (False, "dot.name/file", (*GIT_DIFF_BASE_ARGV, GIT_DIFF_PATH_TERMINATOR, "dot.name/file")),
    ],
)
def test_the_rendered_diff_argv_is_the_closed_append_set(
    staged: bool,
    path: str | None,
    expected: tuple[str, ...],
) -> None:
    """Every combination renders exactly base plus the plan's closed set."""
    rendered = render_git_diff_argv(GIT_DIFF_BASE_ARGV, staged=staged, path=path)

    assert rendered == expected
    assert rendered[: len(GIT_DIFF_BASE_ARGV)] == GIT_DIFF_BASE_ARGV


def test_the_terminator_immediately_precedes_the_only_caller_value() -> None:
    """``--`` precedes the validated path, and the stage token precedes ``--``."""
    rendered = render_git_diff_argv(GIT_DIFF_BASE_ARGV, staged=True, path="a/b.txt")

    assert rendered[-2] == GIT_DIFF_PATH_TERMINATOR == "--"
    assert rendered[-1] == "a/b.txt"
    assert rendered[:-2] == (*GIT_DIFF_BASE_ARGV, GIT_DIFF_STAGED_TOKEN)


def test_the_whole_worktree_argv_is_byte_identical_to_the_template() -> None:
    """With no ``staged`` and no ``path`` the child sees the template itself."""
    rendered = render_git_diff_argv(GIT_DIFF_BASE_ARGV, staged=False, path=None)

    assert rendered == tuple(GIT_DIFF_TOOL["exec"]["argv"])


@pytest.mark.parametrize("staged", [0, 1, "false", "true", [], {}, 0.0])
def test_a_non_boolean_staged_is_refused(staged: object) -> None:
    """Only a real boolean can add the fixed stage token."""
    with pytest.raises(ExecutionError) as caught:
        render_git_diff_argv(GIT_DIFF_BASE_ARGV, staged=cast(Any, staged), path=None)

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "argument_not_boolean"


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/etc/passwd",
        "../x",
        "a/../b",
        "a//b",
        "./a",
        "a/./b",
        "a*b",
        "a?b",
        "a[b]",
        "a\nb",
        "a b",
        "-x",
        "a/-b",
        "a\\b",
        "~x",
        "x" * 4097,
    ],
)
def test_an_invalid_repo_relative_path_is_refused(path: str) -> None:
    """Absolute, parent, glob, control, whitespace and dash forms never render."""
    with pytest.raises(ExecutionError) as caught:
        render_git_diff_argv(GIT_DIFF_BASE_ARGV, staged=False, path=path)

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason in {"path_missing", "path_invalid"}


@pytest.mark.parametrize("path", [3, b"a", ["a"], {"a": 1}])
def test_a_non_string_path_is_refused_as_missing(path: object) -> None:
    """Only ``None`` means absence; another type is a caller bug."""
    with pytest.raises(ExecutionError) as caught:
        render_git_diff_argv(GIT_DIFF_BASE_ARGV, staged=False, path=cast(Any, path))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "path_missing"


@pytest.mark.parametrize(
    "base",
    [
        (*GIT_DIFF_BASE_ARGV, "--stat"),
        ("diff",),
        tuple(item for item in GIT_DIFF_BASE_ARGV if item != "diff"),
        (*GIT_GLOBAL_ARGV, "log"),
        (*GIT_DIFF_BASE_ARGV, "--output=/tmp/leak.patch"),
    ],
)
def test_a_rewritten_diff_base_is_refused_by_the_renderer(base: tuple[str, ...]) -> None:
    """A different subcommand or an output-sink flag is not expressible."""
    with pytest.raises(ExecutionError) as caught:
        render_git_diff_argv(base, staged=False, path=None)

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == "argv_template_mismatch"


# ---------------------------------------------------------------------------
# git_diff: runner
# ---------------------------------------------------------------------------


def test_the_diff_runner_returns_the_declared_payload(tmp_path: Path) -> None:
    """The child's raw stdout becomes ``text``/``bytes``/``lines`` verbatim."""
    repo = fake_repo(tmp_path / "repo")
    stdout = "diff --git a/x b/x\n--- a/x\n+++ b/x\n"
    delegate = FakeRunner(
        HandlerResult(
            data={"stdout": stdout, "stderr": ""},
            exit_code=0,
            bytes_out=len(stdout.encode()),
            skipped=1,
        )
    )
    context = make_context(
        {"repo_path": str(repo), "path": "x"},
        tool=GIT_DIFF_TOOL_NAME,
    )

    result = GitDiffRunner(delegate).run(make_diff_tool(), context)

    assert result.data == {
        "repo_path": str(repo),
        "staged": False,
        "path": "x",
        "text": stdout,
        "bytes": len(stdout.encode()),
        "lines": 3,
        "truncated": False,
    }
    assert result.exit_code == 0
    assert result.bytes_out == len(stdout.encode())
    assert result.skipped == 1
    assert delegate.calls[0][0].argv == (*GIT_DIFF_BASE_ARGV, "--", "x")


def test_an_absent_path_is_reported_as_null_and_the_stage_flag_as_false(
    tmp_path: Path,
) -> None:
    """Absence is ``null``/``false``, and the argv stays the bare template."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    result = GitDiffRunner(delegate).run(
        make_diff_tool(),
        make_context({"repo_path": str(repo)}, tool=GIT_DIFF_TOOL_NAME),
    )

    assert result.data["path"] is None
    assert result.data["staged"] is False
    assert result.data["text"] == ""
    assert result.data["bytes"] == 0
    assert result.data["lines"] == 0
    assert delegate.calls[0][0].argv == GIT_DIFF_BASE_ARGV


def test_the_diff_runner_propagates_truncation(tmp_path: Path) -> None:
    """Truncation is reported both as a counter and in the payload."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner(
        HandlerResult(data={"stdout": "diff --git\n", "stderr": ""}, truncated=True)
    )

    result = GitDiffRunner(delegate).run(
        make_diff_tool(),
        make_context({"repo_path": str(repo), "staged": True}, tool=GIT_DIFF_TOOL_NAME),
    )

    assert result.truncated is True
    assert result.data["truncated"] is True
    assert result.data["staged"] is True
    assert delegate.calls[0][0].argv == (*GIT_DIFF_BASE_ARGV, GIT_DIFF_STAGED_TOKEN)


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ({"repo_path": 1}, "argument_not_string"),
        ({"repo_path": ""}, "argument_not_string"),
        ({"staged": "yes"}, "argument_not_boolean"),
        ({"staged": 1}, "argument_not_boolean"),
        ({"path": "/etc/passwd"}, "path_invalid"),
        ({"path": "../escape"}, "path_invalid"),
        ({"path": 3}, "path_missing"),
    ],
)
def test_the_diff_runner_re_checks_its_arguments_before_spawning(
    tmp_path: Path,
    arguments: dict[str, Any],
    reason: str,
) -> None:
    """A context mutated after validation cannot widen the append set."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": "", "stderr": ""})
    supplied = {"repo_path": str(repo), **arguments}

    with pytest.raises(ExecutionError) as caught:
        GitDiffRunner(delegate).run(
            make_diff_tool(),
            make_context(supplied, tool=GIT_DIFF_TOOL_NAME),
        )

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == reason
    assert delegate.calls == []


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"name": "git_log"}, "git_diff_tool_name_mismatch"),
        ({"exec_kind": "native"}, "git_diff_not_argv"),
        ({"binary": "systemctl"}, "git_binary_mismatch"),
        ({"argv": (*GIT_DIFF_BASE_ARGV, "--stat")}, "git_argv_mismatch"),
        ({"argv": (*GIT_GLOBAL_ARGV, "log")}, "git_argv_mismatch"),
        ({"cwd_slot": None}, "git_cwd_slot_mismatch"),
        ({"cwd_slot": "path"}, "git_cwd_slot_mismatch"),
        ({"env": {}}, "git_env_mismatch"),
        ({"env": {**GIT_ENV, "GIT_PAGER": "less"}}, "git_env_mismatch"),
    ],
)
def test_the_diff_runner_refuses_a_catalog_tool_mutated_after_load(
    tmp_path: Path,
    changes: dict[str, Any],
    reason: str,
) -> None:
    """A rewritten template is refused before anything is spawned (plan §6)."""
    repo = fake_repo(tmp_path / "repo")
    tool = replace(make_diff_tool(), **changes)
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        GitDiffRunner(delegate).run(
            tool,
            make_context({"repo_path": str(repo)}, tool=GIT_DIFF_TOOL_NAME),
        )

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason
    assert delegate.calls == []


def test_require_git_diff_tool_accepts_the_shipped_entry() -> None:
    """The re-check is not vacuous: the shipped tool passes it."""
    require_git_diff_tool(make_diff_tool())


def test_a_directory_without_dot_git_is_not_a_repository_for_diff(tmp_path: Path) -> None:
    """Upward discovery is prevented: no ``.git`` here means ``E_NOT_FOUND``."""
    repo = tmp_path / "repo"
    repo.mkdir()
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        GitDiffRunner(delegate).run(
            make_diff_tool(),
            make_context({"repo_path": str(repo)}, tool=GIT_DIFF_TOOL_NAME),
        )

    assert caught.value.code is ErrorCode.E_NOT_FOUND
    assert caught.value.reason == "not_a_repository"
    assert delegate.calls == []


# ---------------------------------------------------------------------------
# git_diff: real spawn contract against a private copy of the fixture repo
# ---------------------------------------------------------------------------


def _stage(repo: Path, *paths: str) -> None:
    """Stage ``paths`` in the test's private copy with the plan's environment."""
    git = _child_git()
    completed = subprocess.run(
        [git, "add", "--", *paths],
        cwd=str(repo),
        env=dict(GIT_ENV),
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def test_the_diff_real_spawn_uses_the_template_and_safe_popen_surface(
    fresh_git_repo: Path,
) -> None:
    """List argv, ``cwd`` = repo, template env, devnull stdin, ``shell=False``."""
    executable = _child_git()
    (fresh_git_repo / "first.txt").write_text("alpha beta gamma\n", encoding="utf-8")
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(popen=popen)
    context = make_context(
        {"repo_path": str(fresh_git_repo), "path": "first.txt"},
        roots=(str(fresh_git_repo),),
        tool=GIT_DIFF_TOOL_NAME,
    )

    result = GitDiffRunner(delegate).run(make_diff_tool(), context)

    args, kwargs = popen.calls[0]
    assert args[0] == [*GIT_DIFF_BASE_ARGV, "--", "first.txt"]
    assert isinstance(args[0], list)
    assert kwargs["executable"] == executable
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["cwd"] == str(fresh_git_repo)
    assert kwargs["env"] == dict(GIT_ENV)
    assert kwargs["start_new_session"] is True
    assert kwargs["close_fds"] is True

    text = cast(str, result.data["text"])
    assert result.exit_code == 0
    assert result.truncated is False
    assert result.data["path"] == "first.txt"
    assert result.data["staged"] is False
    assert text.startswith("diff --git a/first.txt b/first.txt")
    assert "-alpha beta" in text
    assert "+alpha beta gamma" in text
    assert "second.txt" not in text, "the path after -- restricts the diff"
    assert result.data["bytes"] == len(text.encode("utf-8"))
    assert result.data["lines"] == len(text.splitlines())


def test_the_diff_real_spawn_covers_the_staged_and_unstaged_matrix(
    fresh_git_repo: Path,
) -> None:
    """After staging, one argv sees the change and the other sees nothing."""
    (fresh_git_repo / "first.txt").write_text("alpha beta gamma\n", encoding="utf-8")
    _stage(fresh_git_repo, "first.txt")
    delegate = BoundedCommandRunner()

    staged = GitDiffRunner(delegate).run(
        make_diff_tool(),
        make_context(
            {"repo_path": str(fresh_git_repo), "staged": True},
            roots=(str(fresh_git_repo),),
            tool=GIT_DIFF_TOOL_NAME,
        ),
    )
    unstaged = GitDiffRunner(delegate).run(
        make_diff_tool(),
        make_context(
            {"repo_path": str(fresh_git_repo)},
            roots=(str(fresh_git_repo),),
            tool=GIT_DIFF_TOOL_NAME,
        ),
    )

    staged_text = cast(str, staged.data["text"])
    assert staged.data["staged"] is True
    assert staged_text.startswith("diff --git a/first.txt b/first.txt")
    assert "+alpha beta gamma" in staged_text
    assert "second.txt" not in staged_text

    assert unstaged.data["staged"] is False
    assert unstaged.data["text"] == "", "the worktree matches the index"
    assert unstaged.data["lines"] == 0
    assert unstaged.data["bytes"] == 0


def test_the_diff_real_spawn_never_refreshes_the_index(fresh_git_repo: Path) -> None:
    """On a stat-fresh index, the diff variants never write ``.git/index``.

    ``git_status`` is excluded from the family precisely because status-like
    operations refresh ``.git/index``. This test is the same proof for
    ``git_diff`` on the state ``git add``/``git commit`` leave behind: the index
    metadata (mtime, size, inode) is identical before and after both the staged
    and the unstaged variant. The fixture is *built*, not copied, because a
    copied repository carries stat-stale entries and git does refresh (write)
    the index in that case — a residual risk the module docstring records; this
    assertion deliberately measures a stat-fresh repository.
    """
    (fresh_git_repo / "first.txt").write_text("alpha beta gamma\n", encoding="utf-8")
    index = fresh_git_repo / ".git" / "index"
    before_stat = os.lstat(index)
    before = (before_stat.st_mtime_ns, before_stat.st_size, before_stat.st_ino)
    delegate = BoundedCommandRunner()

    for arguments in (
        {"repo_path": str(fresh_git_repo)},
        {"repo_path": str(fresh_git_repo), "staged": True},
    ):
        GitDiffRunner(delegate).run(
            make_diff_tool(),
            make_context(arguments, roots=(str(fresh_git_repo),), tool=GIT_DIFF_TOOL_NAME),
        )

    after_stat = os.lstat(index)
    assert (after_stat.st_mtime_ns, after_stat.st_size, after_stat.st_ino) == before


def test_a_missing_binary_is_e_binary_missing_and_nothing_is_spawned_for_diff(
    fresh_git_repo: Path,
) -> None:
    """Resolution happens before ``Popen``; a missing program is not ENOENT."""
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(popen=popen, which=lambda _binary, path=None: None)

    with pytest.raises(ExecutionError) as caught:
        GitDiffRunner(delegate).run(
            make_diff_tool(),
            make_context({"repo_path": str(fresh_git_repo)}, roots=(str(fresh_git_repo),)),
        )

    assert caught.value.code is ErrorCode.E_BINARY_MISSING
    assert popen.calls == []


# ---------------------------------------------------------------------------
# CLI routing: git_diff
# ---------------------------------------------------------------------------


def test_the_cli_router_sends_git_diff_to_the_git_runner(tmp_path: Path) -> None:
    """``CatalogCommandRunner`` parses a diff instead of returning raw stdout."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": "diff --git\n", "stderr": ""})

    result = CatalogCommandRunner(delegate).run(
        make_diff_tool(),
        make_context({"repo_path": str(repo)}, tool=GIT_DIFF_TOOL_NAME),
    )

    assert isinstance(result, HandlerResult)
    assert result.data["text"] == "diff --git\n"
    assert delegate.calls[0][0].argv == GIT_DIFF_BASE_ARGV


def test_the_router_keeps_the_log_and_diff_runners_apart(tmp_path: Path) -> None:
    """The exact tool name selects the parser; the two never borrow each other."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": GOLDEN_STDOUT, "stderr": ""})
    router = CatalogCommandRunner(delegate)

    log_result = router.run(
        make_tool(),
        make_context({"repo_path": str(repo)}, tool=GIT_LOG_TOOL_NAME),
    )
    diff_result = router.run(
        make_diff_tool(),
        make_context({"repo_path": str(repo)}, tool=GIT_DIFF_TOOL_NAME),
    )

    assert isinstance(log_result, HandlerResult)
    assert isinstance(diff_result, HandlerResult)
    assert log_result.data["count"] == 3
    assert diff_result.data["text"] == GOLDEN_STDOUT
    assert log_result.data["commits"] != diff_result.data["text"]


# ---------------------------------------------------------------------------
# git_show: catalog entry, environment and template (v1.1 plan §4.3)
# ---------------------------------------------------------------------------


def test_the_show_entry_pins_the_plan_template_and_safe_spawn_options() -> None:
    """The entry is the §4.3 template: fixed binary, ``cwd_slot``, no slots."""
    execution = GIT_SHOW_TOOL["exec"]

    assert GIT_SHOW_TOOL["name"] == GIT_SHOW_TOOL_NAME == "git_show"
    assert GIT_SHOW_TOOL["read_only"] is True
    assert GIT_SHOW_TOOL["category"] == "vcs"
    assert execution["kind"] == "argv"
    assert execution["binary"] == GIT_BINARY == "git"
    assert tuple(execution["argv"]) == GIT_SHOW_BASE_ARGV
    assert "slots" not in execution
    assert execution["cwd_slot"] == GIT_CWD_SLOT == "repo_path"
    assert "cwd" not in execution, "cwd and cwd_slot are mutually exclusive"
    assert execution["stdin"] == GIT_SHOW_STDIN == "devnull"
    assert GIT_SHOW_TOOL["limits"] == dict(GIT_SHOW_LIMITS)


def test_the_show_template_is_exactly_the_plan_tokens_in_order() -> None:
    """The base template is byte-identical to plan §4.3, in order."""
    assert GIT_SHOW_BASE_ARGV == (
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "show",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-notes",
        "--no-renames",
    )
    assert GIT_SHOW_BASE_ARGV[: len(GIT_GLOBAL_ARGV)] == GIT_GLOBAL_ARGV


def test_the_show_template_has_no_slot_placeholder_and_no_write_verb() -> None:
    """No caller value is a slot, and no write verb is reachable through it."""
    write_verbs = {
        "add",
        "commit",
        "checkout",
        "switch",
        "restore",
        "reset",
        "clean",
        "fetch",
        "pull",
        "push",
        "merge",
        "rebase",
        "cherry-pick",
        "apply",
        "am",
        "gc",
        "prune",
        "repack",
        "update-index",
        "config",
        "status",
    }
    assert all("{" not in item and "}" not in item for item in GIT_SHOW_BASE_ARGV)
    assert write_verbs.isdisjoint(GIT_SHOW_BASE_ARGV)
    assert GIT_SHOW_BASE_ARGV.count("show") == 1
    assert "--" not in GIT_SHOW_BASE_ARGV, "the revision is the only positional element"


def test_the_show_child_environment_is_the_git_plan_list() -> None:
    """The show entry repeats §7.1 verbatim; the child env is not additive."""
    assert GIT_SHOW_TOOL["exec"]["env"] == dict(GIT_ENV)


def test_the_show_entry_is_schema_valid_and_linter_clean() -> None:
    """The catalog can carry this entry unchanged (plan §5.6, §5.7)."""
    document = make_show_document()
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator(schema).validate(document)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_the_show_loader_keeps_every_template_field_verbatim() -> None:
    """Loading performs no rewrite of argv, env, ``cwd_slot`` or limits."""
    tool = make_show_catalog().tool(GIT_SHOW_TOOL_NAME)

    assert tool is not None
    assert tool.exec_kind == "argv"
    assert tool.binary == GIT_BINARY
    assert tool.argv == GIT_SHOW_BASE_ARGV
    assert tool.slots == {}
    assert tool.env == GIT_ENV
    assert tool.cwd is None
    assert tool.cwd_slot == GIT_CWD_SLOT
    assert tool.stdin == GIT_SHOW_STDIN
    assert tool.limits == GIT_SHOW_LIMITS


def test_the_show_parameters_require_a_validated_revision() -> None:
    """``revision`` is required and has no default; ``repo_path`` is validated."""
    parameters = GIT_SHOW_TOOL["parameters"]
    properties = parameters["properties"]

    assert parameters["required"] == ["repo_path", "revision"]
    assert properties["repo_path"]["x-validator"] == "sandboxed-path"
    assert properties["revision"]["x-validator"] == "git-revision"
    assert "default" not in properties["revision"], "show needs an explicit revision"


def test_the_show_returns_schema_accepts_a_full_payload() -> None:
    """The declared returns describe text/bytes/lines and nothing else."""
    assert GIT_SHOW_RETURNS["required"] == [
        "repo_path",
        "revision",
        "text",
        "bytes",
        "lines",
        "truncated",
    ]
    validator = Draft202012Validator(GIT_SHOW_RETURNS)
    payload = {
        "repo_path": "/tmp/repo",
        "revision": "HEAD",
        "text": "commit abc\n",
        "bytes": 11,
        "lines": 1,
        "truncated": False,
    }
    assert list(validator.iter_errors(payload)) == []


# ---------------------------------------------------------------------------
# git_show: rendering the single positional revision
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "revision",
    ["HEAD", "HEAD~2", "HEAD^2", "@", "main", "v1.0.0", "abc1234", "feature/x-1"],
)
def test_the_rendered_show_argv_is_the_base_plus_one_positional(revision: str) -> None:
    """Valid revision forms are appended as exactly one positional element."""
    rendered = render_git_show_argv(GIT_SHOW_BASE_ARGV, revision=revision)

    assert rendered == (*GIT_SHOW_BASE_ARGV, revision)
    assert rendered[: len(GIT_SHOW_BASE_ARGV)] == GIT_SHOW_BASE_ARGV
    assert rendered == (*GIT_SHOW_TOOL["exec"]["argv"], revision)


@pytest.mark.parametrize(
    "revision",
    ["", None, 3, "-n1", "--all", "--output=/tmp/leak", "HEAD\n--all", "HEAD --all"],
)
def test_an_option_shaped_or_missing_show_revision_is_refused(
    revision: object,
) -> None:
    """A leading ``-`` never reaches the child, even as defence in depth."""
    with pytest.raises(ExecutionError) as caught:
        render_git_show_argv(GIT_SHOW_BASE_ARGV, revision=cast(Any, revision))

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason in {"revision_missing", "revision_invalid"}


@pytest.mark.parametrize(
    "base",
    [
        (*GIT_SHOW_BASE_ARGV, "--stat"),
        ("show",),
        tuple(item for item in GIT_SHOW_BASE_ARGV if item != "show"),
        (*GIT_GLOBAL_ARGV, "log"),
        (*GIT_SHOW_BASE_ARGV, "--notes"),
    ],
)
def test_a_rewritten_show_base_is_refused_by_the_renderer(base: tuple[str, ...]) -> None:
    """A different subcommand cannot be expressed through the render path."""
    with pytest.raises(ExecutionError) as caught:
        render_git_show_argv(base, revision="HEAD")

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == "argv_template_mismatch"


# ---------------------------------------------------------------------------
# git_show: runner
# ---------------------------------------------------------------------------


def test_the_show_runner_returns_the_declared_payload(tmp_path: Path) -> None:
    """The child's raw stdout becomes ``text``/``bytes``/``lines`` verbatim."""
    repo = fake_repo(tmp_path / "repo")
    stdout = "commit abc\n\n    subject\n"
    delegate = FakeRunner(
        HandlerResult(
            data={"stdout": stdout, "stderr": ""},
            exit_code=0,
            bytes_out=len(stdout.encode()),
            skipped=2,
        )
    )

    result = GitShowRunner(delegate).run(
        make_show_tool(),
        make_context(
            {"repo_path": str(repo), "revision": "HEAD~1"},
            tool=GIT_SHOW_TOOL_NAME,
        ),
    )

    assert result.data == {
        "repo_path": str(repo),
        "revision": "HEAD~1",
        "text": stdout,
        "bytes": len(stdout.encode()),
        "lines": 3,
        "truncated": False,
    }
    assert result.exit_code == 0
    assert result.skipped == 2
    assert delegate.calls[0][0].argv == (*GIT_SHOW_BASE_ARGV, "HEAD~1")


def test_the_show_runner_requires_a_revision_before_spawning(tmp_path: Path) -> None:
    """``revision`` has no default: an absent one is a caller error."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        GitShowRunner(delegate).run(
            make_show_tool(),
            make_context({"repo_path": str(repo)}, tool=GIT_SHOW_TOOL_NAME),
        )

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == "revision_missing"
    assert delegate.calls == []


def test_the_show_runner_propagates_truncation(tmp_path: Path) -> None:
    """Truncation is reported both as a counter and in the payload."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner(
        HandlerResult(data={"stdout": "commit abc\n", "stderr": ""}, truncated=True)
    )

    result = GitShowRunner(delegate).run(
        make_show_tool(),
        make_context({"repo_path": str(repo), "revision": "HEAD"}, tool=GIT_SHOW_TOOL_NAME),
    )

    assert result.truncated is True
    assert result.data["truncated"] is True


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        ({"repo_path": 1}, "argument_not_string"),
        ({"revision": ""}, "revision_missing"),
        ({"revision": 3}, "revision_missing"),
        ({"revision": "--all"}, "revision_invalid"),
        ({"revision": "HEAD:path"}, "revision_invalid"),
    ],
)
def test_the_show_runner_re_checks_its_arguments_before_spawning(
    tmp_path: Path,
    arguments: dict[str, Any],
    reason: str,
) -> None:
    """A context mutated after validation cannot widen the single append."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": "", "stderr": ""})
    supplied = {"repo_path": str(repo), "revision": "HEAD", **arguments}

    with pytest.raises(ExecutionError) as caught:
        GitShowRunner(delegate).run(
            make_show_tool(),
            make_context(supplied, tool=GIT_SHOW_TOOL_NAME),
        )

    assert caught.value.code is ErrorCode.E_INVALID_ARGUMENT
    assert caught.value.reason == reason
    assert delegate.calls == []


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"name": "git_diff"}, "git_show_tool_name_mismatch"),
        ({"exec_kind": "native"}, "git_show_not_argv"),
        ({"binary": "systemctl"}, "git_binary_mismatch"),
        ({"argv": (*GIT_SHOW_BASE_ARGV, "--stat")}, "git_argv_mismatch"),
        ({"argv": (*GIT_GLOBAL_ARGV, "log")}, "git_argv_mismatch"),
        ({"cwd_slot": None}, "git_cwd_slot_mismatch"),
        ({"env": {}}, "git_env_mismatch"),
    ],
)
def test_the_show_runner_refuses_a_catalog_tool_mutated_after_load(
    tmp_path: Path,
    changes: dict[str, Any],
    reason: str,
) -> None:
    """A rewritten template is refused before anything is spawned (plan §6)."""
    repo = fake_repo(tmp_path / "repo")
    tool = replace(make_show_tool(), **changes)
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        GitShowRunner(delegate).run(
            tool,
            make_context({"repo_path": str(repo), "revision": "HEAD"}, tool=GIT_SHOW_TOOL_NAME),
        )

    assert caught.value.code is ErrorCode.E_INTERNAL
    assert caught.value.reason == reason
    assert delegate.calls == []


def test_require_git_show_tool_accepts_the_shipped_entry() -> None:
    """The re-check is not vacuous: the shipped tool passes it."""
    require_git_show_tool(make_show_tool())


def test_a_directory_without_dot_git_is_not_a_repository_for_show(tmp_path: Path) -> None:
    """Upward discovery is prevented: no ``.git`` here means ``E_NOT_FOUND``."""
    repo = tmp_path / "repo"
    repo.mkdir()
    delegate = FakeRunner({"stdout": "", "stderr": ""})

    with pytest.raises(ExecutionError) as caught:
        GitShowRunner(delegate).run(
            make_show_tool(),
            make_context({"repo_path": str(repo), "revision": "HEAD"}, tool=GIT_SHOW_TOOL_NAME),
        )

    assert caught.value.code is ErrorCode.E_NOT_FOUND
    assert caught.value.reason == "not_a_repository"
    assert delegate.calls == []


# ---------------------------------------------------------------------------
# git_show: real spawn contract against a private copy of the fixture repo
# ---------------------------------------------------------------------------


def _rev_parse(repo: Path, *arguments: str) -> str:
    """Return a git revision name resolved inside the test's repository."""
    completed = subprocess.run(
        [_child_git(), "rev-parse", *arguments],
        cwd=str(repo),
        env=dict(GIT_ENV),
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    return completed.stdout.strip()


def test_the_show_real_spawn_uses_the_template_and_safe_popen_surface(
    fresh_git_repo: Path,
) -> None:
    """List argv, ``cwd`` = repo, template env, devnull stdin, ``shell=False``."""
    executable = _child_git()
    popen = RecordingPopen()
    delegate = BoundedCommandRunner(popen=popen)
    context = make_context(
        {"repo_path": str(fresh_git_repo), "revision": "HEAD"},
        roots=(str(fresh_git_repo),),
        tool=GIT_SHOW_TOOL_NAME,
    )

    result = GitShowRunner(delegate).run(make_show_tool(), context)

    args, kwargs = popen.calls[0]
    assert args[0] == [*GIT_SHOW_BASE_ARGV, "HEAD"]
    assert isinstance(args[0], list)
    assert kwargs["executable"] == executable
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["cwd"] == str(fresh_git_repo)
    assert kwargs["env"] == dict(GIT_ENV)
    assert kwargs["start_new_session"] is True
    assert kwargs["close_fds"] is True

    text = cast(str, result.data["text"])
    assert result.exit_code == 0
    assert result.data["revision"] == "HEAD"
    assert text.startswith("commit ")
    assert "third commit" in text
    assert result.data["bytes"] == len(text.encode("utf-8"))
    assert result.data["lines"] == len(text.splitlines())


@pytest.mark.parametrize("form", ["HEAD~2", "tag", "sha"])
def test_the_show_real_spawn_accepts_every_revision_form(
    fresh_git_repo: Path,
    form: str,
) -> None:
    """A relative revision, a tag and a hex object name all resolve."""
    if form == "tag":
        completed = subprocess.run(
            [_child_git(), "tag", "v1"],
            cwd=str(fresh_git_repo),
            env=dict(GIT_ENV),
            capture_output=True,
            text=True,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        revision, subject = "v1", "third commit"
    elif form == "sha":
        revision, subject = _rev_parse(fresh_git_repo, "HEAD"), "third commit"
    else:
        revision, subject = "HEAD~2", "first commit"

    result = GitShowRunner(BoundedCommandRunner()).run(
        make_show_tool(),
        make_context(
            {"repo_path": str(fresh_git_repo), "revision": revision},
            roots=(str(fresh_git_repo),),
            tool=GIT_SHOW_TOOL_NAME,
        ),
    )

    text = cast(str, result.data["text"])
    assert result.data["revision"] == revision
    assert subject in text
    assert result.data["lines"] == len(text.splitlines())


def test_a_missing_object_is_e_upstream_failed(fresh_git_repo: Path) -> None:
    """An unknown revision exits non-zero, which the bounded runner maps."""
    with pytest.raises(ExecutionError) as caught:
        GitShowRunner(BoundedCommandRunner()).run(
            make_show_tool(),
            make_context(
                {"repo_path": str(fresh_git_repo), "revision": "doesnotexist"},
                roots=(str(fresh_git_repo),),
                tool=GIT_SHOW_TOOL_NAME,
            ),
        )

    assert caught.value.code is ErrorCode.E_UPSTREAM_FAILED
    details = caught.value.details
    assert details is not None
    assert details.get("exit_code") not in (0, None)


def test_the_show_real_spawn_never_writes_the_index(fresh_git_repo: Path) -> None:
    """``git show`` reads objects only; the index metadata is untouched."""
    index = fresh_git_repo / ".git" / "index"
    before_stat = os.lstat(index)
    before = (before_stat.st_mtime_ns, before_stat.st_size, before_stat.st_ino)

    GitShowRunner(BoundedCommandRunner()).run(
        make_show_tool(),
        make_context(
            {"repo_path": str(fresh_git_repo), "revision": "HEAD"},
            roots=(str(fresh_git_repo),),
            tool=GIT_SHOW_TOOL_NAME,
        ),
    )

    after_stat = os.lstat(index)
    assert (after_stat.st_mtime_ns, after_stat.st_size, after_stat.st_ino) == before


# ---------------------------------------------------------------------------
# CLI routing: git_show
# ---------------------------------------------------------------------------


def test_the_cli_router_sends_git_show_to_the_git_runner(tmp_path: Path) -> None:
    """``CatalogCommandRunner`` wraps a show instead of returning raw stdout."""
    repo = fake_repo(tmp_path / "repo")
    delegate = FakeRunner({"stdout": "commit abc\n", "stderr": ""})

    result = CatalogCommandRunner(delegate).run(
        make_show_tool(),
        make_context(
            {"repo_path": str(repo), "revision": "HEAD"},
            tool=GIT_SHOW_TOOL_NAME,
        ),
    )

    assert isinstance(result, HandlerResult)
    assert result.data["text"] == "commit abc\n"
    assert delegate.calls[0][0].argv == (*GIT_SHOW_BASE_ARGV, "HEAD")
