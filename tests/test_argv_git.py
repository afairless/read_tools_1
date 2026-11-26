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
    GitLogRunner,
    parse_git_log,
    render_git_log_argv,
    require_git_log_tool,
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


def make_context(
    arguments: Mapping[str, Any],
    *,
    roots: tuple[str, ...] | None = None,
) -> DispatchContext:
    """Build the validated context the executor would hand to the runner."""
    return DispatchContext(
        tool=GIT_LOG_TOOL_NAME,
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
