"""argv-backed git inspection: ``git_log``, ``git_diff`` and ``git_show``
(v1.1 plan sections 4.1-4.3, 6 and 7.1).

Git is safe to *read* with, but a repository can be made to run programs through
configuration (``pager``, ``diff.external``, ``diff.<driver>.textconv``,
``core.fsmonitor``, ``include.path`` chains, credential helpers). Every one of
those doors is closed by a fixed argv token or a fixed environment value, not by
trust (v1.1 plan §7.1):

* ``--no-pager`` and ``GIT_PAGER=cat`` keep a pager from being executed;
* ``-c core.fsmonitor=false`` disables the fsmonitor hook;
* ``GIT_CONFIG_GLOBAL=/dev/null``, ``GIT_CONFIG_NOSYSTEM=1`` and
  ``GIT_ATTR_NOSYSTEM=1`` remove global/system configuration and attributes;
* ``--no-optional-locks`` and ``GIT_OPTIONAL_LOCKS=0`` stop git from refreshing
  the index (a write) behind our back;
* ``GIT_TERMINAL_PROMPT=0`` and ``stdin=devnull`` make a credential prompt
  impossible, and ``HOME`` is deliberately absent so no user configuration is
  consulted;
* ``--no-color`` and ``TERM=dumb`` with ``LC_ALL=C`` keep the output
  deterministic.

The child environment is **exactly** :data:`GIT_ENV` (plan §3.4/D15: an argv
tool's ``exec.env`` *is* the child environment, there is no policy-level
``child_env`` merge), so the list is exhaustive and is repeated verbatim in the
catalog entry.

Two properties make the template *closed* rather than merely read-only:

* **No caller value is an argv slot.** ``exec.cwd_slot`` takes the repository
  from the validated ``repo_path`` parameter, so no caller string is ever
  parsed as an option (v1.1 plan §3.1, D5). The old ``-C {repo_path}`` shape
  would have needed an exemption from the ``--`` terminator rule.
* **The appended argv is fixed-shape.** :func:`render_git_log_argv` appends
  only a module-level token with *our* rendering of a validated integer
  (``--max-count=<n>``) plus one already-validated revision as a single
  positional element. :func:`render_git_diff_argv` appends only the fixed
  ``--staged`` token and, when the caller supplied one, ``--`` followed by the
  validated ``repo-relative-path`` — the terminator precedes the only
  caller-derived element in the whole git family (plan §4.2). A renderer that
  could emit an option token derived from a caller string is not expressible
  here.

Before spawning, :class:`GitLogRunner` and :class:`GitDiffRunner` re-check that
the catalog entry still carries the plan's exact base template, binary,
environment and ``cwd_slot``; a rewritten template is an ``E_INTERNAL`` wiring
error and the child never starts.

Index-refresh caveat
--------------------

``--no-optional-locks`` and ``GIT_OPTIONAL_LOCKS=0`` stop ``git diff`` from
touching ``.git/index`` **while the index's cached stat data matches the
worktree**. When an index is stat-stale — a repository copied, restored from a
backup, or touched outside git — git refreshes it on the next ``git diff`` and
rewrites the index, and no fixed argv token can prevent that. ``git status`` is
excluded from the family for the same reason (v1.1 plan §8 T-G4), but ``diff``
is not immune either: it simply stays silent on a stat-fresh repository, which
is the state ``git commit``/``git add`` leave behind and the state the read-only
proof asserts against. The stale-index case belongs in the plan's residual-risk
list (v1.1 plan §15), not in a claim that the refresh is impossible.

Field and record separators
---------------------------

The plan (§4.1) writes the format as ``%H%x00%an%x00%ae%x00%aI%x00%s``, but the
v2 post-processor (v2 plan §7.1 step 8) strips *every* C0/C1 control character
except tab and newline from child output before a tool runner sees it, and this
plan's §5 freezes that reader ("no change to … the argv reader"). A NUL field
separator would therefore be destroyed between the child and
:func:`parse_git_log`: every record would arrive as a single field, be dropped
and be counted as a parse error. The plan's *shape* is kept exactly — one fixed
line per commit, five fixed fields, a wrong field count counted rather than
guessed at — and the separator is rendered as a tab (``%x09``), the one C0
control the post-processor preserves besides the newline that separates
records.

A tab inside an author name or a subject is the only way a record can gain a
field; that record is then dropped and counted in ``meta.errors`` instead of
being parsed misaligned. Git's author and committer lines cannot contain a
newline and ``%s`` is by definition the first line of the message, so the line
grouping itself is exact.

Provenance: the tool set and the ``--``-before-path habit are adapted from
OpenJarvis 1.0.5.dev257+g556ddf3 (``tools/git_tool.py`` and the Rust builtin
``git_tools.rs``; Apache-2.0). Its inherited environment, unvalidated count and
reachable external-diff/textconv path are rejected, and ``git_status`` is
excluded because it writes the index. Nothing is copied: this module is written
against the plan's own template and policy (v1.1 plan §9).
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import replace
from types import MappingProxyType
from typing import Any, Final

from read_tools.catalog import CatalogTool
from read_tools.envelope import ErrorCode, code_for_os_error
from read_tools.executor import (
    BoundedCommandRunner,
    CommandRunner,
    DispatchContext,
    ExecutionError,
    HandlerResult,
)
from read_tools.validate import (
    ValidationError,
    validate_git_revision,
    validate_repo_relative_path,
)

__all__ = [
    "GIT_BINARY",
    "GIT_CWD_SLOT",
    "GIT_DIFF_BASE_ARGV",
    "GIT_DIFF_LIMITS",
    "GIT_DIFF_PATH_TERMINATOR",
    "GIT_DIFF_RETURNS",
    "GIT_DIFF_STAGED_TOKEN",
    "GIT_DIFF_STDIN",
    "GIT_DIFF_TOOL",
    "GIT_DIFF_TOOL_NAME",
    "GIT_ENV",
    "GIT_GLOBAL_ARGV",
    "GIT_LOG_BASE_ARGV",
    "GIT_LOG_COMMIT_FIELDS",
    "GIT_LOG_DEFAULT_COUNT",
    "GIT_LOG_FORMAT",
    "GIT_LOG_LIMITS",
    "GIT_LOG_MAX_COUNT",
    "GIT_LOG_MAX_COUNT_TOKEN",
    "GIT_LOG_RECORD_SEPARATOR",
    "GIT_LOG_RETURNS",
    "GIT_LOG_STDIN",
    "GIT_LOG_TOOL",
    "GIT_LOG_TOOL_NAME",
    "GIT_SHOW_BASE_ARGV",
    "GIT_SHOW_LIMITS",
    "GIT_SHOW_RETURNS",
    "GIT_SHOW_STDIN",
    "GIT_SHOW_TOOL",
    "GIT_SHOW_TOOL_NAME",
    "GIT_STDIN",
    "GitDiffRunner",
    "GitLogRunner",
    "GitShowRunner",
    "parse_git_log",
    "render_git_diff_argv",
    "render_git_log_argv",
    "render_git_show_argv",
    "require_git_diff_tool",
    "require_git_log_tool",
    "require_git_show_tool",
]

#: Catalog tool name; the executor looks tools up by exact match (plan §7.1).
GIT_LOG_TOOL_NAME: Final = "git_log"

#: The only allowlisted git executable (v1.1 plan §2.3, D12).
GIT_BINARY: Final = "git"

#: Options every git tool carries *before* its subcommand (plan §4.1).
GIT_GLOBAL_ARGV: Final[tuple[str, ...]] = (
    "--no-pager",
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
)

#: Separator between the fields of one record: a tab, because the executor's
#: post-processor strips NUL (see the module docstring) and preserves tab.
GIT_LOG_RECORD_SEPARATOR: Final = "\t"

#: The fixed, caller-independent output format: five tab-separated fields.
GIT_LOG_FORMAT: Final = "--format=%H%x09%an%x09%ae%x09%aI%x09%s"

#: Record field names in format order; the parser emits exactly these keys.
GIT_LOG_COMMIT_FIELDS: Final[tuple[str, ...]] = (
    "sha",
    "author",
    "email",
    "date",
    "subject",
)

#: The complete base template of plan §4.1, in order. Arguments only: the
#: program is supplied by ``exec.binary`` through ``Popen(executable=...)``,
#: the same convention ``service_status`` uses for ``systemctl`` (§18 F2).
GIT_LOG_BASE_ARGV: Final[tuple[str, ...]] = (
    *GIT_GLOBAL_ARGV,
    "log",
    "--no-decorate",
    "--no-color",
    GIT_LOG_FORMAT,
)

#: Fixed token the renderer prefixes with our rendering of a validated integer.
GIT_LOG_MAX_COUNT_TOKEN: Final = "--max-count="

#: ``count`` bounds (v1.1 plan §4.1).
GIT_LOG_DEFAULT_COUNT: Final = 25
GIT_LOG_MAX_COUNT: Final = 200

#: The parameter whose validated value becomes the child working directory.
GIT_CWD_SLOT: Final = "repo_path"

#: ``stdin`` is a devnull handle; the child can never consume a pipe.
GIT_STDIN: Final = "devnull"

#: Alias kept explicit for the log entry and its tests.
GIT_LOG_STDIN: Final = GIT_STDIN

#: The complete child environment of plan §7.1, in documentation order. It is
#: exhaustive: a variable omitted here is genuinely absent from the child.
GIT_ENV: Final[Mapping[str, str]] = MappingProxyType(
    {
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
)

#: Per-tool limits may only lower ``limits_defaults`` (v1.1 plan §4.1).
GIT_LOG_LIMITS: Final[Mapping[str, int]] = MappingProxyType(
    {"max_output_bytes": 262144, "timeout_seconds": 10}
)

#: One commit record. All five fields are strings, never ``null``: the fixed
#: format always prints them, possibly empty (an empty subject is legal).
GIT_LOG_COMMIT_SCHEMA: Final[Mapping[str, Any]] = {
    "type": "object",
    "required": list(GIT_LOG_COMMIT_FIELDS),
    "additionalProperties": False,
    "properties": {
        "sha": {"type": "string", "description": "Full hex object name (%H)."},
        "author": {"type": "string", "description": "Author name (%an)."},
        "email": {"type": "string", "description": "Author email (%ae)."},
        "date": {"type": "string", "description": "Author date, strict ISO 8601 (%aI)."},
        "subject": {"type": "string", "description": "First line of the message (%s)."},
    },
}

#: Declared ``returns`` schema for the catalog entry.
GIT_LOG_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "Recent commits of one repository, newest first.",
    "required": ["repo_path", "revision", "count", "commits", "truncated"],
    "additionalProperties": False,
    "properties": {
        "repo_path": {
            "type": "string",
            "description": "Validated repository working tree the child ran in.",
        },
        "revision": {
            "type": "string",
            "description": "Validated revision the listing started from.",
        },
        "count": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of records in commits.",
        },
        "commits": {
            "type": "array",
            "items": GIT_LOG_COMMIT_SCHEMA,
            "description": "Commit records, newest first.",
        },
        "truncated": {
            "type": "boolean",
            "description": "True when the output cap stopped the listing.",
        },
    },
}

#: The catalog entry of plan §4.1. Keeping the canonical entry here means the
#: template, environment, parameters and limits have exactly one definition.
GIT_LOG_TOOL: Final[Mapping[str, Any]] = {
    "name": GIT_LOG_TOOL_NAME,
    "title": "Git commit history",
    "category": "vcs",
    "read_only": True,
    "description": (
        "Lists recent commits of a local git repository with one fixed read-only "
        "git log command. Never stages, commits, checks out, fetches, or runs a "
        "hook, pager, or external diff program."
    ),
    "exec": {
        "kind": "argv",
        "binary": GIT_BINARY,
        "argv": list(GIT_LOG_BASE_ARGV),
        "cwd_slot": GIT_CWD_SLOT,
        "env": dict(GIT_ENV),
        "stdin": GIT_LOG_STDIN,
    },
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["repo_path"],
        "properties": {
            "repo_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Repository working tree to inspect. Must not start with '-'.",
            },
            "revision": {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "default": "HEAD",
                "x-validator": "git-revision",
                "description": "Revision to start from, e.g. HEAD, HEAD~3, a branch or tag.",
            },
            "count": {
                "type": "integer",
                "minimum": 1,
                "maximum": GIT_LOG_MAX_COUNT,
                "default": GIT_LOG_DEFAULT_COUNT,
                "x-validator": "bounded-int",
                "description": "Maximum number of commits to return (1-200).",
            },
        },
    },
    "returns": dict(GIT_LOG_RETURNS),
    "limits": dict(GIT_LOG_LIMITS),
}


# ---------------------------------------------------------------------------
# git_diff (v1.1 plan §4.2)
# ---------------------------------------------------------------------------

#: Catalog tool name for the worktree diff.
GIT_DIFF_TOOL_NAME: Final = "git_diff"

#: The plan §4.2 base template, in order. Like the log template it lists
#: arguments only and contains no caller value and no write verb.
GIT_DIFF_BASE_ARGV: Final[tuple[str, ...]] = (
    *GIT_GLOBAL_ARGV,
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--no-renames",
)

#: Fixed token appended when ``staged`` is true; never rendered by a caller.
GIT_DIFF_STAGED_TOKEN: Final = "--staged"

#: Terminator appended before the one caller-derived element of the family.
GIT_DIFF_PATH_TERMINATOR: Final = "--"

#: ``staged`` default (plan §4.2): compare the worktree against the index.
GIT_DIFF_DEFAULT_STAGED: Final = False

#: ``stdin`` is a devnull handle; the child can never consume a pipe.
GIT_DIFF_STDIN: Final = GIT_STDIN

#: Per-tool limits; the same output cap and timeout as ``git_log``.
GIT_DIFF_LIMITS: Final[Mapping[str, int]] = MappingProxyType(
    {"max_output_bytes": 262144, "timeout_seconds": 10}
)

#: Declared ``returns`` schema for the catalog entry. ``path`` is ``null`` when
#: the caller supplied none (the whole worktree), never an empty string.
GIT_DIFF_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "Unified diff of one repository worktree or index.",
    "required": ["repo_path", "staged", "path", "text", "bytes", "lines", "truncated"],
    "additionalProperties": False,
    "properties": {
        "repo_path": {
            "type": "string",
            "description": "Validated repository working tree the child ran in.",
        },
        "staged": {
            "type": "boolean",
            "description": "True when the index was compared against HEAD.",
        },
        "path": {
            "type": ["string", "null"],
            "description": (
                "Validated repository-relative path the diff was restricted to, "
                "or null for the whole worktree."
            ),
        },
        "text": {
            "type": "string",
            "description": "Diff text exactly as the sanitised child produced it.",
        },
        "bytes": {
            "type": "integer",
            "minimum": 0,
            "description": "Length of text in UTF-8 bytes.",
        },
        "lines": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of lines in text.",
        },
        "truncated": {
            "type": "boolean",
            "description": "True when the output cap stopped the diff.",
        },
    },
}

#: The catalog entry of plan §4.2. The template, environment, parameters and
#: limits have exactly one definition here (and one copy in ``tools/tools.json``,
#: which a test asserts is byte-identical).
GIT_DIFF_TOOL: Final[Mapping[str, Any]] = {
    "name": GIT_DIFF_TOOL_NAME,
    "title": "Git worktree diff",
    "category": "vcs",
    "read_only": True,
    "description": (
        "Shows the unified diff of a local git repository worktree or index with one "
        "fixed read-only git diff command. Never stages, commits, checks out, or runs a "
        "hook, pager, external diff program, or text conversion filter."
    ),
    "exec": {
        "kind": "argv",
        "binary": GIT_BINARY,
        "argv": list(GIT_DIFF_BASE_ARGV),
        "cwd_slot": GIT_CWD_SLOT,
        "env": dict(GIT_ENV),
        "stdin": GIT_DIFF_STDIN,
    },
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["repo_path"],
        "properties": {
            "repo_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Repository working tree to inspect. Must not start with '-'.",
            },
            "staged": {
                "type": "boolean",
                "default": GIT_DIFF_DEFAULT_STAGED,
                "description": (
                    "Compare the staged index against HEAD instead of the worktree "
                    "against the index."
                ),
            },
            "path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "repo-relative-path",
                "description": (
                    "Repository-relative path to restrict the diff to. Absent means "
                    "the whole worktree."
                ),
            },
        },
    },
    "returns": dict(GIT_DIFF_RETURNS),
    "limits": dict(GIT_DIFF_LIMITS),
}


# ---------------------------------------------------------------------------
# git_show (v1.1 plan §4.3)
# ---------------------------------------------------------------------------

#: Catalog tool name for reading one object's contents.
GIT_SHOW_TOOL_NAME: Final = "git_show"

#: The plan §4.3 base template, in order. ``--no-notes`` and ``--no-renames``
#: keep the output to the object itself; the revision is the only append.
GIT_SHOW_BASE_ARGV: Final[tuple[str, ...]] = (
    *GIT_GLOBAL_ARGV,
    "show",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--no-notes",
    "--no-renames",
)

#: ``stdin`` is a devnull handle; the child can never consume a pipe.
GIT_SHOW_STDIN: Final = GIT_STDIN

#: Per-tool limits; the same output cap and timeout as the rest of the family.
GIT_SHOW_LIMITS: Final[Mapping[str, int]] = MappingProxyType(
    {"max_output_bytes": 262144, "timeout_seconds": 10}
)

#: Declared ``returns`` schema for the catalog entry.
GIT_SHOW_RETURNS: Final[Mapping[str, Any]] = {
    "type": "object",
    "description": "The contents or commit display of one git object.",
    "required": ["repo_path", "revision", "text", "bytes", "lines", "truncated"],
    "additionalProperties": False,
    "properties": {
        "repo_path": {
            "type": "string",
            "description": "Validated repository working tree the child ran in.",
        },
        "revision": {
            "type": "string",
            "description": "Validated revision whose object was shown.",
        },
        "text": {
            "type": "string",
            "description": "Output exactly as the sanitised child produced it.",
        },
        "bytes": {
            "type": "integer",
            "minimum": 0,
            "description": "Length of text in UTF-8 bytes.",
        },
        "lines": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of lines in text.",
        },
        "truncated": {
            "type": "boolean",
            "description": "True when the output cap stopped the display.",
        },
    },
}

#: The catalog entry of plan §4.3. The revision is the only caller-derived
#: element, appended after the fixed template.
GIT_SHOW_TOOL: Final[Mapping[str, Any]] = {
    "name": GIT_SHOW_TOOL_NAME,
    "title": "Git object contents",
    "category": "vcs",
    "read_only": True,
    "description": (
        "Shows the contents or commit display of one git object with one fixed "
        "read-only git show command. Never stages, commits, checks out, or runs a "
        "hook, pager, external diff program, or text conversion filter."
    ),
    "exec": {
        "kind": "argv",
        "binary": GIT_BINARY,
        "argv": list(GIT_SHOW_BASE_ARGV),
        "cwd_slot": GIT_CWD_SLOT,
        "env": dict(GIT_ENV),
        "stdin": GIT_SHOW_STDIN,
    },
    "parameters": {
        "type": "object",
        "additionalProperties": False,
        "required": ["repo_path", "revision"],
        "properties": {
            "repo_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "x-validator": "sandboxed-path",
                "description": "Repository working tree to inspect. Must not start with '-'.",
            },
            "revision": {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "x-validator": "git-revision",
                "description": (
                    "Revision to show, e.g. HEAD, HEAD~2, a branch, a tag or a hex object name."
                ),
            },
        },
    },
    "returns": dict(GIT_SHOW_RETURNS),
    "limits": dict(GIT_SHOW_LIMITS),
}


def parse_git_log(stdout: str) -> tuple[list[dict[str, str]], int]:
    """Parse tab-separated ``git log`` output into records and an error count.

    Each line is one commit whose :data:`GIT_LOG_COMMIT_FIELDS` are separated by
    a tab; a record whose field count is not exactly five is dropped and counted
    in the second return value, so an unexpected child output shape shows up in
    ``meta.errors`` instead of becoming a guessed-at commit. Blank lines are
    ignored, and an empty document yields an empty list.

    The rendered format puts a newline between records and none inside a field
    (``%s`` is the one-line subject), so splitting on ``\\n`` is exact. The
    split deliberately does not use ``str.splitlines``: that would also split a
    field containing ``\\r``.
    """
    if not isinstance(stdout, str):
        raise TypeError("stdout must be a string")
    commits: list[dict[str, str]] = []
    errors = 0
    for line in stdout.split("\n"):
        if not line:
            continue
        fields = line.split(GIT_LOG_RECORD_SEPARATOR)
        if len(fields) != len(GIT_LOG_COMMIT_FIELDS):
            errors += 1
            continue
        commits.append(dict(zip(GIT_LOG_COMMIT_FIELDS, fields, strict=True)))
    return commits, errors


def render_git_log_argv(
    base: Sequence[str],
    *,
    count: int,
    revision: str,
) -> tuple[str, ...]:
    """Return ``base`` plus the two fixed-shape appends of plan §4.1.

    ``count`` is rendered by *our* code from a validated integer, and
    ``revision`` is appended as one positional element. Both appends are
    re-checked here so the renderer cannot be used as a general-purpose
    argument injector: a base that is not the plan's template, a count outside
    1…200, an empty revision, or a revision that begins with ``-`` is refused
    before anything reaches the child.
    """
    if tuple(base) != GIT_LOG_BASE_ARGV:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_template_mismatch")
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= GIT_LOG_MAX_COUNT:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="integer_out_of_range",
            detail="count",
        )
    return (
        *GIT_LOG_BASE_ARGV,
        f"{GIT_LOG_MAX_COUNT_TOKEN}{count}",
        _checked_revision(revision),
    )


def require_git_log_tool(tool: CatalogTool) -> None:
    """Refuse a tool that no longer carries the plan's fixed read-only template.

    The loader and linter already enforce this shape; re-checking here means a
    catalog object mutated *after* load still cannot make this runner execute a
    different program, a different subcommand, or run the child in a directory
    the caller chose outside ``repo_path`` (v1.1 plan §6, D5).
    """
    if tool.name != GIT_LOG_TOOL_NAME:
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="git_log_tool_name_mismatch",
            detail=tool.name,
        )
    if tool.exec_kind != "argv":
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="git_log_not_argv",
            detail=tool.exec_kind,
        )
    if tool.binary != GIT_BINARY:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_binary_mismatch")
    if tuple(tool.argv) != GIT_LOG_BASE_ARGV:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_argv_mismatch")
    if tool.cwd_slot != GIT_CWD_SLOT:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_cwd_slot_mismatch")
    if dict(tool.env) != dict(GIT_ENV):
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_env_mismatch")


def render_git_diff_argv(
    base: Sequence[str],
    *,
    staged: bool,
    path: str | None,
) -> tuple[str, ...]:
    """Return ``base`` plus the closed append set of plan §4.2.

    The append set can only emit the fixed ``--staged`` token and, when the
    caller supplied one, ``--`` followed by the already-validated
    repository-relative path. The terminator therefore precedes the only
    caller-derived element in the whole git family, and no caller string can be
    parsed as an option. Both values are re-checked here so the renderer cannot
    be used as an argument injector: a rewritten base, a non-boolean
    ``staged``, or a path that fails ``repo-relative-path`` is refused before
    anything reaches the child.
    """
    if tuple(base) != GIT_DIFF_BASE_ARGV:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_template_mismatch")
    appended: list[str] = []
    if _checked_staged(staged):
        appended.append(GIT_DIFF_STAGED_TOKEN)
    if path is not None:
        appended.extend((GIT_DIFF_PATH_TERMINATOR, _checked_repo_path(path)))
    return (*GIT_DIFF_BASE_ARGV, *appended)


def render_git_show_argv(base: Sequence[str], *, revision: str) -> tuple[str, ...]:
    """Return ``base`` plus the single positional revision of plan §4.3.

    ``git show`` takes exactly one caller-derived element, and it is the last
    one. :func:`_checked_revision` re-runs the ``git-revision`` validator, so a
    revision that begins with ``-`` (or carries whitespace, a control
    character, ``..``, ``:`` or a trailing ``/``) is refused here even if the
    dispatch pipeline somehow let it through. That leading-dash refusal is
    defence in depth: after the validator an option-shaped revision is already
    impossible.
    """
    if tuple(base) != GIT_SHOW_BASE_ARGV:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_template_mismatch")
    return (*GIT_SHOW_BASE_ARGV, _checked_revision(revision))


def require_git_diff_tool(tool: CatalogTool) -> None:
    """Refuse a tool that no longer carries the plan's fixed read-only template.

    The loader and linter already enforce this shape; re-checking here means a
    catalog object mutated *after* load still cannot make this runner execute a
    different program, a different subcommand, or run the child in a directory
    the caller chose outside ``repo_path`` (v1.1 plan §6, D5).
    """
    if tool.name != GIT_DIFF_TOOL_NAME:
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="git_diff_tool_name_mismatch",
            detail=tool.name,
        )
    if tool.exec_kind != "argv":
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="git_diff_not_argv",
            detail=tool.exec_kind,
        )
    if tool.binary != GIT_BINARY:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_binary_mismatch")
    if tuple(tool.argv) != GIT_DIFF_BASE_ARGV:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_argv_mismatch")
    if tool.cwd_slot != GIT_CWD_SLOT:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_cwd_slot_mismatch")
    if dict(tool.env) != dict(GIT_ENV):
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_env_mismatch")


def require_git_show_tool(tool: CatalogTool) -> None:
    """Refuse a tool that no longer carries the plan's fixed read-only template.

    The loader and linter already enforce this shape; re-checking here means a
    catalog object mutated *after* load still cannot make this runner execute a
    different program, a different subcommand, or run the child in a directory
    the caller chose outside ``repo_path`` (v1.1 plan §6, D5).
    """
    if tool.name != GIT_SHOW_TOOL_NAME:
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="git_show_tool_name_mismatch",
            detail=tool.name,
        )
    if tool.exec_kind != "argv":
        raise ExecutionError(
            ErrorCode.E_INTERNAL,
            reason="git_show_not_argv",
            detail=tool.exec_kind,
        )
    if tool.binary != GIT_BINARY:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_binary_mismatch")
    if tuple(tool.argv) != GIT_SHOW_BASE_ARGV:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_argv_mismatch")
    if tool.cwd_slot != GIT_CWD_SLOT:
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_cwd_slot_mismatch")
    if dict(tool.env) != dict(GIT_ENV):
        raise ExecutionError(ErrorCode.E_INTERNAL, reason="git_env_mismatch")


class GitLogRunner:
    """``CommandRunner`` for ``git_log``: render, spawn once, parse the log.

    The default delegate is :class:`~read_tools.executor.BoundedCommandRunner`,
    which enforces ``shell=False``, ``stdin=DEVNULL``, the ``cwd_slot``
    directory, the explicit environment, incremental output caps and the
    wall-clock timeout. A host may inject another runner — a test double, or a
    shared runner configured for the whole catalog.

    Semantics kept outside the generic runner:

    * the base template, binary, environment and ``cwd_slot`` are re-checked
      before spawning (a mutated catalog is ``E_INTERNAL``);
    * ``repo_path/.git`` must exist (directory or worktree *file*); otherwise
      the call is ``E_NOT_FOUND`` ``reason: not_a_repository`` and git never
      discovers an enclosing repository above the validated path;
    * the two appends are produced by :func:`render_git_log_argv` only;
    * the raw ``{"stdout", "stderr"}`` result becomes the declared payload.
    """

    __slots__ = ("_delegate",)

    def __init__(self, delegate: CommandRunner | None = None) -> None:
        """Bind the runner used for the child process."""
        if delegate is not None and not callable(getattr(delegate, "run", None)):
            raise TypeError("delegate must provide a callable run()")
        self._delegate = delegate if delegate is not None else BoundedCommandRunner()

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
        """Execute one fixed ``git log`` and return the parsed commit list."""
        require_git_log_tool(tool)
        repo_path = _repo_path_argument(context.arguments)
        _require_repository(repo_path)
        count = _count_argument(context.arguments)
        revision = _revision_argument(context.arguments)

        rendered = replace(
            tool,
            argv=render_git_log_argv(tool.argv, count=count, revision=revision),
            # Re-install the fixed spawn fields from module constants so a
            # mutated catalog object cannot change what the child sees.
            env=dict(GIT_ENV),
            cwd_slot=GIT_CWD_SLOT,
            stdin=GIT_STDIN,
        )
        raw = self._delegate.run(rendered, context)
        result = _as_handler_result(raw)
        data = result.data
        if not isinstance(data, Mapping):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_result_not_mapping")
        stdout = data.get("stdout")
        if not isinstance(stdout, str):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_stdout_not_string")

        commits, parse_errors = parse_git_log(stdout)
        payload: dict[str, object] = {
            "repo_path": repo_path,
            "revision": revision,
            "count": len(commits),
            "commits": commits,
            "truncated": result.truncated,
        }
        return HandlerResult(
            data=payload,
            truncated=result.truncated,
            skipped=result.skipped,
            errors=result.errors + parse_errors,
            bytes_out=result.bytes_out,
            exit_code=result.exit_code,
        )


class GitDiffRunner:
    """``CommandRunner`` for ``git_diff``: render, spawn once, return the text.

    The default delegate is :class:`~read_tools.executor.BoundedCommandRunner`,
    which enforces ``shell=False``, ``stdin=DEVNULL``, the ``cwd_slot``
    directory, the explicit environment, incremental output caps and the
    wall-clock timeout.

    Semantics kept outside the generic runner:

    * the base template, binary, environment and ``cwd_slot`` are re-checked
      before spawning (a mutated catalog is ``E_INTERNAL``);
    * ``repo_path/.git`` must exist (directory or worktree *file*); otherwise
      the call is ``E_NOT_FOUND`` ``reason: not_a_repository`` and git never
      discovers an enclosing repository above the validated path;
    * the append set is produced by :func:`render_git_diff_argv` only, so the
      only caller-derived element follows a ``--`` terminator;
    * the raw ``{"stdout", "stderr"}`` result becomes the declared payload,
      with ``path`` ``null`` when the caller restricted nothing.
    """

    __slots__ = ("_delegate",)

    def __init__(self, delegate: CommandRunner | None = None) -> None:
        """Bind the runner used for the child process."""
        if delegate is not None and not callable(getattr(delegate, "run", None)):
            raise TypeError("delegate must provide a callable run()")
        self._delegate = delegate if delegate is not None else BoundedCommandRunner()

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
        """Execute one fixed ``git diff`` and return the diff text."""
        require_git_diff_tool(tool)
        repo_path = _repo_path_argument(context.arguments)
        _require_repository(repo_path)
        staged = _staged_argument(context.arguments)
        path = _path_argument(context.arguments)

        rendered = replace(
            tool,
            argv=render_git_diff_argv(tool.argv, staged=staged, path=path),
            # Re-install the fixed spawn fields from module constants so a
            # mutated catalog object cannot change what the child sees.
            env=dict(GIT_ENV),
            cwd_slot=GIT_CWD_SLOT,
            stdin=GIT_STDIN,
        )
        raw = self._delegate.run(rendered, context)
        result = _as_handler_result(raw)
        data = result.data
        if not isinstance(data, Mapping):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_result_not_mapping")
        stdout = data.get("stdout")
        if not isinstance(stdout, str):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_stdout_not_string")

        payload: dict[str, object] = {
            "repo_path": repo_path,
            "staged": staged,
            "path": path,
            "text": stdout,
            "bytes": len(stdout.encode("utf-8")),
            "lines": _count_lines(stdout),
            "truncated": result.truncated,
        }
        return HandlerResult(
            data=payload,
            truncated=result.truncated,
            skipped=result.skipped,
            errors=result.errors,
            bytes_out=result.bytes_out,
            exit_code=result.exit_code,
        )


class GitShowRunner:
    """``CommandRunner`` for ``git_show``: render, spawn once, return the text.

    The default delegate is :class:`~read_tools.executor.BoundedCommandRunner`,
    which enforces ``shell=False``, ``stdin=DEVNULL``, the ``cwd_slot``
    directory, the explicit environment, incremental output caps and the
    wall-clock timeout. A missing object (an unknown revision, a bad tag) makes
    the child exit non-zero, which the bounded runner already turns into
    ``E_UPSTREAM_FAILED`` with the sanitised stderr tail; this runner adds no
    exit-code policy of its own.

    Semantics kept outside the generic runner:

    * the base template, binary, environment and ``cwd_slot`` are re-checked
      before spawning (a mutated catalog is ``E_INTERNAL``);
    * ``repo_path/.git`` must exist (directory or worktree *file*); otherwise
      the call is ``E_NOT_FOUND`` ``reason: not_a_repository``;
    * ``revision`` is required and is the only append, produced by
      :func:`render_git_show_argv`;
    * the raw ``{"stdout", "stderr"}`` result becomes the declared payload.
    """

    __slots__ = ("_delegate",)

    def __init__(self, delegate: CommandRunner | None = None) -> None:
        """Bind the runner used for the child process."""
        if delegate is not None and not callable(getattr(delegate, "run", None)):
            raise TypeError("delegate must provide a callable run()")
        self._delegate = delegate if delegate is not None else BoundedCommandRunner()

    def run(self, tool: CatalogTool, context: DispatchContext) -> HandlerResult:
        """Execute one fixed ``git show`` and return the object text."""
        require_git_show_tool(tool)
        repo_path = _repo_path_argument(context.arguments)
        _require_repository(repo_path)
        revision = _required_revision_argument(context.arguments)

        rendered = replace(
            tool,
            argv=render_git_show_argv(tool.argv, revision=revision),
            # Re-install the fixed spawn fields from module constants so a
            # mutated catalog object cannot change what the child sees.
            env=dict(GIT_ENV),
            cwd_slot=GIT_CWD_SLOT,
            stdin=GIT_STDIN,
        )
        raw = self._delegate.run(rendered, context)
        result = _as_handler_result(raw)
        data = result.data
        if not isinstance(data, Mapping):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_result_not_mapping")
        stdout = data.get("stdout")
        if not isinstance(stdout, str):
            raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_stdout_not_string")

        payload: dict[str, object] = {
            "repo_path": repo_path,
            "revision": revision,
            "text": stdout,
            "bytes": len(stdout.encode("utf-8")),
            "lines": _count_lines(stdout),
            "truncated": result.truncated,
        }
        return HandlerResult(
            data=payload,
            truncated=result.truncated,
            skipped=result.skipped,
            errors=result.errors,
            bytes_out=result.bytes_out,
            exit_code=result.exit_code,
        )


def _repo_path_argument(arguments: Mapping[str, Any]) -> str:
    """Return the validated ``repo_path`` the dispatch pipeline handed us."""
    value = arguments.get(GIT_CWD_SLOT)
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_string",
            detail=GIT_CWD_SLOT,
        )
    return value


def _require_repository(repo_path: str) -> None:
    """Refuse a working tree without a ``.git`` entry (plan §7.1).

    ``lstat`` is enough: a normal repository has a directory there and a linked
    worktree has a file. No component is followed, so a path that passed the
    policy cannot be swapped for a symlink between validation and this check.
    """
    git_entry = os.path.join(repo_path, ".git")
    try:
        os.lstat(git_entry)
    except OSError as exc:
        raise ExecutionError(
            code_for_os_error(exc),
            reason="not_a_repository",
            detail=GIT_CWD_SLOT,
        ) from exc


def _count_argument(arguments: Mapping[str, Any]) -> int:
    """Return the caller's ``count`` within the plan's 1…200 bounds."""
    value = arguments.get("count")
    if value is None:
        return GIT_LOG_DEFAULT_COUNT
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= GIT_LOG_MAX_COUNT:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="integer_out_of_range",
            detail="count",
        )
    return value


def _revision_argument(arguments: Mapping[str, Any]) -> str:
    """Return the validated revision, or ``HEAD`` when it was not supplied."""
    value = arguments.get("revision")
    if value is None:
        return "HEAD"
    return _checked_revision(value)


def _required_revision_argument(arguments: Mapping[str, Any]) -> str:
    """Return the required revision; ``git_show`` has no default (plan §4.3)."""
    value = arguments.get("revision")
    if value is None:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="revision_missing",
            detail="revision",
        )
    return _checked_revision(value)


def _checked_revision(value: object) -> str:
    """Re-run the ``git-revision`` validator on a value about to be appended.

    The dispatch pipeline already validated ``revision``; this is defence in
    depth for a context mutated after validation. It is also what makes a
    leading ``-`` (and every control character, whitespace, ``..`` and ``:``)
    impossible here rather than merely unlikely.
    """
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="revision_missing",
            detail="revision",
        )
    try:
        return validate_git_revision(value)
    except ValidationError as exc:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="revision_invalid",
            detail="revision",
        ) from exc


def _staged_argument(arguments: Mapping[str, Any]) -> bool:
    """Return the caller's ``staged`` flag, or the plan's default."""
    value = arguments.get("staged")
    if value is None:
        return GIT_DIFF_DEFAULT_STAGED
    return _checked_staged(value)


def _checked_staged(value: object) -> bool:
    """Refuse a non-boolean ``staged`` before it reaches the append set."""
    if not isinstance(value, bool):
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="argument_not_boolean",
            detail="staged",
        )
    return value


def _path_argument(arguments: Mapping[str, Any]) -> str | None:
    """Return the validated repository-relative path, or ``None``."""
    value = arguments.get("path")
    if value is None:
        return None
    return _checked_repo_path(value)


def _checked_repo_path(value: object) -> str:
    """Re-run the ``repo-relative-path`` validator on a value about to be appended.

    The dispatch pipeline already validated ``path``; this is defence in depth
    for a context mutated after validation. It is what makes an absolute path,
    a ``..``/``.`` segment, a glob character, a control character and a
    leading-dash segment impossible after ``--`` rather than merely unlikely.
    """
    if not isinstance(value, str) or not value:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="path_missing",
            detail="path",
        )
    try:
        return validate_repo_relative_path(value)
    except ValidationError as exc:
        raise ExecutionError(
            ErrorCode.E_INVALID_ARGUMENT,
            reason="path_invalid",
            detail="path",
        ) from exc


def _count_lines(text: str) -> int:
    """Count the lines of a diff, with an empty document as zero lines."""
    return len(text.splitlines())


def _as_handler_result(raw: HandlerResult | Mapping[str, Any]) -> HandlerResult:
    """Normalise a delegate's raw mapping into a :class:`HandlerResult`."""
    if isinstance(raw, HandlerResult):
        return raw
    if isinstance(raw, Mapping):
        return HandlerResult(data=raw)
    raise ExecutionError(ErrorCode.E_INTERNAL, reason="argv_result_not_mapping")
