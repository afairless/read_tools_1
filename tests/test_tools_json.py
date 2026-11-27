"""Integration tests for the shipped catalog (TODO row 26, extended by row 7).

``tools/tools.json`` is the deliverable: one versioned document naming every
read-only capability of plan section 6 plus the v1.1 additions committed so far
(v1.1 plan section 11). These tests are deliberately about the *document as
shipped*, not about a fixture, so they check the whole assembly at once:

* it is schema-valid against ``tools/toolfile.schema.json``;
* it is linter-clean under every section 5.7 rule;
* it declares exactly the expected tools in family order -- the sixteen of plan
  section 6 followed by the v1.1 families committed so far -- and every one of
  them is ``read_only: true``;
* every native handler id resolves through ``read_tools.cli.build_registry``
  and the registry contains nothing the catalog does not name;
* every argv entry is byte-identical to the canonical entry its module
  publishes, so the shipped templates cannot drift from the runners that
  re-check them;
* the allowed roots, child PATH, deny globs and per-tool limits match the
  plan's security-bearing values;
* loading the document expands ``~``/``{cwd}`` and produces the model payload;
* one representative call dispatches end to end through the shipped document,
  proving the assembled default (``disk_usage`` with ``{cwd}``) is reachable.

No network and no child process is used.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from read_tools.argv.git import (
    GIT_DIFF_TOOL,
    GIT_DIFF_TOOL_NAME,
    GIT_LOG_TOOL,
    GIT_LOG_TOOL_NAME,
    GIT_SHOW_TOOL,
    GIT_SHOW_TOOL_NAME,
)
from read_tools.argv.packages import PACKAGE_LIST_TOOL, PACKAGE_LIST_TOOL_NAME
from read_tools.argv.services import SERVICE_STATUS_TOOL, SERVICE_STATUS_TOOL_NAME
from read_tools.catalog import EXPECTED_TOOL_COUNT, Catalog, load_catalog
from read_tools.cli import build_registry
from read_tools.executor import Executor
from read_tools.native.compute import CALCULATOR_TOOL_NAME
from read_tools.native.db import SQLITE_SCHEMA_TOOL_NAME, SQLITE_TABLE_TOOL_NAME
from read_tools.native.documents import READ_DOCUMENT_TOOL_NAME
from tools.lint_catalog import FORBIDDEN_PARAMETER_NAME, lint_catalog
from tools.lint_catalog import main as lint_main

REPO_ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = REPO_ROOT / "tools" / "tools.json"
SCHEMA_PATH = REPO_ROOT / "tools" / "toolfile.schema.json"

#: Plan section 6, in family order. The document is a capability catalogue, so
#: order is part of the published shape rather than incidental.
EXPECTED_TOOL_NAMES = (
    # Family 1 -- file and directory reads
    "read_file",
    "list_directory",
    "stat_path",
    "read_structured_config",
    "hash_file",
    # Family 2 -- search and discovery
    "find_paths",
    "search_text",
    "command_available",
    # Family 3 -- config and state inspection
    "list_env_names",
    "read_env_var",
    "service_status",
    "list_installed_packages",
    # Family 4 -- system and process metrics
    "disk_usage",
    "memory_usage",
    "load_average",
    "list_processes",
    # Family 5 -- version control (v1.1 plan section 2.2)
    GIT_LOG_TOOL_NAME,
    GIT_DIFF_TOOL_NAME,
    GIT_SHOW_TOOL_NAME,
    # Family 6 -- database (v1.1 plan section 2.2)
    SQLITE_SCHEMA_TOOL_NAME,
    SQLITE_TABLE_TOOL_NAME,
    # Family 7 -- documents (v1.1 plan section 2.2)
    READ_DOCUMENT_TOOL_NAME,
    # Family 8 -- compute (v1.1 plan section 2.2)
    CALCULATOR_TOOL_NAME,
)

#: The only argv tools of the shipped document, and the binaries they may run.
EXPECTED_ARGV_TOOLS = {
    SERVICE_STATUS_TOOL_NAME: "systemctl",
    PACKAGE_LIST_TOOL_NAME: "dpkg-query",
    GIT_LOG_TOOL_NAME: "git",
    GIT_DIFF_TOOL_NAME: "git",
    GIT_SHOW_TOOL_NAME: "git",
}

#: Plan section 5.3's allowlist plus the v1.1 git entry; a bare name, never a path.
EXPECTED_BINARY_ALLOWLIST = ("systemctl", "dpkg-query", "rpm", "pacman", "git")

#: Plan section 5.4's closed limit key set with their default values, plus
#: the v1.1 plan section 2.4 ``max_document_bytes`` default.
EXPECTED_LIMIT_DEFAULTS = {
    "max_output_bytes": 262144,
    "max_input_bytes": 1048576,
    "max_lines": 2000,
    "max_entries": 1000,
    "max_visited": 50000,
    "max_depth": 8,
    "max_matches": 500,
    "deadline_seconds": 5,
    "timeout_seconds": 15,
    "max_document_bytes": 33554432,
}

#: Write verbs and write-flavoured flags that must never appear in a template.
WRITE_TOKENS = frozenset(
    {
        "start",
        "stop",
        "restart",
        "reload",
        "enable",
        "disable",
        "mask",
        "unmask",
        "edit",
        "mount",
        "umount",
        "install",
        "remove",
        "purge",
        "-exec",
        "-delete",
        "--force",
        "--remove",
    }
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def document() -> dict[str, Any]:
    """Return a fresh parsed copy of the shipped catalog."""
    raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    return raw


@pytest.fixture(scope="module")
def catalog() -> Catalog:
    """Load the shipped catalog through the production loader once."""
    return load_catalog(CATALOG_PATH)


def tools(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the shipped ``tools`` array with a checked shape."""
    raw = document["tools"]
    assert isinstance(raw, list)
    assert all(isinstance(tool, dict) for tool in raw)
    return raw


def tool_named(document: Mapping[str, Any], name: str) -> dict[str, Any]:
    """Return the one tool with exactly ``name``."""
    matches = [tool for tool in tools(document) if tool["name"] == name]
    assert len(matches) == 1, f"expected exactly one {name!r} tool"
    return matches[0]


def walk_keys(value: object) -> Iterator[str]:
    """Yield every object key appearing anywhere in a JSON value."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from walk_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_keys(item)


# ---------------------------------------------------------------------------
# The document exists and is valid
# ---------------------------------------------------------------------------


def test_catalog_file_is_present_and_json() -> None:
    """The deliverable is a UTF-8 JSON object at the CLI's default path."""
    assert CATALOG_PATH.is_file()
    parsed = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    assert isinstance(parsed, dict)
    assert parsed["schema_version"] == "1.1.0"


def test_catalog_is_schema_valid(document: dict[str, Any]) -> None:
    """The published schema accepts the shipped document with zero errors."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(document), key=lambda error: list(error.absolute_path))
    assert errors == [], "\n".join(
        f"{list(error.absolute_path)}: {error.message}" for error in errors
    )


def test_catalog_is_linter_clean(document: dict[str, Any]) -> None:
    """Every section 5.7 rule holds for the shipped document."""
    assert lint_catalog(document) == []


def test_linter_cli_exits_zero_on_the_catalog(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``scripts/check.sh``'s linter invocation passes with no output."""
    assert lint_main([str(CATALOG_PATH)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_catalog_loads_through_the_loader(catalog: Catalog) -> None:
    """Schema, linter, version policy and host cross-checks all pass."""
    assert catalog.schema_version == "1.1.0"
    assert catalog.metadata["name"] == "read_tools"
    assert catalog.metadata["handler_registry"] == "read_tools"


# ---------------------------------------------------------------------------
# Exactly the expected tools, in family order
# ---------------------------------------------------------------------------


def test_exactly_the_expected_number_of_tools(catalog: Catalog) -> None:
    """The count is part of the contract, not an accident of the file."""
    assert EXPECTED_TOOL_COUNT == 23
    assert len(catalog.tools) == 23
    assert len(catalog.tool_names) == len(set(catalog.tool_names))


def test_tool_names_match_the_plan_in_family_order(catalog: Catalog) -> None:
    """Every section 6 tool is present exactly once, in family order."""
    assert catalog.tool_names == EXPECTED_TOOL_NAMES


def test_every_tool_is_read_only(document: dict[str, Any], catalog: Catalog) -> None:
    """``read_only: true`` is literal in the file and in the loaded model."""
    for raw in tools(document):
        assert raw["read_only"] is True
    for loaded in catalog.tools:
        assert loaded.read_only is True


def test_no_tool_declares_a_shell_key(document: dict[str, Any]) -> None:
    """``shell`` may not appear anywhere, not merely under ``exec``."""
    assert "shell" not in set(walk_keys(document))


def test_no_forbidden_parameter_names(document: dict[str, Any]) -> None:
    """No parameter is named like a command, flag list or options bag."""
    for raw in tools(document):
        properties = raw["parameters"]["properties"]
        assert isinstance(properties, Mapping)
        for name in properties:
            assert FORBIDDEN_PARAMETER_NAME.match(name) is None, f"{raw['name']}.{name}"


def test_path_parameters_use_a_named_filesystem_validator(
    document: dict[str, Any],
) -> None:
    """Every path-shaped parameter is gated by a named filesystem validator.

    ``repo_path``/``root`` are absolute filesystem paths and must keep the
    ``sandboxed-path`` policy walk. A ``path`` parameter is the same thing for
    the v1 tools, but the v1.1 git family takes a *repository-relative* path
    (plan §3.2), which is validated against the repository root instead. Only
    the name ``path`` may use that second validator, so the rule stays exact.
    """
    path_parameters = {"path", "root", "repo_path"}
    for raw in tools(document):
        properties = raw["parameters"]["properties"]
        for name, subschema in properties.items():
            if name not in path_parameters:
                continue
            validator = subschema.get("x-validator")
            allowed = {"sandboxed-path"}
            if name == "path":
                allowed.add("repo-relative-path")
            assert validator in allowed, f"{raw['name']}.{name} must be {sorted(allowed)}"


def test_no_duplicate_json_keys() -> None:
    """A duplicate JSON key would silently drop a parameter or an exec field."""

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            assert key not in result, f"duplicate JSON key {key!r}"
            result[key] = value
        return result

    json.loads(
        CATALOG_PATH.read_text(encoding="utf-8"),
        object_pairs_hook=reject_duplicates,
    )


# ---------------------------------------------------------------------------
# Exec forms and handler wiring
# ---------------------------------------------------------------------------


def test_native_handler_registry_matches_the_catalog(document: dict[str, Any]) -> None:
    """Every native handler id resolves and the registry adds nothing extra."""
    native_handlers = {
        raw["exec"]["handler"] for raw in tools(document) if raw["exec"]["kind"] == "native"
    }
    assert len(native_handlers) == 18
    assert set(build_registry().names) == native_handlers


def test_handler_ids_are_logical_identifiers(document: dict[str, Any]) -> None:
    """No handler id is an import path or a filesystem path."""
    for raw in tools(document):
        execution = raw["exec"]
        if execution["kind"] != "native":
            continue
        handler = execution["handler"]
        assert re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*", handler)
        assert "/" not in handler
        assert ":" not in handler


def test_only_the_expected_argv_tools_are_argv(document: dict[str, Any]) -> None:
    """The document contains exactly the published argv allowlist."""
    argv_tools = {
        raw["name"]: raw["exec"]["binary"]
        for raw in tools(document)
        if raw["exec"]["kind"] == "argv"
    }
    assert argv_tools == EXPECTED_ARGV_TOOLS


def test_argv_entries_match_their_canonical_modules(document: dict[str, Any]) -> None:
    """The shipped templates cannot drift from the runners that re-check them."""
    canonical = {
        SERVICE_STATUS_TOOL_NAME: SERVICE_STATUS_TOOL,
        PACKAGE_LIST_TOOL_NAME: PACKAGE_LIST_TOOL,
        GIT_LOG_TOOL_NAME: GIT_LOG_TOOL,
        GIT_DIFF_TOOL_NAME: GIT_DIFF_TOOL,
        GIT_SHOW_TOOL_NAME: GIT_SHOW_TOOL,
    }
    for name, expected in canonical.items():
        shipped = tool_named(document, name)
        assert shipped == json.loads(json.dumps(expected)), name


def test_argv_templates_are_terminator_guarded(document: dict[str, Any]) -> None:
    """Every placeholder follows a ``--`` and every template is a string list."""
    for raw in tools(document):
        execution = raw["exec"]
        if execution["kind"] != "argv":
            continue
        argv = execution["argv"]
        assert all(isinstance(item, str) for item in argv)
        slot_items = [
            index
            for index, item in enumerate(argv)
            if re.search(r"\{[A-Za-z_][A-Za-z0-9_-]*\}", item)
        ]
        if slot_items:
            assert "--" in argv, f"{raw['name']}: argv must include a terminator"
        for index in slot_items:
            assert "--" in argv[:index], f"{raw['name']}: placeholder before --"


def test_argv_templates_contain_no_write_verbs(document: dict[str, Any]) -> None:
    """No allowlisted command is asked to change system state."""
    for raw in tools(document):
        execution = raw["exec"]
        if execution["kind"] != "argv":
            continue
        tokens = {item for item in execution["argv"] if not item.startswith("--property=")}
        assert tokens & WRITE_TOKENS == set(), raw["name"]


# ---------------------------------------------------------------------------
# Policy and limits
# ---------------------------------------------------------------------------


def test_policy_defaults_match_the_plan(document: dict[str, Any]) -> None:
    """The deny globs, env patterns and symlink policy are the published set."""
    policy = document["policy"]
    assert policy["symlink_policy"] == "deny-any-component"
    assert policy["require_regular_file_for_read"] is True
    assert policy["deny_when_running_as_root"] is True
    assert policy["output_sanitize"] == {"strip_control_chars": True}
    assert policy["child_env"] == {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}
    assert policy["binary_allowlist"] == list(EXPECTED_BINARY_ALLOWLIST)
    assert policy["denied_env_patterns"] == [
        "*KEY*",
        "*TOKEN*",
        "*SECRET*",
        "*PASSW*",
        "*CRED*",
        "*SESSION*",
        "*AUTH*",
        "*PROXY*",
    ]
    assert policy["allowed_roots"] == [
        "~",
        "{cwd}",
        "/etc",
        "/usr/share",
        "/opt",
        "/proc",
        "/usr/bin",
        "/usr/sbin",
    ]


def test_denied_paths_cover_the_plan_secret_set(document: dict[str, Any]) -> None:
    """Each published deny family is present, so the policy is not weakened."""
    denied = set(document["policy"]["denied_paths"])
    required = {
        "**/.ssh/**",
        "**/.gnupg/**",
        "**/.aws/**",
        "**/.kube/config",
        "**/.docker/config.json",
        "**/.netrc",
        "**/.git-credentials",
        "**/.npmrc",
        "**/.pypirc",
        "**/.env",
        "/etc/shadow*",
        "/etc/gshadow*",
        "/etc/sudoers*",
        "/etc/sudoers.d/**",
        "/etc/ssl/private/**",
        "**/*.pem",
        "**/*.key",
        "**/*.p12",
        "**/*.pfx",
        "**/id_rsa*",
        "**/id_ed25519*",
        "**/id_ecdsa*",
        "/proc/**/environ",
        "/proc/**/mem",
        "/proc/**/fd/**",
        "/proc/**/map_files/**",
        "/proc/kcore",
        "/proc/sysrq-trigger",
        "/dev/**",
    }
    assert required <= denied


def test_child_path_never_names_a_merged_usr_symlink(document: dict[str, Any]) -> None:
    """``/bin``, ``/sbin`` and ``/lib`` must never appear in the child PATH."""
    entries = document["policy"]["child_env"]["PATH"].split(":")
    assert entries == ["/usr/bin", "/usr/sbin"]
    assert not {"/bin", "/sbin", "/lib", "/lib64"} & set(entries)


def test_allowed_roots_expand_without_placeholders(catalog: Catalog) -> None:
    """The loader turns ``~``/``{cwd}`` into symlink-free absolute roots."""
    roots = catalog.policy.allowed_roots
    assert roots
    for root in roots:
        assert os.path.isabs(root)
        assert root != "/"
        assert "~" not in root
        assert "{cwd}" not in root
    assert os.getcwd() in roots
    assert os.path.expanduser("~") in roots


def test_limit_defaults_are_the_closed_plan_set(document: dict[str, Any]) -> None:
    """``limits_defaults`` is exactly section 5.4 plus section 2.4, no extra key."""
    assert document["limits_defaults"] == EXPECTED_LIMIT_DEFAULTS


def test_per_tool_limits_never_widen_a_default(document: dict[str, Any]) -> None:
    """A per-tool limit may only lower the matching default."""
    defaults = document["limits_defaults"]
    for raw in tools(document):
        for key, value in raw.get("limits", {}).items():
            assert key in defaults
            assert value <= defaults[key], f"{raw['name']}.{key}"


def test_argv_tools_have_timeouts_and_native_tools_deadlines(
    document: dict[str, Any],
) -> None:
    """The kind-restricted limit keys hold beyond what the schema checks."""
    for raw in tools(document):
        limits = raw.get("limits", {})
        if raw["exec"]["kind"] == "argv":
            assert "deadline_seconds" not in limits
        else:
            assert "timeout_seconds" not in limits


# ---------------------------------------------------------------------------
# Declared returns contract and model projection
# ---------------------------------------------------------------------------


def test_every_tool_declares_a_valid_returns_contract(document: dict[str, Any]) -> None:
    """``returns`` is a real JSON Schema with non-empty required properties."""
    for raw in tools(document):
        returns = raw["returns"]
        Draft202012Validator.check_schema(returns)
        assert returns["required"]
        assert set(returns["required"]) <= set(returns["properties"])
        assert returns.get("additionalProperties") is False


def test_openai_projection_has_one_function_per_tool(catalog: Catalog) -> None:
    """The model payload names every capability and leaks no exec detail."""
    projected = catalog.to_openai_tools()
    assert len(projected) == 23
    assert [entry["function"]["name"] for entry in projected] == list(EXPECTED_TOOL_NAMES)
    for entry in projected:
        assert set(entry) == {"type", "function"}
        assert entry["type"] == "function"
        function = entry["function"]
        assert set(function) == {"name", "description", "parameters"}
        serialized = json.dumps(function)
        assert '"handler"' not in serialized
        assert '"binary"' not in serialized
        assert '"argv"' not in serialized


# ---------------------------------------------------------------------------
# End-to-end dispatch through the shipped document
# ---------------------------------------------------------------------------


def test_disk_usage_default_is_reachable_through_the_shipped_catalog(
    catalog: Catalog,
) -> None:
    """A no-argument call uses the expanded ``{cwd}`` default and succeeds.

    This is the smallest end-to-end proof that the assembled document is not
    just schema-valid: the default survives loading, the policy accepts it, the
    handler id resolves, and the envelope comes back ``ok``.
    """
    executor = Executor(catalog, build_registry(), geteuid=lambda: 1000)
    envelope = executor.dispatch("disk_usage", {})
    assert envelope.ok is True
    assert isinstance(envelope.data, Mapping)
    assert envelope.data["path"] == os.getcwd()
    assert envelope.data["total_bytes"] > 0
    assert envelope.meta.skipped == 0
    assert envelope.meta.errors == 0
