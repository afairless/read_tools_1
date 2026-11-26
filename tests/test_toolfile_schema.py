"""Tests for ``tools/toolfile.schema.json`` (plan section 5.6, TODO row 3).

The schema publishes only the constraints that JSON Schema can actually
enforce. Cross-object rules (limits above defaults, binary allowlist
membership, argv slot terminators, slot/parameter validator agreement,
``cwd_slot`` agreement, allowed-root safety) belong to ``tools/lint_catalog.py``
(TODO row 4) and are deliberately absent here.

Fixtures live in ``tests/fixtures/catalog/``. Every ``invalid_*.json`` file is a
copy of a valid document with exactly one mutation, so a fixture that starts
passing is a real regression rather than an accident of a hand-written blob.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "tools" / "toolfile.schema.json"
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "catalog"

#: Validator names declared by plan section 7.2 and v1.1 section 3.2. The
#: schema's ``x-validator`` enum must match this set exactly: the executor
#: refuses to dispatch anything else, and the catalog loader refuses such a
#: file.
DECLARED_VALIDATORS = {
    "sandboxed-path",
    "glob-pattern",
    "systemd-unit-name",
    "env-name",
    "bounded-int",
    "query-string",
    "enum-token",
    "git-revision",
    "repo-relative-path",
    "table-identifier",
}

#: (fixture, expected instance path, message fragment). Together the pair proves
#: the rejection names where the offending value lives and what is wrong with
#: it, which is what an operator needs from ``E_INVALID_CATALOG``.
NEGATIVE_CASES: tuple[tuple[str, str, str], ...] = (
    # Unknown keys at every level: additionalProperties: false, plan 5.6 row 1.
    ("invalid_unknown_key_top_level.json", "$", "'extra_top_level'"),
    ("invalid_unknown_key_catalog.json", "$.catalog", "'version'"),
    ("invalid_unknown_key_policy.json", "$.policy", "'allow_all'"),
    ("invalid_unknown_key_limits_defaults.json", "$.limits_defaults", "'max_seconds'"),
    ("invalid_unknown_key_tool.json", "$.tools[0]", "'danger'"),
    ("invalid_unknown_key_exec.json", "$.tools[0].exec", "'shell'"),
    ("invalid_unknown_key_slot.json", "$.tools[0].exec.slots.unit", "'optional'"),
    ("invalid_unknown_key_parameters.json", "$.tools[0].parameters", "'patternProperties'"),
    (
        "invalid_unknown_key_parameter_schema.json",
        "$.tools[0].parameters.properties.path",
        "'format'",
    ),
    ("invalid_unknown_key_returns.json", "$.tools[0].returns", "'definitions'"),
    # A shell key cannot appear anywhere (plan 5.6 row 3).
    ("invalid_shell_key_top_level.json", "$", "'shell'"),
    # read_only is const true (plan 5.6 row 6).
    ("invalid_read_only_false.json", "$.tools[0].read_only", "True was expected"),
    # Forbidden parameter names (plan 5.6 row 5, belt-and-braces with the linter).
    ("invalid_forbidden_param_name.json", "$.tools[0].parameters.properties", "'command'"),
    # exec.kind is an enum (plan 5.6 row 2).
    ("invalid_exec_kind.json", "$.tools[0].exec", "'shell'"),
    # exec.argv items are strings (plan 5.6 row 4).
    ("invalid_argv_item_not_string.json", "$.tools[0].exec.argv[2]", "not of type 'string'"),
    # x-validator is a known name (plan 5.6 row 7).
    (
        "invalid_unknown_x_validator.json",
        "$.tools[0].parameters.properties.path['x-validator']",
        "'shell-string'",
    ),
    # limits keys are a closed set (plan 5.6 row 8).
    ("invalid_unknown_limits_key.json", "$.tools[0].limits", "'max_seconds'"),
    # timeout_seconds is forbidden on a native tool (plan 5.6 row 8, if/then).
    ("invalid_timeout_on_native.json", "$.tools[0].limits", "'timeout_seconds'"),
    # deadline_seconds is forbidden on an argv tool (plan 5.6 row 8, if/then).
    ("invalid_deadline_on_argv.json", "$.tools[0].limits", "'deadline_seconds'"),
)

VALID_CASES: tuple[str, ...] = ("valid_minimal.json", "valid_argv.json")


def load_json(path: Path) -> Any:
    """Load one JSON document as-is (no defaults, no normalisation)."""
    return json.loads(path.read_text(encoding="utf-8"))


def make_validator() -> Draft202012Validator:
    """Build the published schema's draft 2020-12 validator."""
    schema = load_json(SCHEMA_PATH)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def error_lines(error: ValidationError) -> list[str]:
    """Flatten a validation error and its context into ``path: message`` lines.

    ``oneOf`` and ``allOf``/``if``/``then`` wrap the interesting error in a
    context list, and the useful message is always a child. Flattening keeps the
    assertions in this module independent of jsonschema's ``best_match``
    heuristics, which are allowed to change between releases.
    """
    lines = [f"{error.json_path}: {error.message}"]
    for child in error.context:
        lines.extend(error_lines(child))
    return lines


def test_schema_is_valid_against_the_draft_2020_12_metaschema() -> None:
    """The published schema is itself a valid draft 2020-12 schema."""
    make_validator()


def test_schema_declares_draft_2020_12() -> None:
    """The dialect is pinned in the document rather than assumed by the caller."""
    schema = load_json(SCHEMA_PATH)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


@pytest.mark.parametrize("name", VALID_CASES)
def test_valid_fixture_is_accepted(name: str) -> None:
    """A complete catalog document validates, for both exec kinds."""
    validator = make_validator()
    errors = [
        line
        for error in validator.iter_errors(load_json(FIXTURE_DIR / name))
        for line in error_lines(error)
    ]
    assert errors == []


@pytest.mark.parametrize("name", VALID_CASES)
def test_valid_fixture_round_trips_through_json(name: str) -> None:
    """Fixtures are plain JSON data, so a non-Python consumer can reuse them."""
    document = load_json(FIXTURE_DIR / name)
    assert json.loads(json.dumps(document)) == document


@pytest.mark.parametrize("name", VALID_CASES)
def test_max_document_bytes_is_accepted_in_the_tool_limit_set(name: str) -> None:
    """The v1.1 limit key is valid in ``limits_defaults`` and per-tool limits (§2.4)."""
    document = load_json(FIXTURE_DIR / name)
    document["limits_defaults"]["max_document_bytes"] = 33554432
    document["tools"][0]["limits"] = {"max_document_bytes": 16777216}
    validator = make_validator()
    errors = [line for error in validator.iter_errors(document) for line in error_lines(error)]
    assert errors == []


def test_argv_exec_accepts_a_string_cwd_slot() -> None:
    """The v1.1 section 3.1 field is an optional string on argv tools only."""
    document = load_json(FIXTURE_DIR / "valid_argv.json")
    document["tools"][0]["exec"]["cwd_slot"] = "unit"

    validator = make_validator()
    errors = [line for error in validator.iter_errors(document) for line in error_lines(error)]
    assert errors == []


def test_argv_exec_refuses_a_non_string_cwd_slot() -> None:
    """A non-string slot name is structural damage, not a linter question."""
    document = load_json(FIXTURE_DIR / "valid_argv.json")
    document["tools"][0]["exec"]["cwd_slot"] = 5

    validator = make_validator()
    lines = [line for error in validator.iter_errors(document) for line in error_lines(error)]
    assert any(line.startswith("$.tools[0].exec.cwd_slot: ") for line in lines), lines


def test_native_exec_does_not_accept_cwd_slot() -> None:
    """``cwd_slot`` belongs to ``argvExec``; a native tool has no child at all."""
    document = load_json(FIXTURE_DIR / "valid_minimal.json")
    document["tools"][0]["exec"]["cwd_slot"] = "path"

    validator = make_validator()
    lines = [line for error in validator.iter_errors(document) for line in error_lines(error)]
    assert any(line.startswith("$.tools[0].exec: ") for line in lines), lines


def test_validator_enum_matches_the_plan() -> None:
    """``x-validator`` accepts exactly the declared section 7.2 / v1.1 names."""
    schema = load_json(SCHEMA_PATH)
    assert set(schema["$defs"]["validatorName"]["enum"]) == DECLARED_VALIDATORS


def test_schema_never_uses_the_format_keyword() -> None:
    """``format`` is annotation-only and unknown formats are silently ignored (M5)."""
    offenders = [path for path, node in _walk(load_json(SCHEMA_PATH)) if "format" in node]
    assert offenders == []


def test_every_object_schema_closes_its_key_set() -> None:
    """Each object schema that declares ``properties`` also declares its key policy.

    This is the schema-level form of "no unknown keys at any level": a future
    edit that adds an object without ``additionalProperties`` fails here rather
    than silently accepting an unknown key.
    """
    offenders = [
        path
        for path, node in _walk(load_json(SCHEMA_PATH))
        if node.get("type") == "object"
        and "properties" in node
        and "additionalProperties" not in node
    ]
    assert offenders == []


def test_every_invalid_fixture_is_covered() -> None:
    """No negative fixture may sit in the tree untested."""
    on_disk = {path.name for path in FIXTURE_DIR.glob("invalid_*.json")}
    assert on_disk == {case[0] for case in NEGATIVE_CASES}


@pytest.mark.parametrize(("name", "instance_path", "fragment"), NEGATIVE_CASES)
def test_negative_fixture_is_rejected_with_the_offending_path(
    name: str, instance_path: str, fragment: str
) -> None:
    """Each expressible constraint is enforced by a rejection naming its location."""
    validator = make_validator()
    lines = [
        line
        for error in validator.iter_errors(load_json(FIXTURE_DIR / name))
        for line in error_lines(error)
    ]
    assert lines, f"{name} was accepted but must be rejected"
    expected_prefix = f"{instance_path}: "
    matching = [line for line in lines if line.startswith(expected_prefix)]
    assert matching, f"{name}: no error at {instance_path}; got {lines}"
    assert any(fragment in line for line in matching), (
        f"{name}: error at {instance_path} does not mention {fragment}; got {matching}"
    )


def _walk(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    """Return every ``(json-path, object)`` pair in a parsed schema document."""
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        found.append((path, node))
        for key, value in node.items():
            found.extend(_walk(value, f"{path}/{key}"))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            found.extend(_walk(value, f"{path}/{index}"))
    return found
