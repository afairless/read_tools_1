"""Tests for ``tools/lint_catalog.py`` (plan section 5.7, TODO row 4).

Every rule gets a negative fixture under ``tests/fixtures/catalog/lint/``, each
a copy of a valid document with exactly one mutation, so a fixture that starts
passing is a regression rather than an accident. Rules whose input is
machine-dependent (allowed-root symlinks, missing roots) and rules the schema
already rejects structurally are also exercised through bean-shaped mutations
built in ``tmp_path`` or in memory.

The linter is imported as ``tools.lint_catalog``: ``tools`` is an implicit
namespace package and ``pyproject.toml`` puts the repository root on pytest's
``pythonpath``. ``tools/tools.json`` does not exist yet, so only fixtures are
linted here; ``scripts/check.sh`` starts linting the real catalog once row 26
adds it.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from tools.lint_catalog import (
    EXPECTED_TOOL_COUNT,
    LIMIT_KEYS,
    Violation,
    lint_catalog,
    main,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "catalog"
LINT_FIXTURE_DIR = FIXTURE_DIR / "lint"

#: Every code enumerated by plan section 5.7. The test suite fails if the
#: implementation drops one or invents a code the plan does not publish.
PLAN_CODES = frozenset(
    {
        "L_LIMIT_EXCEEDS_DEFAULT",
        "L_LIMIT_KEY_UNKNOWN",
        "L_BINARY_NOT_ALLOWLISTED",
        "L_SLOT_WITHOUT_TERMINATOR",
        "L_SLOT_VALIDATOR_MISMATCH",
        "L_CWD_SLOT_INVALID",
        "L_FORBIDDEN_PARAM_NAME",
        "L_ROOT_UNSAFE",
        "L_TOOL_COUNT_MISMATCH",
        "L_READ_ONLY_FALSE",
        "L_DUPLICATE_TOOL_NAME",
    }
)

#: (fixture, expected tool count, code, exact instance path). The expected
#: count is part of the fixture contract because a negative fixture for a
#: per-tool rule must not also trip L_TOOL_COUNT_MISMATCH.
NEGATIVE_CASES: tuple[tuple[str, int, str, str], ...] = (
    (
        "invalid_l_limit_exceeds_default.json",
        1,
        "L_LIMIT_EXCEEDS_DEFAULT",
        "$.tools[0].limits.timeout_seconds",
    ),
    (
        "invalid_l_limit_key_unknown.json",
        1,
        "L_LIMIT_KEY_UNKNOWN",
        "$.tools[0].limits.max_seconds",
    ),
    (
        "invalid_l_binary_not_allowlisted.json",
        1,
        "L_BINARY_NOT_ALLOWLISTED",
        "$.tools[0].exec.binary",
    ),
    (
        "invalid_l_slot_without_terminator.json",
        1,
        "L_SLOT_WITHOUT_TERMINATOR",
        "$.tools[0].exec.argv[4]",
    ),
    (
        "invalid_l_slot_validator_mismatch.json",
        1,
        "L_SLOT_VALIDATOR_MISMATCH",
        "$.tools[0].exec.slots.unit.validator",
    ),
    (
        "invalid_l_cwd_slot_invalid.json",
        1,
        "L_CWD_SLOT_INVALID",
        "$.tools[0].exec.cwd_slot",
    ),
    (
        "invalid_l_forbidden_param_name.json",
        1,
        "L_FORBIDDEN_PARAM_NAME",
        "$.tools[0].parameters.properties.command",
    ),
    ("invalid_l_root_unsafe.json", 1, "L_ROOT_UNSAFE", "$.policy.allowed_roots[0]"),
    ("invalid_l_tool_count_mismatch.json", 1, "L_TOOL_COUNT_MISMATCH", "$.tools"),
    ("invalid_l_read_only_false.json", 1, "L_READ_ONLY_FALSE", "$.tools[0].read_only"),
    (
        "invalid_l_duplicate_tool_name.json",
        2,
        "L_DUPLICATE_TOOL_NAME",
        "$.tools[1].name",
    ),
)

VALID_CASES: tuple[str, ...] = ("valid_minimal.json", "valid_argv.json")


def load_json(path: Path) -> Any:
    """Load one JSON document as-is (no defaults, no normalisation)."""
    return json.loads(path.read_text(encoding="utf-8"))


def fixture(name: str) -> dict[str, Any]:
    """Return a deep copy of one shared valid catalog fixture."""
    document: dict[str, Any] = copy.deepcopy(load_json(FIXTURE_DIR / name))
    return document


def codes_and_paths(document: dict[str, Any], expected_count: int) -> list[tuple[str, str]]:
    """Lint ``document`` and project violations into comparable pairs."""
    return [
        (violation.code, violation.path)
        for violation in lint_catalog(document, expected_tool_count=expected_count)
    ]


@pytest.mark.parametrize("name", VALID_CASES)
def test_valid_fixture_has_no_violations(name: str) -> None:
    """A schema-valid native or argv catalog is linter-clean."""
    assert lint_catalog(load_json(FIXTURE_DIR / name), expected_tool_count=1) == []


def test_default_expected_tool_count_matches_the_shipped_catalog() -> None:
    """The shipped count is enforced unless a caller overrides it."""
    assert EXPECTED_TOOL_COUNT == 20


def test_valid_fixture_is_rejected_at_the_default_tool_count() -> None:
    """The default count is real: a one-tool document is not the shipped catalog."""
    violations = lint_catalog(load_json(FIXTURE_DIR / "valid_minimal.json"))
    assert [(violation.code, violation.path) for violation in violations] == [
        ("L_TOOL_COUNT_MISMATCH", "$.tools")
    ]
    assert "expected 20" in violations[0].message


@pytest.mark.parametrize(("name", "expected_count", "code", "path"), NEGATIVE_CASES)
def test_negative_fixture_yields_exactly_its_one_code(
    name: str, expected_count: int, code: str, path: str
) -> None:
    """Each fixture reproduces exactly one published rule at a named location."""
    document = load_json(LINT_FIXTURE_DIR / name)
    violations = lint_catalog(document, expected_tool_count=expected_count)
    assert [(violation.code, violation.path) for violation in violations] == [(code, path)]
    assert violations[0].message


def test_negative_fixtures_cover_every_plan_code_exactly_once() -> None:
    """One negative fixture per L_* code, no code left untested and no extras."""
    fixture_codes = [case[2] for case in NEGATIVE_CASES]
    assert set(fixture_codes) == PLAN_CODES
    assert len(fixture_codes) == len(PLAN_CODES)


def test_no_lint_fixture_is_left_untested() -> None:
    """No ``invalid_l_*.json`` file may sit in the tree without a test case."""
    on_disk = {path.name for path in LINT_FIXTURE_DIR.glob("invalid_l_*.json")}
    assert on_disk == {case[0] for case in NEGATIVE_CASES}


def test_violation_projects_to_the_published_json_shape() -> None:
    """The machine-readable form is exactly ``{code, path, message}``."""
    violation = Violation(code="L_ROOT_UNSAFE", path="$.policy.allowed_roots[0]", message="root")
    assert violation.to_dict() == {
        "code": "L_ROOT_UNSAFE",
        "path": "$.policy.allowed_roots[0]",
        "message": "root",
    }
    assert json.loads(json.dumps(violation.to_dict())) == violation.to_dict()


def test_limit_key_set_matches_plan_section_5_4_and_section_2_4() -> None:
    """The closed set is the nine v2 keys plus v1.1's ``max_document_bytes``."""
    assert {
        "max_output_bytes",
        "max_input_bytes",
        "max_lines",
        "max_entries",
        "max_visited",
        "max_depth",
        "max_matches",
        "deadline_seconds",
        "timeout_seconds",
        "max_document_bytes",
    } == LIMIT_KEYS


def test_limit_equal_to_default_is_allowed() -> None:
    """Only *higher* per-tool limits are rejected; equality is a valid override."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["limits"] = {
        "max_output_bytes": document["limits_defaults"]["max_output_bytes"]
    }
    assert lint_catalog(document, expected_tool_count=1) == []


def test_max_document_bytes_equal_to_default_is_allowed() -> None:
    """The v1.1 key is recognised in both ``limits_defaults`` and tool limits."""
    document = fixture("valid_minimal.json")
    document["limits_defaults"]["max_document_bytes"] = 33554432
    document["tools"][0]["limits"] = {"max_document_bytes": 16777216}
    assert lint_catalog(document, expected_tool_count=1) == []


def test_max_document_bytes_above_default_is_reported() -> None:
    """The exceeds-default rule applies to the new key like any other cap."""
    document = fixture("valid_minimal.json")
    document["limits_defaults"]["max_document_bytes"] = 33554432
    document["tools"][0]["limits"] = {"max_document_bytes": 33554433}
    assert codes_and_paths(document, 1) == [
        ("L_LIMIT_EXCEEDS_DEFAULT", "$.tools[0].limits.max_document_bytes")
    ]


def test_unknown_limit_key_in_defaults_is_reported() -> None:
    """The closed key set applies to ``limits_defaults`` as well as tool limits."""
    document = fixture("valid_minimal.json")
    document["limits_defaults"]["max_seconds"] = 5
    assert codes_and_paths(document, 1) == [
        ("L_LIMIT_KEY_UNKNOWN", "$.limits_defaults.max_seconds")
    ]


def test_non_integer_limit_is_left_to_the_schema() -> None:
    """A wrongly typed limit must not make the linter raise or guess a comparison."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["limits"]["max_output_bytes"] = "huge"
    assert lint_catalog(document, expected_tool_count=1) == []


def test_relative_allowed_root_is_unsafe() -> None:
    """Allowed roots must be absolute after ``{cwd}``/``~`` expansion."""
    document = fixture("valid_minimal.json")
    document["policy"]["allowed_roots"] = ["relative/path"]
    assert codes_and_paths(document, 1) == [("L_ROOT_UNSAFE", "$.policy.allowed_roots[0]")]


def test_missing_allowed_root_is_unsafe(tmp_path: Path) -> None:
    """A root the walker cannot inspect cannot be proven symlink-free."""
    document = fixture("valid_minimal.json")
    document["policy"]["allowed_roots"] = [str(tmp_path / "absent")]
    assert codes_and_paths(document, 1) == [("L_ROOT_UNSAFE", "$.policy.allowed_roots[0]")]


def test_symlinked_allowed_root_is_unsafe(tmp_path: Path) -> None:
    """A root that is itself a symlink is refused, matching the path policy."""
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    document = fixture("valid_minimal.json")
    document["policy"]["allowed_roots"] = [str(link)]
    violations = lint_catalog(document, expected_tool_count=1)
    assert [violation.code for violation in violations] == ["L_ROOT_UNSAFE"]
    assert "symlink" in violations[0].message


def test_allowed_root_with_symlinked_component_is_unsafe(tmp_path: Path) -> None:
    """A symlink anywhere in the root's own prefix is unsafe, not just the leaf."""
    target = tmp_path / "real"
    (target / "sub").mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    document = fixture("valid_minimal.json")
    document["policy"]["allowed_roots"] = [str(link / "sub")]
    violations = lint_catalog(document, expected_tool_count=1)
    assert [violation.code for violation in violations] == ["L_ROOT_UNSAFE"]
    assert "symlink" in violations[0].message


def test_slot_source_must_be_a_required_parameter() -> None:
    """An optional parameter cannot fill an argv slot: the template assumes presence."""
    document = fixture("valid_argv.json")
    document["tools"][0]["parameters"]["required"] = []
    assert codes_and_paths(document, 1) == [
        ("L_SLOT_VALIDATOR_MISMATCH", "$.tools[0].exec.slots.unit.from")
    ]


def test_slot_source_must_name_an_existing_parameter() -> None:
    """A ``from`` that names no parameter fails both halves of the agreement rule."""
    document = fixture("valid_argv.json")
    document["tools"][0]["exec"]["slots"]["unit"]["from"] = "missing"
    assert codes_and_paths(document, 1) == [
        ("L_SLOT_VALIDATOR_MISMATCH", "$.tools[0].exec.slots.unit.from"),
        ("L_SLOT_VALIDATOR_MISMATCH", "$.tools[0].exec.slots.unit.validator"),
    ]


def test_slot_without_from_is_reported() -> None:
    """A slot object with no ``from`` cannot be validated and is rejected."""
    document = fixture("valid_argv.json")
    del document["tools"][0]["exec"]["slots"]["unit"]["from"]
    assert codes_and_paths(document, 1) == [
        ("L_SLOT_VALIDATOR_MISMATCH", "$.tools[0].exec.slots.unit.from")
    ]


def test_placeholder_before_the_terminator_is_reported() -> None:
    """Ordering matters: a ``--`` after the placeholder does not protect it."""
    document = fixture("valid_argv.json")
    document["tools"][0]["exec"]["argv"] = ["show", "{unit}", "--"]
    assert codes_and_paths(document, 1) == [
        ("L_SLOT_WITHOUT_TERMINATOR", "$.tools[0].exec.argv[1]")
    ]


def test_multiple_placeholders_after_one_terminator_are_allowed() -> None:
    """A single ``--`` before the first placeholder covers every later one."""
    document = fixture("valid_argv.json")
    document["tools"][0]["exec"]["argv"] = ["show", "--", "{unit}", "{unit}"]
    assert lint_catalog(document, expected_tool_count=1) == []


def cwd_slot_document() -> dict[str, Any]:
    """Return the argv fixture with a well-formed ``cwd_slot`` declaration."""
    document = fixture("valid_argv.json")
    execution = document["tools"][0]["exec"]
    del execution["cwd"]
    execution["cwd_slot"] = "unit"
    execution["slots"]["unit"]["validator"] = "sandboxed-path"
    document["tools"][0]["parameters"]["properties"]["unit"]["x-validator"] = "sandboxed-path"
    return document


def test_a_well_formed_cwd_slot_is_accepted() -> None:
    """A slot naming the required sandboxed-path parameter is clean."""
    assert codes_and_paths(cwd_slot_document(), 1) == []


def not_required(document: dict[str, Any]) -> None:
    """Drop ``unit`` from ``required`` (and the slot rule it would also trip)."""
    document["tools"][0]["parameters"]["required"] = []
    del document["tools"][0]["exec"]["slots"]


def wrong_validator(document: dict[str, Any]) -> None:
    """Point the parameter and its slot at a non-path validator."""
    document["tools"][0]["parameters"]["properties"]["unit"]["x-validator"] = "enum-token"
    document["tools"][0]["exec"]["slots"]["unit"]["validator"] = "enum-token"


def test_cwd_slot_and_cwd_are_mutually_exclusive() -> None:
    """A tool may not declare a literal cwd and a slot at the same time (F18)."""
    document = cwd_slot_document()
    document["tools"][0]["exec"]["cwd"] = "/"

    assert codes_and_paths(document, 1) == [("L_CWD_SLOT_INVALID", "$.tools[0].exec.cwd_slot")]


@pytest.mark.parametrize(
    "mutate",
    [
        not_required,
        wrong_validator,
        lambda document: document["tools"][0]["exec"].__setitem__("cwd_slot", "missing"),
    ],
    ids=["not-required", "wrong-validator", "unknown-parameter"],
)
def test_cwd_slot_must_name_a_required_sandboxed_path_parameter(
    mutate: Any,
) -> None:
    """Every way of pointing ``cwd_slot`` at the wrong parameter is reported."""
    document = cwd_slot_document()
    mutate(document)

    assert codes_and_paths(document, 1) == [("L_CWD_SLOT_INVALID", "$.tools[0].exec.cwd_slot")]


def test_non_string_cwd_slot_does_not_crash_the_linter() -> None:
    """Structural damage is the schema's job; the linter still reports it."""
    document = cwd_slot_document()
    document["tools"][0]["exec"]["cwd_slot"] = 5

    assert codes_and_paths(document, 1) == [("L_CWD_SLOT_INVALID", "$.tools[0].exec.cwd_slot")]


@pytest.mark.parametrize(
    "name", ["command", "cmd", "args", "arguments", "flags", "options", "extra_args"]
)
def test_forbidden_parameter_names_are_reported(name: str) -> None:
    """Belt-and-braces with the schema: the linter refuses the same seven shapes."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["parameters"]["properties"][name] = {"type": "string"}
    assert codes_and_paths(document, 1) == [
        ("L_FORBIDDEN_PARAM_NAME", f"$.tools[0].parameters.properties.{name}")
    ]


def test_similar_but_allowed_parameter_name_is_accepted() -> None:
    """The rule is anchored: ``commands`` is not ``command``."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["parameters"]["properties"]["commands"] = {"type": "string"}
    assert lint_catalog(document, expected_tool_count=1) == []


def test_binary_membership_follows_the_policy_allowlist() -> None:
    """Removing the binary from the policy allowlist makes the tool unsafe."""
    document = fixture("valid_argv.json")
    document["policy"]["binary_allowlist"] = ["rpm"]
    assert codes_and_paths(document, 1) == [("L_BINARY_NOT_ALLOWLISTED", "$.tools[0].exec.binary")]


def test_non_string_argv_item_does_not_crash_the_linter() -> None:
    """Structural damage is the schema's job; the linter must remain total."""
    document = fixture("valid_argv.json")
    document["tools"][0]["exec"]["argv"].append(7)
    assert lint_catalog(document, expected_tool_count=1) == []


def test_empty_document_reports_only_the_tool_count() -> None:
    """A missing document body is a (zero-tool) catalog, not a traceback."""
    assert [(violation.code, violation.path) for violation in lint_catalog({})] == [
        ("L_TOOL_COUNT_MISMATCH", "$.tools")
    ]


def test_missing_read_only_is_reported() -> None:
    """Absent ``read_only`` is not an implicit true; it is an unsafe declaration."""
    document = fixture("valid_minimal.json")
    del document["tools"][0]["read_only"]
    assert codes_and_paths(document, 1) == [("L_READ_ONLY_FALSE", "$.tools[0].read_only")]


def test_duplicate_name_message_names_the_first_occurrence() -> None:
    """The duplicate finding points at the first declaration, not only the second."""
    document = fixture("valid_minimal.json")
    document["tools"].append(copy.deepcopy(document["tools"][0]))
    violations = lint_catalog(document, expected_tool_count=2)
    assert [(violation.code, violation.path) for violation in violations] == [
        ("L_DUPLICATE_TOOL_NAME", "$.tools[1].name")
    ]
    assert "$.tools[0].name" in violations[0].message


def test_violations_are_deterministic() -> None:
    """Two runs over the same document produce identical findings in order."""
    document = load_json(LINT_FIXTURE_DIR / "invalid_l_duplicate_tool_name.json")
    first = lint_catalog(document, expected_tool_count=2)
    second = lint_catalog(document, expected_tool_count=2)
    assert first == second


def test_cli_returns_zero_and_prints_nothing_for_a_clean_catalog(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A clean fixture exits 0 with an empty stdout, which is what check.sh needs."""
    status = main([str(FIXTURE_DIR / "valid_minimal.json"), "--expected-tools", "1"])
    captured = capsys.readouterr()
    assert status == 0
    assert captured.out == ""
    assert captured.err == ""


def test_cli_prints_one_json_object_per_violation(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Each finding is a standalone JSON line so a non-Python consumer can parse it."""
    status = main(
        [
            str(LINT_FIXTURE_DIR / "invalid_l_duplicate_tool_name.json"),
            "--expected-tools",
            "2",
        ]
    )
    captured = capsys.readouterr()
    assert status == 1
    lines = captured.out.splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["code"] == "L_DUPLICATE_TOOL_NAME"
    assert set(payload) == {"code", "path", "message"}


def test_cli_default_tool_count_matches_the_shipped_catalog(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Without ``--expected-tools`` the CLI enforces the shipped catalog size."""
    status = main([str(FIXTURE_DIR / "valid_minimal.json")])
    captured = capsys.readouterr()
    assert status == 1
    assert "expected 20" in captured.out


def test_cli_missing_document_returns_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unreadable path is an operator error (exit 2), not a lint finding."""
    status = main([str(tmp_path / "absent.json")])
    captured = capsys.readouterr()
    assert status == 2
    assert "cannot read" in captured.err


def test_cli_invalid_json_returns_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Malformed JSON is an operator error, not a catalog violation."""
    path = tmp_path / "broken.json"
    path.write_text("{", encoding="utf-8")
    status = main([str(path)])
    captured = capsys.readouterr()
    assert status == 2
    assert "not valid JSON" in captured.err


def test_cli_non_object_document_returns_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A JSON array is not a catalog document; the CLI refuses it explicitly."""
    path = tmp_path / "array.json"
    path.write_text("[]", encoding="utf-8")
    status = main([str(path)])
    captured = capsys.readouterr()
    assert status == 2
    assert "must contain a JSON object" in captured.err


def test_cli_help_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    """``--help`` documents the expected-count override for non-v1 catalogs."""
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    assert "--expected-tools" in capsys.readouterr().out


def test_repository_root_is_the_project() -> None:
    """Guard the fixture path derivation against a moved test file."""
    assert (REPO_ROOT / "tools" / "lint_catalog.py").is_file()
