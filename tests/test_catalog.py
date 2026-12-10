"""Tests for ``src/read_tools/catalog.py`` (plan sections 5.1, 5.6, 5.7, TODO row 8).

The loader is the only door a catalog document comes through: schema first,
then ``{cwd}``/``~`` expansion, then the linter, then version policy, then the
host cross-checks JSON Schema cannot express. These tests pin every stage and
prove the loader refuses every negative fixture produced by rows 3 and 4 — the
source plan's verification requirement for Step 5.

Fixtures live in ``tests/fixtures/catalog/``; the two ``valid_*.json`` files
declare one tool each, so fixture loads pass ``expected_tool_count=1``. The
production default (the sixteen v1 tools plus the v1.1 tools committed so far)
is exercised against the same file to prove the count rule is live.
"""

from __future__ import annotations

import copy
import json
import logging
import os
from pathlib import Path
from typing import Any

import pytest

from read_tools.catalog import (
    CWD_PLACEHOLDER,
    EXPECTED_TOOL_COUNT,
    REASON_ALLOWLIST,
    REASON_CWD_SLOT,
    REASON_DEFAULT,
    REASON_DUPLICATE,
    REASON_LINTER,
    REASON_PARSE,
    REASON_POLICY,
    REASON_READ,
    REASON_SCHEMA,
    REASON_SCHEMA_READ,
    REASON_STRUCTURE,
    REASON_VALIDATOR,
    REASON_VERSION,
    SUPPORTED_SCHEMA_VERSION,
    Catalog,
    CatalogError,
    CatalogTool,
    CatalogViolation,
    _check_allowlist_and_child_env,
    _check_cwd_slot,
    _check_unique_names,
    _default_problem,
    _json_equal,
    _json_path,
    _matches_json_type,
    _truncate,
    expand_placeholders,
    load_catalog,
)
from read_tools.envelope import ERROR_MESSAGES, ErrorCode
from read_tools.validate import VALIDATOR_NAMES

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "catalog"
LINT_DIR = FIXTURE_DIR / "lint"

INVALID_FIXTURES = sorted(FIXTURE_DIR.glob("invalid_*.json"))
INVALID_LINT_FIXTURES = sorted(LINT_DIR.glob("invalid_*.json"))


def fixture(name: str) -> dict[str, Any]:
    """Return a fresh parsed copy of a catalog fixture."""
    return json.loads((FIXTURE_DIR / name).read_text(encoding="utf-8"))


def load_fixture(name: str, **kwargs: Any) -> Catalog:
    """Load a one-tool fixture with the fixture-appropriate tool count."""
    kwargs.setdefault("expected_tool_count", 1)
    return load_catalog(FIXTURE_DIR / name, **kwargs)


def loaded(**kwargs: Any) -> Catalog:
    """Return the valid minimal catalog, loaded with its one-tool count."""
    return load_fixture("valid_minimal.json", **kwargs)


# ---------------------------------------------------------------------------
# The happy path and the projection
# ---------------------------------------------------------------------------


def test_valid_minimal_loads() -> None:
    """A schema- and linter-clean catalog becomes a dispatchable Catalog."""
    catalog = loaded()

    assert catalog.schema_version == SUPPORTED_SCHEMA_VERSION
    assert catalog.tool_names == ("read_file",)
    assert catalog.metadata["name"] == "read_tools"
    assert catalog.metadata["platforms"] == ["linux"]
    assert catalog.limits_defaults["max_output_bytes"] == 262144
    assert catalog.deny_when_running_as_root is True
    assert catalog.require_regular_file_for_read is True
    assert catalog.binary_allowlist == ("systemctl", "dpkg-query", "rpm", "pacman")
    assert catalog.denied_env_patterns == ("*KEY*", "*TOKEN*", "*SECRET*", "*PASSW*")
    assert catalog.child_env == {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}
    assert catalog.output_sanitize == {"strip_control_chars": True}


def test_valid_argv_loads_exec_fields() -> None:
    """An argv tool keeps its fixed template, slots and explicit child env."""
    catalog = load_fixture("valid_argv.json")
    tool = catalog.tools[0]

    assert tool.name == "service_status"
    assert tool.exec_kind == "argv"
    assert tool.binary == "systemctl"
    assert tool.handler is None
    assert tool.argv == (
        "show",
        "--no-pager",
        "--no-legend",
        "--property=LoadState,ActiveState,SubState",
        "--",
        "{unit}",
    )
    assert tool.slots == {"unit": {"from": "unit", "validator": "systemd-unit-name"}}
    assert tool.env == {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C", "SYSTEMD_PAGER": "cat"}
    assert tool.cwd == "/"
    assert tool.stdin == "devnull"
    assert tool.limits == {"max_output_bytes": 8192, "timeout_seconds": 3}


def test_native_tool_exposes_handler_and_returns() -> None:
    """A native tool's logical handler and returns contract survive the load."""
    catalog = loaded()
    tool = catalog.tool("read_file")

    assert tool is not None
    assert tool.exec_kind == "native"
    assert tool.handler == "filesystem.read_file"
    assert tool.argv == ()
    assert tool.slots == {}
    assert tool.returns is not None
    assert "content" in tool.returns["properties"]
    assert tool.limits == {"max_output_bytes": 262144, "max_lines": 2000}


def test_tool_lookup_is_exact_and_total() -> None:
    """Lookup is exact-match only and returns ``None`` rather than raising."""
    catalog = loaded()

    assert catalog.tool("read_file") is not None
    assert catalog.tool("read_file ") is None
    assert catalog.tool("READ_FILE") is None
    assert catalog.tool("absent") is None


def _without_private_keys(value: Any) -> Any:
    """Return ``value`` with every ``x-*`` key removed, at every depth (§3.1)."""
    if isinstance(value, dict):
        return {
            key: _without_private_keys(child)
            for key, child in value.items()
            if not key.startswith("x-")
        }
    if isinstance(value, list):
        return [_without_private_keys(child) for child in value]
    return value


def test_openai_projection_shape() -> None:
    """The projection is the OpenAI function payload, not the catalog object.

    It is also the disclosure fix: the payload equals the fixture parameters
    minus every ``x-*`` key, and nothing else differs (model projections plan
    §1.2). The fixture carries three ``x-validator`` annotations, so the
    subtraction is exercised rather than vacuous.
    """
    catalog = loaded()
    projection = catalog.to_openai_tools()

    assert len(projection) == 1
    entry = projection[0]
    assert entry["type"] == "function"
    assert set(entry["function"]) == {"name", "description", "parameters"}
    assert entry["function"]["name"] == "read_file"
    assert entry["function"]["description"] == catalog.tools[0].description

    source = fixture("valid_minimal.json")["tools"][0]["parameters"]
    parameters = entry["function"]["parameters"]
    assert "x-validator" in json.dumps(source)
    assert parameters == _without_private_keys(source)
    assert "x-validator" not in json.dumps(parameters)
    json.dumps(projection)  # JSON-serialisable by construction


def test_projection_round_trips_through_the_loader() -> None:
    """Projecting a reloaded document reproduces the same model payload."""
    catalog = loaded()
    reloaded = Catalog.from_document(catalog.document, expected_tool_count=1)

    assert reloaded.to_openai_tools() == catalog.to_openai_tools()


def test_projection_is_a_defensive_copy() -> None:
    """Mutating a projection must not reach the catalog or a later projection."""
    catalog = loaded()
    projection = catalog.to_openai_tools()
    projection[0]["function"]["parameters"]["properties"]["path"]["maxLength"] = 1
    projection[0]["function"]["name"] = "mutated"

    fresh = catalog.to_openai_tools()
    assert fresh[0]["function"]["name"] == "read_file"
    assert fresh[0]["function"]["parameters"]["properties"]["path"]["maxLength"] == 4096


def test_document_property_is_a_defensive_copy() -> None:
    """The source document is readable, but mutation cannot poison the catalog."""
    catalog = loaded()
    document = catalog.document
    document["tools"][0]["name"] = "changed"

    assert catalog.tool_names == ("read_file",)
    assert catalog.document["tools"][0]["name"] == "read_file"


# ---------------------------------------------------------------------------
# Placeholder expansion
# ---------------------------------------------------------------------------


def test_expand_placeholders_resolves_cwd_and_home() -> None:
    """Both spellings the plan allows are expanded, and nothing else changes."""
    assert expand_placeholders(CWD_PLACEHOLDER, "/work") == "/work"
    assert expand_placeholders("/a/{cwd}/b", "/work") == "/a//work/b"
    assert expand_placeholders("~/docs", "/work") == os.path.expanduser("~/docs")
    assert expand_placeholders("plain", "/work") == "plain"


def test_allowed_roots_are_expanded_on_load() -> None:
    """The checked-in document keeps placeholders; the loaded policy does not."""
    catalog = loaded(cwd=os.getcwd())

    assert CWD_PLACEHOLDER not in "".join(catalog.policy.allowed_roots)
    assert os.getcwd() in catalog.policy.allowed_roots
    assert os.path.expanduser("~") in catalog.policy.allowed_roots
    assert CWD_PLACEHOLDER not in str(catalog.document)


def test_path_default_is_expanded_on_load() -> None:
    """A ``sandboxed-path`` default uses ``{cwd}`` without leaking the placeholder."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["parameters"]["properties"]["path"]["default"] = CWD_PLACEHOLDER

    catalog = Catalog.from_document(document, expected_tool_count=1, cwd="/tmp")
    path_schema = catalog.tools[0].parameters["properties"]["path"]

    assert path_schema["default"] == "/tmp"


def test_non_path_default_keeps_its_braces() -> None:
    """Only ``sandboxed-path`` defaults expand; a query default is untouched."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["parameters"]["properties"]["path"]["default"] = CWD_PLACEHOLDER
    document["tools"][0]["parameters"]["properties"]["query"] = {
        "type": "string",
        "default": CWD_PLACEHOLDER,
    }

    catalog = Catalog.from_document(document, expected_tool_count=1, cwd="/tmp")

    assert catalog.tools[0].parameters["properties"]["query"]["default"] == CWD_PLACEHOLDER


def test_relative_cwd_is_resolved_before_expansion() -> None:
    """``cwd`` is absolute in the constructed policy even when given relatively."""
    catalog = loaded(cwd=".")

    assert os.path.isabs(catalog.policy.cwd)
    assert catalog.policy.cwd == os.getcwd()


# ---------------------------------------------------------------------------
# Version policy (plan section 5.1)
# ---------------------------------------------------------------------------


def test_major_version_mismatch_is_refused() -> None:
    """A different major version cannot be understood and must not load."""
    document = fixture("valid_minimal.json")
    document["schema_version"] = "2.0.0"

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_VERSION
    assert excinfo.value.code is ErrorCode.E_INVALID_CATALOG
    payload = excinfo.value.to_payload()
    assert payload.code is ErrorCode.E_INVALID_CATALOG
    assert payload.message == ERROR_MESSAGES[ErrorCode.E_INVALID_CATALOG]


def test_minor_version_mismatch_loads_with_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Same-major minor drift is compatible: load, and say so once."""
    document = fixture("valid_minimal.json")
    document["schema_version"] = "1.2.0"

    with caplog.at_level(logging.WARNING, logger="read_tools.catalog"):
        catalog = Catalog.from_document(document, expected_tool_count=1)

    assert catalog.schema_version == "1.2.0"
    assert "minor version" in caplog.text


def test_supported_version_loads_silently(caplog: pytest.LogCaptureFixture) -> None:
    """The checked-in fixtures declare exactly the loader's version (plan D18)."""
    assert fixture("valid_minimal.json")["schema_version"] == SUPPORTED_SCHEMA_VERSION

    with caplog.at_level(logging.WARNING, logger="read_tools.catalog"):
        catalog = loaded()

    assert catalog.schema_version == SUPPORTED_SCHEMA_VERSION
    assert caplog.text == ""


def test_v1_catalog_still_loads_with_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    """The v1 document keeps loading under the v1.1 loader, with the warning (D2)."""
    document = fixture("valid_minimal.json")
    document["schema_version"] = "1.0.0"

    with caplog.at_level(logging.WARNING, logger="read_tools.catalog"):
        catalog = Catalog.from_document(document, expected_tool_count=1)

    assert catalog.schema_version == "1.0.0"
    assert "minor version" in caplog.text


def test_patch_version_change_loads_silently(caplog: pytest.LogCaptureFixture) -> None:
    """A patch bump is a bug-fix document and has no compatibility signal."""
    document = fixture("valid_minimal.json")
    document["schema_version"] = "1.1.7"

    with caplog.at_level(logging.WARNING, logger="read_tools.catalog"):
        catalog = Catalog.from_document(document, expected_tool_count=1)

    assert catalog.schema_version == "1.1.7"
    assert caplog.text == ""


def test_non_string_version_is_refused_with_a_lax_schema(tmp_path: Path) -> None:
    """Version checks still defend a host that pins a permissive schema."""
    lax = _lax_schema(tmp_path)
    document = fixture("valid_minimal.json")
    document["schema_version"] = 1

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1, schema_path=lax)

    assert excinfo.value.reason == REASON_VERSION


def test_malformed_semver_is_refused_with_a_lax_schema(tmp_path: Path) -> None:
    """A non-SemVer string is a version failure, not an accidental load."""
    lax = _lax_schema(tmp_path)
    document = fixture("valid_minimal.json")
    document["schema_version"] = "1.0"

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1, schema_path=lax)

    assert excinfo.value.reason == REASON_VERSION


# ---------------------------------------------------------------------------
# Host validator set
# ---------------------------------------------------------------------------


def test_unimplemented_parameter_validator_is_refused() -> None:
    """A host that cannot run ``bounded-int`` must refuse the file (section 5.2)."""
    implemented = VALIDATOR_NAMES - {"bounded-int"}

    with pytest.raises(CatalogError) as excinfo:
        loaded(implemented_validators=implemented)

    assert excinfo.value.reason == REASON_VALIDATOR
    assert excinfo.value.path == "$.tools[0].parameters.properties.offset.x-validator"


def test_unimplemented_slot_validator_is_refused() -> None:
    """An argv slot validator the host lacks is refused before any dispatch."""
    implemented = VALIDATOR_NAMES - {"systemd-unit-name"}

    with pytest.raises(CatalogError) as excinfo:
        load_fixture("valid_argv.json", implemented_validators=implemented)

    assert excinfo.value.reason == REASON_VALIDATOR
    assert excinfo.value.path == "$.tools[0].exec.slots.unit.validator"


def test_all_plan_validators_are_implemented_by_default() -> None:
    """The default set is exactly the declared names of plans 7.2 and v1.1 3.2."""
    assert {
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
    } == VALIDATOR_NAMES
    loaded()
    load_fixture("valid_argv.json")


# ---------------------------------------------------------------------------
# Poisoned catalogs and every negative fixture from rows 3 and 4
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", INVALID_FIXTURES + INVALID_LINT_FIXTURES, ids=lambda p: p.name)
def test_every_negative_fixture_is_refused(path: Path) -> None:
    """The loader rejects every schema and linter fixture (plan Step 5 verify)."""
    with pytest.raises(CatalogError) as excinfo:
        load_catalog(path, expected_tool_count=1)

    assert excinfo.value.code is ErrorCode.E_INVALID_CATALOG
    assert excinfo.value.violations
    assert excinfo.value.reason in {REASON_SCHEMA, REASON_LINTER}


@pytest.mark.parametrize("name", ["valid_minimal.json", "valid_argv.json"])
def test_valid_fixtures_still_load(name: str) -> None:
    """A negative-only suite would pass if the loader rejected everything."""
    assert load_fixture(name).tool_names


def test_default_tool_count_is_twenty_three() -> None:
    """The production loader pins the shipped catalog size (v1.1 step 15)."""
    assert EXPECTED_TOOL_COUNT == 23
    with pytest.raises(CatalogError) as excinfo:
        load_catalog(FIXTURE_DIR / "valid_minimal.json")

    assert excinfo.value.reason == REASON_LINTER
    assert [violation.code for violation in excinfo.value.violations] == ["L_TOOL_COUNT_MISMATCH"]


def test_duplicate_tool_name_is_refused() -> None:
    """Two tools with one name would make dispatch ambiguous."""
    with pytest.raises(CatalogError) as excinfo:
        load_catalog(LINT_DIR / "invalid_l_duplicate_tool_name.json", expected_tool_count=2)

    assert excinfo.value.reason == REASON_LINTER
    assert [violation.code for violation in excinfo.value.violations] == ["L_DUPLICATE_TOOL_NAME"]


def test_allowed_root_filesystem_root_is_refused() -> None:
    """``allowed_roots: ["/"]`` would allow every absolute path (plan §10.2)."""
    document = fixture("valid_minimal.json")
    document["policy"]["allowed_roots"] = ["/"]

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_LINTER
    assert excinfo.value.violations[0].code == "L_ROOT_UNSAFE"


def test_allowed_root_symlink_is_refused(tmp_path: Path) -> None:
    """A root that is a symlink cannot be proven symlink-free (plan §10.2)."""
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    document = fixture("valid_minimal.json")
    document["policy"]["allowed_roots"] = [str(link)]

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_LINTER
    assert excinfo.value.violations[0].code == "L_ROOT_UNSAFE"


def test_slot_without_validator_is_refused() -> None:
    """A slot with no validator cannot be proven token-shaped (schema row 5.6)."""
    document = fixture("valid_argv.json")
    del document["tools"][0]["exec"]["slots"]["unit"]["validator"]

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_SCHEMA


def test_unsafe_argv_binary_is_refused() -> None:
    """``sudo`` and friends are refused by the binary allowlist rule."""
    document = fixture("valid_argv.json")
    document["tools"][0]["exec"]["binary"] = "sudo"

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_LINTER
    assert [violation.code for violation in excinfo.value.violations] == [
        "L_BINARY_NOT_ALLOWLISTED"
    ]


# ---------------------------------------------------------------------------
# Binary allowlist and child PATH cross-checks
# ---------------------------------------------------------------------------


def test_allowlist_entry_must_be_a_bare_name() -> None:
    """A path-shaped allowlist entry cannot name a program found on PATH."""
    document = fixture("valid_minimal.json")
    document["policy"]["binary_allowlist"] = ["/usr/bin/systemctl"]

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_ALLOWLIST
    assert excinfo.value.path == "$.policy.binary_allowlist[0]"


@pytest.mark.parametrize(
    "path_value", ["/bin:/usr/bin", "/sbin:/usr/bin", "/lib:/usr/bin", "/lib64:/usr/bin"]
)
def test_merged_usr_path_directories_are_refused(path_value: str) -> None:
    """``/bin``-style PATH entries would let ``command_available`` report a symlink."""
    document = fixture("valid_minimal.json")
    document["policy"]["child_env"]["PATH"] = path_value

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_POLICY
    assert excinfo.value.path == "$.policy.child_env.PATH[0]"


@pytest.mark.parametrize("path_value", [":/usr/bin", "usr/bin:/usr/sbin"])
def test_relative_or_empty_path_entries_are_refused(path_value: str) -> None:
    """An empty PATH entry means the cwd; a relative one is host-dependent."""
    document = fixture("valid_minimal.json")
    document["policy"]["child_env"]["PATH"] = path_value

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_POLICY


def test_allowlist_cross_check_runs_independently_of_the_linter() -> None:
    """Defence in depth: a non-allowlisted argv binary is refused here too."""
    document = fixture("valid_argv.json")
    document["tools"][0]["exec"]["binary"] = "sudo"
    document["policy"]["binary_allowlist"] = ["systemctl"]

    with pytest.raises(CatalogError) as excinfo:
        _check_allowlist_and_child_env(document)

    assert excinfo.value.reason == REASON_ALLOWLIST
    assert excinfo.value.path == "$.tools[0].exec.binary"


def test_unique_name_check_runs_independently_of_the_linter() -> None:
    """Defence in depth: two identically named tools are refused here too."""
    tool = CatalogTool.from_mapping(fixture("valid_minimal.json")["tools"][0])

    with pytest.raises(CatalogError) as excinfo:
        _check_unique_names([tool, tool])

    assert excinfo.value.reason == REASON_DUPLICATE


# ---------------------------------------------------------------------------
# exec.cwd_slot (v1.1 plan §3.1)
# ---------------------------------------------------------------------------


def cwd_slot_document() -> dict[str, Any]:
    """Return the argv fixture with a well-formed ``cwd_slot`` declaration."""
    document = fixture("valid_argv.json")
    execution = document["tools"][0]["exec"]
    del execution["cwd"]
    execution["cwd_slot"] = "unit"
    execution["slots"]["unit"]["validator"] = "sandboxed-path"
    document["tools"][0]["parameters"]["properties"]["unit"]["x-validator"] = "sandboxed-path"
    return document


def test_cwd_slot_loads_and_names_the_parameter(tmp_path: Path) -> None:
    """A well-formed slot survives the load and keeps its source parameter name."""
    document = cwd_slot_document()
    document["policy"]["allowed_roots"] = [str(tmp_path)]

    catalog = Catalog.from_document(document, expected_tool_count=1)

    tool = catalog.tools[0]
    assert tool.cwd_slot == "unit"
    assert tool.cwd is None
    assert tool.exec_kind == "argv"


def not_required(document: dict[str, Any]) -> None:
    """Drop ``unit`` from ``required`` (and the slot rule it would also trip)."""
    document["tools"][0]["parameters"]["required"] = []
    del document["tools"][0]["exec"]["slots"]


def wrong_validator(document: dict[str, Any]) -> None:
    """Point the parameter and its slot at a non-path validator."""
    document["tools"][0]["parameters"]["properties"]["unit"]["x-validator"] = "enum-token"
    document["tools"][0]["exec"]["slots"]["unit"]["validator"] = "enum-token"


@pytest.mark.parametrize(
    "mutate",
    [
        not_required,
        wrong_validator,
        lambda document: document["tools"][0]["exec"].__setitem__("cwd_slot", "missing"),
    ],
    ids=["not-required", "wrong-validator", "unknown-parameter"],
)
def test_invalid_cwd_slot_is_refused_at_load(mutate: Any) -> None:
    """The linter refuses a slot that does not name a required path parameter."""
    document = cwd_slot_document()
    mutate(document)

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_LINTER
    assert [violation.code for violation in excinfo.value.violations] == ["L_CWD_SLOT_INVALID"]


def test_cwd_and_cwd_slot_are_refused_at_load() -> None:
    """Declaring both a literal cwd and a slot is refused before dispatch (F18)."""
    document = cwd_slot_document()
    document["tools"][0]["exec"]["cwd"] = "/"

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_LINTER
    assert [violation.code for violation in excinfo.value.violations] == ["L_CWD_SLOT_INVALID"]


def test_cwd_slot_cross_check_runs_independently_of_the_linter() -> None:
    """Defence in depth: the loader refuses an invalid slot without the linter."""
    document = cwd_slot_document()
    document["tools"][0]["parameters"]["properties"]["unit"]["x-validator"] = "enum-token"

    with pytest.raises(CatalogError) as excinfo:
        _check_cwd_slot(document)

    assert excinfo.value.reason == REASON_CWD_SLOT
    assert excinfo.value.path == "$.tools[0].exec.cwd_slot"
    assert [violation.code for violation in excinfo.value.violations] == ["CWD_SLOT"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda document: document["tools"][0]["parameters"].__setitem__("required", []),
        lambda document: document["tools"][0]["parameters"]["properties"]["unit"].__setitem__(
            "x-validator", "enum-token"
        ),
        lambda document: document["tools"][0]["exec"].__setitem__("cwd_slot", "missing"),
        lambda document: document["tools"][0]["exec"].__setitem__("cwd_slot", 5),
    ],
    ids=["not-required", "wrong-validator", "unknown-parameter", "not-a-string"],
)
def test_cwd_slot_cross_check_refuses_every_bad_declaration(mutate: Any) -> None:
    """Each way ``cwd_slot`` can fail its contract is a ``cwd_slot`` refusal."""
    document = cwd_slot_document()
    mutate(document)

    with pytest.raises(CatalogError) as excinfo:
        _check_cwd_slot(document)

    assert excinfo.value.reason == REASON_CWD_SLOT
    assert excinfo.value.path == "$.tools[0].exec.cwd_slot"


def test_cwd_slot_cross_check_refuses_a_literal_cwd_too() -> None:
    """The mutual-exclusion rule is enforced here as well as in the linter."""
    document = cwd_slot_document()
    document["tools"][0]["exec"]["cwd"] = "/"

    with pytest.raises(CatalogError) as excinfo:
        _check_cwd_slot(document)

    assert excinfo.value.reason == REASON_CWD_SLOT


# ---------------------------------------------------------------------------
# Parameter defaults must satisfy their own constraints (plan §7.1 step 4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("schema", "value", "fragment"),
    [
        ({"type": "integer", "minimum": 1}, 0, "below minimum"),
        ({"type": "integer", "maximum": 10}, 11, "above maximum"),
        ({"type": "number", "minimum": 1.5}, 1.0, "below minimum"),
        ({"type": "string", "minLength": 2}, "a", "shorter than minLength"),
        ({"type": "string", "maxLength": 2}, "abc", "longer than maxLength"),
        ({"type": "string", "pattern": "^a", "default": "b"}, "b", "declared pattern"),
        ({"type": "array", "minItems": 2}, [1], "fewer than minItems"),
        ({"type": "array", "maxItems": 1}, [1, 2], "more than maxItems"),
        ({"type": "string"}, 7, "declared type"),
        ({"type": "integer"}, True, "declared type"),
        ({"enum": ["a", "b"]}, "c", "enum members"),
        ({"const": True}, False, "const"),
    ],
)
def test_default_problem_detects_each_constraint(
    schema: dict[str, Any], value: object, fragment: str
) -> None:
    """Every constraint JSON Schema can state is re-checked on the default."""
    problem = _default_problem(schema, value)

    assert problem is not None
    assert fragment in problem


def test_default_problem_accepts_a_valid_default() -> None:
    """A default inside every bound is accepted."""
    assert _default_problem({"type": "integer", "minimum": 1, "maximum": 10}, 5) is None
    assert _default_problem({"type": "string", "maxLength": 3}, "abc") is None
    assert _default_problem({"type": "boolean"}, True) is None
    assert _default_problem({"type": "array", "minItems": 1}, [1]) is None


def test_default_problem_rejects_an_invalid_pattern() -> None:
    """A catalog cannot smuggle an uncompilable regex into default checking."""
    problem = _default_problem({"type": "string", "pattern": "["}, "x")

    assert problem is not None
    assert "not a valid regular expression" in problem


@pytest.mark.parametrize(
    ("declared", "value"),
    [
        ({"type": "boolean"}, True),
        ({"type": "integer"}, 7),
        ({"type": "number"}, 1.5),
        ({"type": "array"}, []),
        ({"type": "object"}, {}),
        ({"type": "null"}, None),
        ({"type": ["integer", "null"]}, None),
        ({}, "anything"),
    ],
)
def test_matching_json_types_are_accepted(declared: dict[str, Any], value: object) -> None:
    """Type matching follows JSON semantics, not Python's ``bool``/``int`` collapse."""
    assert _default_problem(declared, value) is None


def test_loader_applies_default_checks() -> None:
    """The public loader, not just the helper, refuses an impossible default."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["parameters"]["properties"]["offset"]["default"] = 0

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_DEFAULT
    assert excinfo.value.path == "$.tools[0].parameters.properties.offset.default"


def test_loader_checks_nested_parameter_defaults() -> None:
    """Recursion reaches defaults inside ``properties`` and ``items``."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["parameters"]["properties"]["nested"] = {
        "type": "object",
        "properties": {
            "inner": {"type": "integer", "minimum": 1, "default": 0},
        },
    }

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.path == (
        "$.tools[0].parameters.properties.nested.properties.inner.default"
    )


def test_loader_checks_additional_properties_defaults() -> None:
    """Recursion reaches an ``additionalProperties`` subschema too."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["parameters"]["properties"]["mapping"] = {
        "type": "object",
        "additionalProperties": {"type": "integer", "minimum": 1, "default": 0},
    }

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.path == (
        "$.tools[0].parameters.properties.mapping.additionalProperties.default"
    )


def test_loader_checks_item_defaults() -> None:
    """An array item schema with an impossible default is refused too."""
    document = fixture("valid_minimal.json")
    document["tools"][0]["parameters"]["properties"]["items"] = {
        "type": "array",
        "items": {"type": "string", "minLength": 3, "default": "a"},
    }

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.path == "$.tools[0].parameters.properties.items.items.default"


# ---------------------------------------------------------------------------
# Document-shape and I/O failures
# ---------------------------------------------------------------------------


def test_non_object_document_is_refused() -> None:
    """A JSON array is not a catalog, and the error says so structurally."""
    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document([], expected_tool_count=1)  # type: ignore[arg-type]

    assert excinfo.value.reason == REASON_STRUCTURE


def test_missing_document_is_an_io_error(tmp_path: Path) -> None:
    """A missing path surfaces as ``E_INVALID_CATALOG``, not ``FileNotFoundError``."""
    with pytest.raises(CatalogError) as excinfo:
        load_catalog(tmp_path / "absent.json")

    assert excinfo.value.reason == REASON_READ


def test_malformed_json_is_a_parse_error(tmp_path: Path) -> None:
    """Broken JSON is a parse failure with no traceback escape."""
    path = tmp_path / "catalog.json"
    path.write_text("{", encoding="utf-8")

    with pytest.raises(CatalogError) as excinfo:
        load_catalog(path)

    assert excinfo.value.reason == REASON_PARSE


def test_mapping_source_is_accepted() -> None:
    """A host that already parsed the document can hand over a mapping."""
    catalog = load_catalog(fixture("valid_minimal.json"), expected_tool_count=1)

    assert catalog.tool_names == ("read_file",)


def test_missing_schema_is_refused(tmp_path: Path) -> None:
    """A host-pinned schema path that does not exist is an invalid catalog."""
    with pytest.raises(CatalogError) as excinfo:
        loaded(schema_path=tmp_path / "absent-schema.json")

    assert excinfo.value.reason == REASON_SCHEMA_READ


def test_malformed_schema_is_refused(tmp_path: Path) -> None:
    """The schema document itself is parsed defensively."""
    path = tmp_path / "schema.json"
    path.write_text("{", encoding="utf-8")

    with pytest.raises(CatalogError) as excinfo:
        loaded(schema_path=path)

    assert excinfo.value.reason == REASON_SCHEMA_READ


def test_non_object_schema_is_refused(tmp_path: Path) -> None:
    """A JSON array is not a schema."""
    path = tmp_path / "schema.json"
    path.write_text("[]", encoding="utf-8")

    with pytest.raises(CatalogError) as excinfo:
        loaded(schema_path=path)

    assert excinfo.value.reason == REASON_SCHEMA_READ


def test_invalid_deny_pattern_is_a_policy_error() -> None:
    """A deny pattern outside the glob specification cannot silently never-match."""
    document = fixture("valid_minimal.json")
    document["policy"]["denied_paths"] = ["bad!pattern"]

    with pytest.raises(CatalogError) as excinfo:
        Catalog.from_document(document, expected_tool_count=1)

    assert excinfo.value.reason == REASON_POLICY
    assert excinfo.value.path == "$.policy"


# ---------------------------------------------------------------------------
# Error payload and diagnostic helpers
# ---------------------------------------------------------------------------


def test_catalog_error_payload_is_fixed_and_auditable() -> None:
    """The payload carries the closed code, fixed message, and structured details."""
    error = CatalogError(
        REASON_SCHEMA,
        path="$.tools[0].exec",
        violations=(CatalogViolation("SCHEMA", "$.tools[0].exec", "bad shape"),),
        detail="extra",
    )
    payload = error.to_payload()

    assert payload.code is ErrorCode.E_INVALID_CATALOG
    assert payload.message == ERROR_MESSAGES[ErrorCode.E_INVALID_CATALOG]
    assert payload.details == {
        "reason": REASON_SCHEMA,
        "path": "$.tools[0].exec",
        "violations": [{"code": "SCHEMA", "path": "$.tools[0].exec", "message": "bad shape"}],
        "detail": "extra",
    }
    assert str(error) == "invalid catalog (schema) at $.tools[0].exec"


def test_catalog_error_payload_without_details() -> None:
    """Reasons without findings still carry their location and no empty lists."""
    payload = CatalogError(REASON_VERSION).to_payload()

    assert payload.details == {"reason": REASON_VERSION, "path": "$"}


def test_violation_projection() -> None:
    """A violation is the stable ``{code, path, message}`` shape of section 5.7."""
    violation = CatalogViolation("L_LIMIT_KEY_UNKNOWN", "$.limits.max_seconds", "unknown key")

    assert violation.to_dict() == {
        "code": "L_LIMIT_KEY_UNKNOWN",
        "path": "$.limits.max_seconds",
        "message": "unknown key",
    }


def test_json_path_rendering() -> None:
    """Paths are rooted at ``$`` and render identifiers and indices naturally."""
    assert _json_path([]) == "$"
    assert _json_path(["tools", 0, "exec"]) == "$.tools[0].exec"
    assert _json_path(["properties", "x-validator"]) == "$.properties['x-validator']"


def test_truncate_shortens_only_long_text() -> None:
    """A schema message is diagnostic, not unbounded output."""
    assert _truncate("short", 10) == "short"
    assert _truncate("x" * 20, 10) == f"{'x' * 9}…"


def test_json_equal_does_not_collapse_bool_and_int() -> None:
    """JSON Schema distinguishes ``true`` from ``1``; so must the default check."""
    assert _json_equal(1, 1.0) is True
    assert _json_equal(True, True) is True
    assert _json_equal(True, 1) is False
    assert _json_equal(1, True) is False
    assert _json_equal("a", "a") is True
    assert _json_equal("a", "b") is False


def test_matches_json_type_is_closed_over_the_json_type_names() -> None:
    """Every JSON type name maps to its Python shape; unknown names do not crash."""
    assert _matches_json_type("x", "string") is True
    assert _matches_json_type(True, "boolean") is True
    assert _matches_json_type(True, "integer") is False
    assert _matches_json_type(1, "number") is True
    assert _matches_json_type({}, "object") is True
    assert _matches_json_type(None, "null") is True
    assert _matches_json_type([], "array") is True
    assert _matches_json_type("x", "made-up") is True


def test_catalog_tool_from_malformed_mapping_is_total() -> None:
    """The tool adapter tolerates a sparse mapping rather than raising."""
    tool = CatalogTool.from_mapping({})

    assert tool.name == ""
    assert tool.exec_kind == "native"
    assert tool.parameters == {}
    assert tool.argv == ()
    assert tool.returns is None
    assert tool.limits == {}


def test_public_api_is_reexported() -> None:
    """Host programs import the loader from the package, not a deep module path."""
    import read_tools

    assert read_tools.Catalog is Catalog
    assert read_tools.CatalogError is CatalogError
    assert read_tools.load_catalog is load_catalog


def test_catalog_tool_detaches_its_mutable_members() -> None:
    """A tool owns copies of the JSON objects it was built from."""
    raw = copy.deepcopy(fixture("valid_minimal.json")["tools"][0])
    tool = CatalogTool.from_mapping(raw)
    raw["parameters"]["properties"]["path"]["maxLength"] = 1
    raw["limits"]["max_output_bytes"] = 1

    assert tool.parameters["properties"]["path"]["maxLength"] == 4096
    assert tool.limits == {"max_output_bytes": 262144, "max_lines": 2000}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _lax_schema(tmp_path: Path) -> Path:
    """Write an empty JSON Schema so version checks can be exercised directly."""
    path = tmp_path / "lax-schema.json"
    path.write_text("{}", encoding="utf-8")
    return path
