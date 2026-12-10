"""Tests for ``src/read_tools/projections`` (plan v1 §4, §6, §9).

The projection layer is where the model-visible payload is separated from the
executor-visible catalog: ``CatalogTool.parameters`` keeps ``x-validator`` (the
dispatcher reads it, D1) and every adapter filters it out again (D2). These
tests pin the vocabulary that filtering is defined against, so a later adapter
cannot pass by omission:

* ``ProjectionError`` carries exactly ``reason``, ``provider`` and ``tool_name``
  and derives its message from them, so no schema value can reach a log (D11).
* ``CANONICAL_*_KEYWORDS`` are the closed vocabulary of plan §6.1.
* ``ALLOWLIST``/``DROPS`` cover all six providers, are disjoint per provider and
  are total over the canonical vocabulary (§6.2, §6.3) — a keyword is kept or
  recorded as dropped, never silently forgotten.
* the tables are immutable and are defined exactly once (D13): the package
  re-exports the same objects, it does not copy them.
* every adapter emits its documented envelope, strips every private key from
  the shipped catalog and re-raises a context-free refusal with ``provider``
  and ``tool_name`` filled in (§5.1 to §5.6, §9.2);
* the registry dispatches all six providers, refuses an unknown name by listing
  ``PROVIDERS`` and never falls back (§4, §11);
* the shared invariant matrix walks every ``PROVIDERS x catalog.tools`` payload
  for P1 to P5, structurally rather than by substring (D14, §9.1).

The drift guard and golden payloads arrive with the final verification step
(§6.3, §9.4).
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, MutableMapping
from dataclasses import replace
from pathlib import Path
from typing import Any, Final, cast

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st
from hypothesis.strategies import DrawFn

from read_tools.catalog import EXPECTED_TOOL_COUNT, Catalog, CatalogTool, load_catalog
from read_tools.projections import (
    ALLOWLIST,
    CANONICAL_KEYWORDS,
    CANONICAL_PARAMETER_KEYWORDS,
    CANONICAL_RETURN_KEYWORDS,
    DROPS,
    PROVIDERS,
    ProjectionError,
    _tables,
    anthropic,
    anthropic_tools,
    bedrock,
    bedrock_tools,
    gemini,
    gemini_tools,
    mcp,
    mcp_tools,
    openai_chat,
    openai_chat_tools,
    openai_responses,
    openai_responses_tools,
    project_tool,
    project_tools,
)
from read_tools.projections._errors import ProjectionError as PrivateProjectionError
from read_tools.projections._schema import (
    PRIVATE_PREFIX,
    iter_keywords,
    iter_private_keys,
    public_schema,
)
from read_tools.validate import VALIDATOR_NAMES
from tests.test_tools_json import EXPECTED_TOOL_NAMES

#: The six providers of plan v1 D5, in the order ``PROVIDERS`` will publish.
EXPECTED_PROVIDERS: Final[tuple[str, ...]] = (
    "openai_chat",
    "openai_responses",
    "anthropic",
    "gemini",
    "bedrock",
    "mcp",
)

#: The measured parameter vocabulary of plan §6.1.
EXPECTED_PARAMETER_KEYWORDS: Final[frozenset[str]] = frozenset(
    {
        "type",
        "description",
        "properties",
        "items",
        "additionalProperties",
        "required",
        "enum",
        "default",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "pattern",
        "const",
        "x-validator",
    }
)


# ---------------------------------------------------------------------------
# ProjectionError
# ---------------------------------------------------------------------------


def test_projection_error_is_a_value_error() -> None:
    """Host code may catch it as ``ValueError`` like every loader refusal."""
    error = ProjectionError("keyword-not-canonical")

    assert isinstance(error, ValueError)


def test_projection_error_carries_reason_provider_and_tool_name() -> None:
    """The three identifiers are the error's whole state."""
    error = ProjectionError("keyword-not-canonical", provider="gemini", tool_name="read_file")

    assert error.reason == "keyword-not-canonical"
    assert error.provider == "gemini"
    assert error.tool_name == "read_file"
    assert set(vars(error)) == {"reason", "provider", "tool_name"}


def test_projection_error_is_context_free_until_an_adapter_fills_it_in() -> None:
    """``public_schema`` knows no provider; the message then names none (§3.2)."""
    error = ProjectionError("keyword-not-canonical")

    assert error.provider is None
    assert error.tool_name is None
    assert str(error) == "projection refused (keyword-not-canonical)"
    assert "None" not in str(error)


def test_projection_error_message_names_both_identifiers() -> None:
    """A contextual refusal is greppable by provider and tool without values."""
    error = ProjectionError("keyword-not-canonical", provider="bedrock", tool_name="read_file")

    assert str(error) == (
        "projection refused (keyword-not-canonical) for provider 'bedrock', tool 'read_file'"
    )
    assert error.args == (str(error),)


@pytest.mark.parametrize(
    ("provider", "tool_name", "expected"),
    [
        ("mcp", None, "projection refused (name-shape) for provider 'mcp'"),
        (None, "read_file", "projection refused (name-shape), tool 'read_file'"),
        (
            "mcp",
            "read_file",
            "projection refused (name-shape) for provider 'mcp', tool 'read_file'",
        ),
    ],
)
def test_projection_error_composes_partial_context(
    provider: str | None,
    tool_name: str | None,
    expected: str,
) -> None:
    """Either identifier alone is enough to make the refusal traceable."""
    error = ProjectionError("name-shape", provider=provider, tool_name=tool_name)

    assert str(error) == expected


def test_projection_error_re_raise_keeps_the_reason_and_adds_context() -> None:
    """The filter's context-free refusal is re-raised with provider and tool."""
    context_free = ProjectionError("keyword-not-canonical")

    try:
        raise ProjectionError(
            context_free.reason, provider="openai_chat", tool_name="read_file"
        ) from context_free
    except ProjectionError as refused:
        assert refused.reason == context_free.reason
        assert refused.provider == "openai_chat"
        assert refused.tool_name == "read_file"


# ---------------------------------------------------------------------------
# Canonical vocabulary (§6.1)
# ---------------------------------------------------------------------------


def test_canonical_parameter_keywords_are_the_published_vocabulary() -> None:
    """The parameter table is closed at exactly the keywords §6.1 measured."""
    assert CANONICAL_PARAMETER_KEYWORDS == EXPECTED_PARAMETER_KEYWORDS


def test_canonical_return_keywords_drop_the_executor_flavoured_keywords() -> None:
    """A return may not use ``x-validator``, ``const`` or ``default``."""
    expected = EXPECTED_PARAMETER_KEYWORDS - {"x-validator", "const", "default"}

    assert expected == CANONICAL_RETURN_KEYWORDS


def test_canonical_keywords_is_the_union_of_both_vocabularies() -> None:
    """``CANONICAL_KEYWORDS`` is what the provider tables must be total over."""
    assert CANONICAL_KEYWORDS == CANONICAL_PARAMETER_KEYWORDS | CANONICAL_RETURN_KEYWORDS
    assert CANONICAL_RETURN_KEYWORDS <= CANONICAL_PARAMETER_KEYWORDS


def test_x_validator_is_canonical_but_never_allowlisted() -> None:
    """The document keeps the keyword; no target ever sees it (D1, §6.2)."""
    assert "x-validator" in CANONICAL_KEYWORDS
    assert all("x-validator" in DROPS[provider] for provider in EXPECTED_PROVIDERS)
    assert all("x-validator" not in ALLOWLIST[provider] for provider in EXPECTED_PROVIDERS)


# ---------------------------------------------------------------------------
# Allowlists and documented drops (§6.2, §6.3)
# ---------------------------------------------------------------------------


def test_all_six_providers_have_an_allowlist_and_a_drop_table() -> None:
    """A missing provider row would make every projection of it a KeyError."""
    assert set(ALLOWLIST) == set(EXPECTED_PROVIDERS)
    assert set(DROPS) == set(EXPECTED_PROVIDERS)


@pytest.mark.parametrize("provider", EXPECTED_PROVIDERS)
def test_a_keyword_is_kept_or_dropped_but_never_both(provider: str) -> None:
    """The tables are a partition: keeping and dropping the same keyword is a bug."""
    assert ALLOWLIST[provider] & DROPS[provider] == frozenset()


@pytest.mark.parametrize("provider", EXPECTED_PROVIDERS)
def test_the_tables_are_total_over_the_canonical_vocabulary(provider: str) -> None:
    """§6.3: nothing canonical may fall between the two tables, unnoticed."""
    assert ALLOWLIST[provider] | DROPS[provider] == CANONICAL_KEYWORDS


def test_gemini_is_the_only_target_that_drops_additional_properties() -> None:
    """The one semantic loss in the plan is confined to one provider (§5.4)."""
    droppers = {
        provider for provider in EXPECTED_PROVIDERS if "additionalProperties" in DROPS[provider]
    }

    assert droppers == {"gemini"}
    assert "additionalProperties" not in ALLOWLIST["gemini"]
    assert all(
        "additionalProperties" in ALLOWLIST[provider]
        for provider in EXPECTED_PROVIDERS
        if provider != "gemini"
    )


def test_only_the_private_key_and_the_gemini_drop_are_dropped() -> None:
    """Every other drop would be an unrecorded provider limitation."""
    assert DROPS["gemini"] == {"x-validator", "additionalProperties"}
    for provider in EXPECTED_PROVIDERS:
        if provider != "gemini":
            assert DROPS[provider] == {"x-validator"}


def test_allowlists_are_frozen_and_mappings_are_read_only() -> None:
    """A provider module must read its table, never amend it (D13)."""
    allowlist = cast("MutableMapping[str, frozenset[str]]", ALLOWLIST)

    with pytest.raises(TypeError):
        allowlist["gemini"] = frozenset()
    assert not hasattr(ALLOWLIST["gemini"], "add")


# ---------------------------------------------------------------------------
# Single definition (D13)
# ---------------------------------------------------------------------------


def test_the_package_reexports_the_private_tables_untouched() -> None:
    """``projections`` re-exports the ``_tables``/``_errors`` objects (D13)."""
    assert ALLOWLIST is _tables.ALLOWLIST
    assert DROPS is _tables.DROPS
    assert CANONICAL_KEYWORDS is _tables.CANONICAL_KEYWORDS
    assert CANONICAL_PARAMETER_KEYWORDS is _tables.CANONICAL_PARAMETER_KEYWORDS
    assert CANONICAL_RETURN_KEYWORDS is _tables.CANONICAL_RETURN_KEYWORDS
    assert ProjectionError is PrivateProjectionError


# ---------------------------------------------------------------------------
# The public schema filter (§3)
# ---------------------------------------------------------------------------

#: ``read_file``'s shipped parameters, the plan's §1.2 evidence case: a required
#: string, optional bounded integers with defaults and three ``x-validator``
#: annotations. Kept inline so these tests pin the *filter*, independent of the
#: catalog loader and of any adapter (steps 3+).
READ_FILE_PARAMETERS: Final[dict[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["path"],
    "properties": {
        "path": {
            "type": "string",
            "minLength": 1,
            "maxLength": 4096,
            "x-validator": "sandboxed-path",
            "description": "Absolute or ~-relative path to a regular text file.",
        },
        "offset": {
            "type": "integer",
            "minimum": 1,
            "default": 1,
            "x-validator": "bounded-int",
            "description": "1-based first line to return.",
        },
        "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": 2000,
            "default": 200,
            "x-validator": "bounded-int",
            "description": "Maximum number of lines.",
        },
    },
}


def _read_file_parameters() -> dict[str, Any]:
    """Return a fresh mutable copy of the ``read_file`` parameter fixture."""
    return copy.deepcopy(READ_FILE_PARAMETERS)


def test_private_prefix_is_the_generic_openapi_extension_prefix() -> None:
    """The filter matches the prefix, never the known ``x-validator`` name."""
    assert PRIVATE_PREFIX == "x-"


def test_public_schema_keeps_insertion_order_and_drops_only_private_keys() -> None:
    """The output is the input minus ``x-*``: same keys, same order (§1.2)."""
    projected = public_schema(
        _read_file_parameters(), ALLOWLIST["openai_chat"], DROPS["openai_chat"]
    )

    assert list(projected) == ["type", "additionalProperties", "required", "properties"]
    assert list(projected["properties"]) == ["path", "offset", "limit"]
    assert list(projected["properties"]["path"]) == [
        "type",
        "minLength",
        "maxLength",
        "description",
    ]
    assert iter_private_keys(projected) == frozenset()
    assert projected["properties"]["limit"]["default"] == 200


def test_public_schema_copies_property_names_and_required_verbatim() -> None:
    """A parameter name shaped like ``x-`` is data, so it survives (§3.1)."""
    schema = {
        "type": "object",
        "properties": {"x-shadow": {"type": "string", "x-validator": "enum-token"}},
        "required": ["x-shadow"],
    }

    projected = public_schema(schema, ALLOWLIST["mcp"], DROPS["mcp"])

    assert projected["properties"] == {"x-shadow": {"type": "string"}}
    assert projected["required"] == ["x-shadow"]
    assert iter_keywords(projected) == frozenset({"type", "properties", "required"})


def test_public_schema_strips_private_keys_at_every_depth() -> None:
    """``properties``, dict/list ``items`` and schema ``additionalProperties``."""
    schema = {
        "type": "object",
        "properties": {
            "nested": {
                "type": "object",
                "properties": {"leaf": {"type": "string", "x-any-future": "value"}},
                "x-validator": "query-string",
            },
            "list": {
                "type": "array",
                "items": [
                    {"type": "string", "x-validator": "query-string"},
                    {"type": "integer"},
                ],
            },
            "mapping": {"type": "array", "items": {"type": "number", "x-note": 1}},
        },
        "additionalProperties": {"type": "boolean", "x-validator": "bounded-int"},
    }

    projected = public_schema(schema, ALLOWLIST["anthropic"], DROPS["anthropic"])

    assert iter_private_keys(projected) == frozenset()
    assert projected["properties"]["nested"]["properties"]["leaf"] == {"type": "string"}
    assert projected["properties"]["list"]["items"] == [
        {"type": "string"},
        {"type": "integer"},
    ]
    assert projected["properties"]["mapping"]["items"] == {"type": "number"}
    assert projected["additionalProperties"] == {"type": "boolean"}


def test_public_schema_keeps_a_boolean_additional_properties_verbatim() -> None:
    """``additionalProperties`` is a schema when a mapping and a value otherwise."""
    schema = {"type": "object", "additionalProperties": False, "properties": {}}

    projected = public_schema(schema, ALLOWLIST["anthropic"], DROPS["anthropic"])

    assert projected["additionalProperties"] is False


def test_public_schema_removes_a_recorded_drop_at_every_depth() -> None:
    """Gemini's one semantic loss is applied recursively, not just at the top."""
    schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "inner": {
                "type": "object",
                "additionalProperties": {"type": "string"},
                "properties": {"leaf": {"type": "string"}},
            }
        },
    }

    projected = public_schema(schema, ALLOWLIST["gemini"], DROPS["gemini"])

    assert projected == {
        "type": "object",
        "properties": {"inner": {"type": "object", "properties": {"leaf": {"type": "string"}}}},
    }
    assert "additionalProperties" not in iter_keywords(projected)


def test_public_schema_refuses_a_canonical_keyword_the_provider_does_not_record() -> None:
    """The runtime twin of the drift guard: no silent omission (D2, §6.3)."""
    schema = {"type": "object", "description": "not allowed by this target"}

    with pytest.raises(ProjectionError) as refused:
        public_schema(schema, frozenset({"type"}), frozenset())

    assert refused.value.reason == "keyword-undocumented-drop: description"
    assert refused.value.provider is None
    assert refused.value.tool_name is None
    assert "not allowed by this target" not in str(refused.value)


def test_public_schema_refuses_a_non_canonical_keyword_without_echoing_values() -> None:
    """An unknown key is never forwarded; ``str()`` names the key, not a value."""
    schema = {"type": "object", "format": "uuid", "description": "secret description"}

    with pytest.raises(ProjectionError) as refused:
        public_schema(schema, ALLOWLIST["openai_chat"], DROPS["openai_chat"])

    assert refused.value.reason == "keyword-not-canonical: format"
    assert "format" in str(refused.value)
    assert "secret description" not in str(refused.value)


def test_public_schema_strips_a_private_key_even_when_no_drop_records_it() -> None:
    """Generic ``x-*`` removal precedes the drop-table check (D1)."""
    schema = {"type": "object", "x-future-extension": {"anything": True}}

    projected = public_schema(schema, ALLOWLIST["openai_chat"], DROPS["openai_chat"])

    assert projected == {"type": "object"}


def test_public_schema_returns_an_independent_deep_copy() -> None:
    """Mutating the payload at any depth cannot reach the input (P3)."""
    source = _read_file_parameters()
    snapshot = copy.deepcopy(source)

    projected = public_schema(source, ALLOWLIST["openai_chat"], DROPS["openai_chat"])
    projected["properties"]["path"]["maxLength"] = 1
    projected["required"].append("extra")

    assert source == snapshot
    assert source["properties"]["path"]["maxLength"] == 4096
    assert source["required"] == ["path"]
    assert projected["properties"] is not source["properties"]
    assert projected["properties"]["path"] is not source["properties"]["path"]


def test_public_schema_deep_copies_value_keywords() -> None:
    """``default`` is data: copied by value, never shared with the catalog."""
    default: dict[str, list[str]] = {"nested": ["value"]}
    schema = {"type": "object", "properties": {"mode": {"type": "string", "default": default}}}

    projected = public_schema(schema, ALLOWLIST["bedrock"], DROPS["bedrock"])
    projected["properties"]["mode"]["default"]["nested"].append("changed")

    assert default == {"nested": ["value"]}


def test_public_schema_of_an_empty_schema_is_empty() -> None:
    """An empty schema has nothing to filter and nothing to refuse."""
    assert public_schema({}, ALLOWLIST["openai_chat"], DROPS["openai_chat"]) == {}


# ---------------------------------------------------------------------------
# Walkers (§3.2, §6.3)
# ---------------------------------------------------------------------------


def test_iter_keywords_reports_keyword_positions_but_not_property_names() -> None:
    """A parameter name is not vocabulary; the drift guard must not see one."""
    schema = {
        "type": "object",
        "properties": {
            "alpha": {"type": "string", "minLength": 1, "x-validator": "query-string"},
            "beta": {"type": "array", "items": {"type": "integer", "minimum": 0}},
        },
        "required": ["alpha"],
        "additionalProperties": False,
    }

    assert iter_keywords(schema) == frozenset(
        {
            "type",
            "properties",
            "required",
            "additionalProperties",
            "minLength",
            "x-validator",
            "items",
            "minimum",
        }
    )
    assert "alpha" not in iter_keywords(schema)
    assert "beta" not in iter_keywords(schema)


def test_iter_keywords_is_empty_after_projection() -> None:
    """The projected vocabulary is exactly what a provider allowlist permits."""
    projected = public_schema(
        _read_file_parameters(), ALLOWLIST["openai_chat"], DROPS["openai_chat"]
    )

    assert iter_keywords(projected) <= ALLOWLIST["openai_chat"]
    assert "x-validator" not in iter_keywords(projected)


def test_iter_private_keys_finds_private_keys_inside_nested_data() -> None:
    """The payload walk is structural: lists and property names are visited."""
    payload = {"a": [{"b": {"x-inner": 1}}, {"c": 2}], "x-top": 3, "plain": "x-value"}

    assert iter_private_keys(payload) == frozenset({"x-inner", "x-top"})


def test_iter_private_keys_is_empty_for_a_filtered_schema() -> None:
    """P1: after projection no ``x-`` key survives anywhere in the tree."""
    projected = public_schema(
        _read_file_parameters(), ALLOWLIST["openai_chat"], DROPS["openai_chat"]
    )

    assert iter_private_keys(projected) == frozenset()


# ---------------------------------------------------------------------------
# Property-based filter checks (§9.3)
# ---------------------------------------------------------------------------

#: Scalar canonical keywords and their value shapes. ``default``/``const``/``enum``
#: stay dict-free on purpose: a mapping inside a value is data, not a subschema,
#: so the pure-filter comparison below is exact.
_SCALAR_KEYWORDS: Final[dict[str, st.SearchStrategy[Any]]] = {
    "type": st.sampled_from(["object", "string", "integer", "number", "boolean", "array", "null"]),
    "description": st.text(max_size=20),
    "enum": st.lists(
        st.one_of(st.text(max_size=8), st.integers(-5, 5), st.booleans()),
        min_size=1,
        max_size=3,
    ),
    "default": st.one_of(st.none(), st.booleans(), st.integers(-5, 5), st.text(max_size=8)),
    "const": st.one_of(st.none(), st.integers(-5, 5), st.text(max_size=8)),
    "minimum": st.integers(-100, 100),
    "maximum": st.integers(-100, 100),
    "minLength": st.integers(0, 10),
    "maxLength": st.integers(0, 10),
    "minItems": st.integers(0, 10),
    "maxItems": st.integers(0, 10),
    "pattern": st.sampled_from(["^[a-z]+$", "[0-9]{1,3}"]),
    "x-validator": st.sampled_from(["bounded-int", "sandboxed-path", "enum-token"]),
}

_PROPERTY_NAMES: Final[st.SearchStrategy[str]] = st.sampled_from(
    ["alpha", "beta", "gamma", "delta"]
)


@st.composite
def _scalar_schema(draw: DrawFn) -> dict[str, Any]:
    """Draw a schema with an arbitrary subset of the scalar keywords."""
    return {
        keyword: draw(strategy)
        for keyword, strategy in _SCALAR_KEYWORDS.items()
        if draw(st.booleans())
    }


@st.composite
def _nested_schema(draw: DrawFn, child: st.SearchStrategy[dict[str, Any]]) -> dict[str, Any]:
    """Extend a scalar schema with arbitrary nested subschemas (bounded depth)."""
    schema = draw(_scalar_schema())
    if draw(st.booleans()):
        schema["properties"] = draw(st.dictionaries(_PROPERTY_NAMES, child, max_size=3))
    if draw(st.booleans()):
        schema["required"] = draw(st.lists(_PROPERTY_NAMES, unique=True, max_size=3))
    if draw(st.booleans()):
        schema["additionalProperties"] = draw(st.one_of(st.booleans(), child))
    if draw(st.booleans()):
        schema["items"] = draw(st.one_of(child, st.lists(child, max_size=3)))
    return schema


CANONICAL_SCHEMAS: Final[st.SearchStrategy[dict[str, Any]]] = st.recursive(
    _scalar_schema(), _nested_schema, max_leaves=12
)


def _strip_private_keys(value: Any) -> Any:
    """Recursive reference implementation of the ``x-*`` keyword rule."""
    if isinstance(value, Mapping):
        return {
            key: _strip_private_keys(child)
            for key, child in value.items()
            if not (isinstance(key, str) and key.startswith(PRIVATE_PREFIX))
        }
    if isinstance(value, list):
        return [_strip_private_keys(child) for child in value]
    return value


@given(schema=CANONICAL_SCHEMAS)
@settings(max_examples=100, deadline=None)
def test_public_schema_is_a_pure_filter_for_a_full_allowlist(schema: dict[str, Any]) -> None:
    """For a target that accepts JSON Schema, output is exactly input minus ``x-*``."""
    projected = public_schema(schema, ALLOWLIST["openai_chat"], DROPS["openai_chat"])

    assert projected == _strip_private_keys(schema)


@given(schema=CANONICAL_SCHEMAS)
@settings(max_examples=100, deadline=None)
def test_public_schema_output_uses_only_allowlisted_keywords(schema: dict[str, Any]) -> None:
    """Every provider's output stays inside its allowlist, at every depth (§6.3)."""
    for provider in EXPECTED_PROVIDERS:
        projected = public_schema(schema, ALLOWLIST[provider], DROPS[provider])
        assert iter_keywords(projected) <= ALLOWLIST[provider]
        assert iter_private_keys(projected) == frozenset()
        if provider == "gemini":
            assert "additionalProperties" not in iter_keywords(projected)


@given(schema=CANONICAL_SCHEMAS)
@settings(max_examples=100, deadline=None)
def test_public_schema_output_round_trips_through_json(schema: dict[str, Any]) -> None:
    """A projected schema is JSON-serialisable and unchanged by a round trip."""
    projected = public_schema(schema, ALLOWLIST["mcp"], DROPS["mcp"])

    assert json.loads(json.dumps(projected)) == projected


@given(schema=CANONICAL_SCHEMAS)
@settings(max_examples=100, deadline=None)
def test_public_schema_never_mutates_its_input(schema: dict[str, Any]) -> None:
    """Projection is a pure function of its input (P3, D10)."""
    snapshot = copy.deepcopy(schema)

    public_schema(schema, ALLOWLIST["bedrock"], DROPS["bedrock"])

    assert schema == snapshot


@given(keyword=st.sampled_from(sorted(CANONICAL_KEYWORDS - {"x-validator"})))
@settings(max_examples=50, deadline=None)
def test_public_schema_always_refuses_an_unrecorded_canonical_keyword(
    keyword: str,
) -> None:
    """A keyword in neither table is refused, never silently omitted."""
    polluted = {keyword: {"type": "string"}}

    with pytest.raises(ProjectionError) as refused:
        public_schema(polluted, frozenset(), frozenset())

    assert refused.value.reason == f"keyword-undocumented-drop: {keyword}"


@given(schema=CANONICAL_SCHEMAS)
@settings(max_examples=50, deadline=None)
def test_public_schema_always_refuses_a_non_canonical_keyword(schema: dict[str, Any]) -> None:
    """Vocabulary drift is a refusal, and the message never echoes a value."""
    polluted = dict(schema)
    polluted["format"] = "uuid"

    with pytest.raises(ProjectionError) as refused:
        public_schema(polluted, ALLOWLIST["openai_chat"], DROPS["openai_chat"])

    assert refused.value.reason == "keyword-not-canonical: format"
    assert "uuid" not in str(refused.value)


def test_public_schema_copies_a_non_schema_property_value_verbatim() -> None:
    """A malformed member is still data: copied, never interpreted or dropped."""
    schema = {"type": "object", "properties": {"odd": ["not", "a", "schema"]}}

    projected = public_schema(schema, ALLOWLIST["openai_chat"], DROPS["openai_chat"])

    assert projected["properties"] == {"odd": ["not", "a", "schema"]}
    assert projected["properties"]["odd"] is not schema["properties"]["odd"]


# ---------------------------------------------------------------------------
# openai_chat adapter (plan §5.1, §9.2)
# ---------------------------------------------------------------------------

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[1]
CATALOG_PATH: Final[Path] = REPO_ROOT / "tools" / "tools.json"


@pytest.fixture(scope="module")
def shipped_catalog() -> Catalog:
    """Return the shipped catalog, loaded once for the adapter tests."""
    return load_catalog(CATALOG_PATH)


def _payload_values(value: Any) -> list[Any]:
    """Return every scalar leaf of a parsed JSON payload, at any depth (D14)."""
    found: list[Any] = []
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, Mapping):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
        else:
            found.append(node)
    return found


def test_providers_lists_only_the_adapters_that_exist() -> None:
    """``PROVIDERS`` is finalised to the six shipped adapters (D5)."""
    assert PROVIDERS == (
        "openai_chat",
        "openai_responses",
        "anthropic",
        "gemini",
        "bedrock",
        "mcp",
    )
    assert set(PROVIDERS) <= set(EXPECTED_PROVIDERS)


def test_openai_chat_projection_is_the_chat_envelope(shipped_catalog: Catalog) -> None:
    """Exactly ``{type, function}`` with exactly three ``function`` keys (§5.1)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    entry = openai_chat.to_tool(tool)

    assert set(entry) == {"type", "function"}
    assert entry["type"] == "function"
    function = entry["function"]
    assert set(function) == {"name", "description", "parameters"}
    assert function["name"] == tool.name
    assert function["description"] == tool.description
    assert function["parameters"] == public_schema(
        tool.parameters, ALLOWLIST["openai_chat"], DROPS["openai_chat"]
    )


def test_openai_chat_tools_projects_one_payload_per_tool(shipped_catalog: Catalog) -> None:
    """One element per tool, in catalog order, identical to the alias (§4)."""
    payload = openai_chat_tools(shipped_catalog)

    assert len(payload) == len(shipped_catalog.tools)
    assert [entry["function"]["name"] for entry in payload] == list(shipped_catalog.tool_names)
    assert payload == openai_chat.tools(shipped_catalog)
    assert payload == openai_chat_tools(shipped_catalog)


def test_openai_chat_projection_carries_no_private_key(shipped_catalog: Catalog) -> None:
    """No ``x-*`` survives at any depth, for every shipped tool (P1, §1.2)."""
    for entry in openai_chat_tools(shipped_catalog):
        parsed = json.loads(json.dumps(entry))
        assert iter_private_keys(parsed) == frozenset()
        assert "x-validator" not in json.dumps(parsed)


def test_openai_chat_projection_never_carries_a_validator_name(
    shipped_catalog: Catalog,
) -> None:
    """No payload value equals a validator name, structurally not by substring (D14)."""
    validator_names = set(VALIDATOR_NAMES)
    for entry in openai_chat_tools(shipped_catalog):
        assert not (set(_payload_values(entry)) & validator_names)


def test_openai_chat_projection_cannot_reach_the_catalog(shipped_catalog: Catalog) -> None:
    """Mutating the payload leaves both the tool and a fresh projection intact (P3)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    expected = tool.parameters["properties"]["path"]["maxLength"]

    payload = openai_chat.to_tool(tool)
    payload["function"]["parameters"]["properties"]["path"]["maxLength"] = 1

    assert tool.parameters["properties"]["path"]["maxLength"] == expected
    assert tool.parameters["properties"]["path"]["x-validator"] == "sandboxed-path"
    fresh = openai_chat.to_tool(tool)
    assert fresh["function"]["parameters"]["properties"]["path"]["maxLength"] == expected


def test_openai_chat_projection_re_raises_with_provider_and_tool_name() -> None:
    """A context-free refusal gains both identifiers and echoes no value (§3.2)."""
    tool = CatalogTool(
        name="invented",
        category="test",
        description="Synthetic tool.",
        parameters={"type": "object", "format": "uuid"},
    )

    with pytest.raises(ProjectionError) as refused:
        openai_chat.to_tool(tool)

    assert refused.value.provider == "openai_chat"
    assert refused.value.tool_name == "invented"
    assert refused.value.reason == "keyword-not-canonical: format"
    assert "uuid" not in str(refused.value)


# ---------------------------------------------------------------------------
# openai_responses adapter (plan §5.2, §9.2)
# ---------------------------------------------------------------------------

#: The seven shipped tools that already satisfy Responses strict mode (§5.2):
#: every property is required and every object sets ``additionalProperties``
#: to ``False``. Measured against ``tools/tools.json``; the other sixteen carry
#: optional parameters with defaults, which the API's strict mode forbids.
EXPECTED_STRICT_COMPATIBLE: Final[frozenset[str]] = frozenset(
    {
        "command_available",
        "read_env_var",
        "service_status",
        "memory_usage",
        "load_average",
        "git_show",
        "calculator",
    }
)

#: A synthetic parameter schema strict mode accepts: closed object, all
#: properties required, one private keyword to strip.
STRICT_COMPATIBLE_PARAMETERS: Final[dict[str, Any]] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["alpha"],
    "properties": {
        "alpha": {"type": "string", "minLength": 1, "x-validator": "query-string"},
    },
}


def _schema_property_names(schema: Mapping[str, Any]) -> set[str]:
    """Return every property name declared at any depth of ``schema``."""
    names: set[str] = set()
    stack: list[Mapping[str, Any]] = [schema]
    while stack:
        node = stack.pop()
        properties = node.get("properties")
        if isinstance(properties, Mapping):
            names.update(properties)
            stack.extend(child for child in properties.values() if isinstance(child, Mapping))
        items = node.get("items")
        if isinstance(items, Mapping):
            stack.append(items)
        elif isinstance(items, (list, tuple)):
            stack.extend(child for child in items if isinstance(child, Mapping))
    return names


def _strict_tool(parameters: Mapping[str, Any]) -> CatalogTool:
    """Return a synthetic tool carrying ``parameters`` (no catalog edit)."""
    return CatalogTool(
        name="synthetic",
        category="test",
        description="Synthetic tool.",
        parameters=parameters,
    )


def test_openai_responses_projection_is_the_flat_envelope(shipped_catalog: Catalog) -> None:
    """Exactly ``{type, name, description, parameters}`` -- flat, no nesting (§5.2)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    entry = openai_responses.to_tool(tool)

    assert set(entry) == {"type", "name", "description", "parameters"}
    assert entry["type"] == "function"
    assert entry["name"] == tool.name
    assert entry["description"] == tool.description
    assert entry["parameters"] == public_schema(
        tool.parameters, ALLOWLIST["openai_responses"], DROPS["openai_responses"]
    )


def test_openai_responses_tools_projects_one_payload_per_tool(
    shipped_catalog: Catalog,
) -> None:
    """One element per tool, in catalog order, identical to the alias (§4)."""
    payload = openai_responses_tools(shipped_catalog)

    assert len(payload) == len(shipped_catalog.tools)
    assert [entry["name"] for entry in payload] == list(shipped_catalog.tool_names)
    assert payload == openai_responses.tools(shipped_catalog)
    assert openai_responses_tools is openai_responses.tools


def test_openai_responses_projection_omits_strict_by_default(
    shipped_catalog: Catalog,
) -> None:
    """No ``strict`` key unless the caller asks for it (D6)."""
    for entry in openai_responses_tools(shipped_catalog):
        assert set(entry) == {"type", "name", "description", "parameters"}
        assert "strict" not in entry


def test_openai_responses_projection_carries_no_private_key(
    shipped_catalog: Catalog,
) -> None:
    """No ``x-*`` survives at any depth, for every shipped tool (P1, §1.2)."""
    for tool in shipped_catalog.tools:
        try:
            entry = openai_responses.to_tool(tool, strict=True)
        except ProjectionError:
            continue  # the sixteen strict-incompatible tools are covered below
        parsed = json.loads(json.dumps(entry))
        assert iter_private_keys(parsed) == frozenset()
        assert "x-validator" not in json.dumps(parsed)


def test_openai_responses_strict_is_opt_in_and_adds_exactly_one_key(
    shipped_catalog: Catalog,
) -> None:
    """``strict=True`` appends ``strict: true`` to a compatible payload (D6)."""
    tool = shipped_catalog.tool("calculator")
    assert tool is not None

    default = openai_responses.to_tool(tool)
    strict = openai_responses.to_tool(tool, strict=True)

    assert set(strict) == {"type", "name", "description", "parameters", "strict"}
    assert strict["strict"] is True
    assert {key: value for key, value in strict.items() if key != "strict"} == default
    # ``tools(strict=True)`` forwards the option and fails on the first
    # incompatible tool in catalog order (``command_available`` is first, so
    # the whole shipped catalog is refused only later, at ``read_file``).
    with pytest.raises(ProjectionError) as refused:
        openai_responses.tools(shipped_catalog, strict=True)
    assert refused.value.provider == "openai_responses"


def test_only_the_pinned_tools_are_strict_compatible(shipped_catalog: Catalog) -> None:
    """The measured strict-compatible set is pinned test-side (§5.2)."""
    compatible: set[str] = set()
    for tool in shipped_catalog.tools:
        try:
            openai_responses.to_tool(tool, strict=True)
        except ProjectionError:
            continue
        compatible.add(tool.name)

    assert compatible == set(EXPECTED_STRICT_COMPATIBLE)


def test_openai_responses_strict_refusal_names_the_first_offending_property(
    shipped_catalog: Catalog,
) -> None:
    """``read_file``'s first optional argument is named; no value is echoed."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    with pytest.raises(ProjectionError) as refused:
        openai_responses.to_tool(tool, strict=True)

    assert refused.value.reason == "strict-optional-property: $.offset"
    assert refused.value.provider == "openai_responses"
    assert refused.value.tool_name == "read_file"
    assert tool.description not in str(refused.value)


def test_openai_responses_strict_refusals_name_a_property_of_that_tool(
    shipped_catalog: Catalog,
) -> None:
    """Each of the other sixteen refusals names one of that tool's properties."""
    for tool in shipped_catalog.tools:
        if tool.name in EXPECTED_STRICT_COMPATIBLE:
            continue
        with pytest.raises(ProjectionError) as refused:
            openai_responses.to_tool(tool, strict=True)
        assert refused.value.tool_name == tool.name
        reason_prefix, _, path = refused.value.reason.partition(": ")
        assert reason_prefix in {
            "strict-optional-property",
            "strict-additional-properties",
        }
        leaf = path.rsplit(".", 1)[-1].removesuffix("[]")
        assert leaf in _schema_property_names(tool.parameters) | {"$"}


def test_openai_responses_strict_accepts_a_synthetic_closed_fixture() -> None:
    """A closed object with every property required passes the check (§5.2)."""
    tool = _strict_tool(STRICT_COMPATIBLE_PARAMETERS)

    entry = openai_responses.to_tool(tool, strict=True)

    assert entry["strict"] is True
    assert entry["parameters"] == {
        "type": "object",
        "additionalProperties": False,
        "required": ["alpha"],
        "properties": {"alpha": {"type": "string", "minLength": 1}},
    }
    assert iter_private_keys(entry["parameters"]) == frozenset()


def test_openai_responses_strict_names_a_nested_optional_property() -> None:
    """The check walks every object level, not only the root (§5.2)."""
    tool = _strict_tool(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["filters"],
            "properties": {
                "filters": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [],
                    "properties": {"limit": {"type": "integer"}},
                }
            },
        }
    )

    with pytest.raises(ProjectionError) as refused:
        openai_responses.to_tool(tool, strict=True)

    assert refused.value.reason == "strict-optional-property: $.filters.limit"


def test_openai_responses_strict_requires_a_closed_root_object() -> None:
    """``additionalProperties`` must be ``False``; the reason names the level."""
    tool = _strict_tool(
        {
            "type": "object",
            "required": ["alpha"],
            "properties": {"alpha": {"type": "string"}},
        }
    )

    with pytest.raises(ProjectionError) as refused:
        openai_responses.to_tool(tool, strict=True)

    assert refused.value.reason == "strict-additional-properties: $"


def test_openai_responses_strict_walks_array_items() -> None:
    """An object inside ``items`` is checked at its own level (§5.2)."""
    tool = _strict_tool(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["rows"],
            "properties": {
                "rows": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [],
                        "properties": {"id": {"type": "integer"}},
                    },
                }
            },
        }
    )

    with pytest.raises(ProjectionError) as refused:
        openai_responses.to_tool(tool, strict=True)

    assert refused.value.reason == "strict-optional-property: $.rows[].id"


def test_openai_responses_strict_projection_is_deterministic_and_detached(
    shipped_catalog: Catalog,
) -> None:
    """Two calls are equal and a mutated payload cannot reach the catalog (P3)."""
    tool = shipped_catalog.tool("calculator")
    assert tool is not None
    expected = openai_responses.to_tool(tool, strict=True)

    mutated = openai_responses.to_tool(tool, strict=True)
    mutated["parameters"]["properties"]["invented"] = {"type": "string"}

    assert "invented" not in tool.parameters["properties"]
    assert openai_responses.to_tool(tool, strict=True) == expected


def test_openai_responses_projection_re_raises_filter_refusal_with_context() -> None:
    """A context-free refusal gains both identifiers and echoes no value (§3.2)."""
    tool = _strict_tool({"type": "object", "format": "uuid"})

    with pytest.raises(ProjectionError) as refused:
        openai_responses.to_tool(tool)

    assert refused.value.provider == "openai_responses"
    assert refused.value.tool_name == "synthetic"
    assert refused.value.reason == "keyword-not-canonical: format"
    assert "uuid" not in str(refused.value)


def test_openai_responses_strict_walks_a_list_form_items_schema() -> None:
    """Tuple-form ``items`` is visited element by element (§3.2 recursion)."""
    tool = _strict_tool(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["pair"],
            "properties": {
                "pair": {
                    "type": "array",
                    "items": [
                        {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["alpha"],
                            "properties": {"alpha": {"type": "string"}},
                        },
                        {
                            "type": "object",
                            "additionalProperties": False,
                            "required": [],
                            "properties": {"beta": {"type": "string"}},
                        },
                    ],
                }
            },
        }
    )

    with pytest.raises(ProjectionError) as refused:
        openai_responses.to_tool(tool, strict=True)

    assert refused.value.reason == "strict-optional-property: $.pair[].beta"


# ---------------------------------------------------------------------------
# anthropic adapter (plan §5.3, §9.2)
# ---------------------------------------------------------------------------

#: Names Anthropic's ``^[a-zA-Z0-9_-]{1,64}$`` rule must refuse (§5.3): one
#: illegal character, and one legal character repeated past the length limit.
EXPECTED_INVALID_ANTHROPIC_NAMES: Final[tuple[str, ...]] = (
    "read-file!",
    "a" * 65,
)


def test_anthropic_projection_is_the_tool_use_envelope(shipped_catalog: Catalog) -> None:
    """Exactly ``{name, description, input_schema}`` -- never ``parameters`` (§5.3)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    entry = anthropic.to_tool(tool)

    assert set(entry) == {"name", "description", "input_schema"}
    assert "parameters" not in entry
    assert entry["name"] == tool.name
    assert entry["description"] == tool.description
    assert entry["input_schema"] == public_schema(
        tool.parameters, ALLOWLIST["anthropic"], DROPS["anthropic"]
    )


def test_anthropic_tools_projects_one_payload_per_tool(shipped_catalog: Catalog) -> None:
    """One element per tool, in catalog order, identical to the alias (§4)."""
    payload = anthropic_tools(shipped_catalog)

    assert len(payload) == len(shipped_catalog.tools)
    assert [entry["name"] for entry in payload] == list(shipped_catalog.tool_names)
    assert payload == anthropic.tools(shipped_catalog)
    assert anthropic_tools is anthropic.tools


def test_anthropic_projection_carries_no_private_key(shipped_catalog: Catalog) -> None:
    """No ``x-*`` survives at any depth, for every shipped tool (P1, §1.2)."""
    for entry in anthropic_tools(shipped_catalog):
        parsed = json.loads(json.dumps(entry))
        assert iter_private_keys(parsed) == frozenset()
        assert "x-validator" not in json.dumps(parsed)


def test_anthropic_projection_keeps_additional_properties_false(
    shipped_catalog: Catalog,
) -> None:
    """Anthropic accepts JSON Schema, so the closed-object constraint survives (§5.3)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    assert tool.parameters["additionalProperties"] is False

    entry = anthropic.to_tool(tool)

    assert entry["input_schema"]["additionalProperties"] is False


def test_anthropic_projection_never_carries_a_validator_name(
    shipped_catalog: Catalog,
) -> None:
    """No payload value equals a validator name, structurally not by substring (D14)."""
    validator_names = set(VALIDATOR_NAMES)
    for entry in anthropic_tools(shipped_catalog):
        assert not (set(_payload_values(entry)) & validator_names)


@pytest.mark.parametrize("name", EXPECTED_INVALID_ANTHROPIC_NAMES)
def test_anthropic_projection_refuses_a_name_it_cannot_express(name: str) -> None:
    """A bad name is refused with context, never renamed (§5.3, D11)."""
    tool = CatalogTool(
        name=name,
        category="test",
        description="Synthetic tool.",
        parameters={"type": "object", "additionalProperties": False},
    )

    with pytest.raises(ProjectionError) as refused:
        anthropic.to_tool(tool)

    assert refused.value.provider == "anthropic"
    assert refused.value.tool_name == name
    assert refused.value.reason == "name-shape"


def test_anthropic_projection_accepts_every_shipped_name(shipped_catalog: Catalog) -> None:
    """All 23 shipped names satisfy the Anthropic name rule (§5.3, A3)."""
    projected = {entry["name"] for entry in anthropic_tools(shipped_catalog)}

    assert projected == set(shipped_catalog.tool_names)


def test_anthropic_projection_re_raises_filter_refusal_with_context() -> None:
    """A context-free filter refusal gains both identifiers and echoes no value (§3.2)."""
    tool = _strict_tool({"type": "object", "format": "uuid"})

    with pytest.raises(ProjectionError) as refused:
        anthropic.to_tool(tool)

    assert refused.value.provider == "anthropic"
    assert refused.value.tool_name == "synthetic"
    assert refused.value.reason == "keyword-not-canonical: format"
    assert "uuid" not in str(refused.value)


def test_anthropic_projection_cannot_reach_the_catalog(shipped_catalog: Catalog) -> None:
    """Mutating the payload leaves both the tool and a fresh projection intact (P3)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    expected = tool.parameters["properties"]["path"]["maxLength"]

    payload = anthropic.to_tool(tool)
    payload["input_schema"]["properties"]["path"]["maxLength"] = 1

    assert tool.parameters["properties"]["path"]["maxLength"] == expected
    assert tool.parameters["properties"]["path"]["x-validator"] == "sandboxed-path"
    fresh = anthropic.to_tool(tool)
    assert fresh["input_schema"]["properties"]["path"]["maxLength"] == expected


# ---------------------------------------------------------------------------
# gemini adapter (plan §5.4, §9.2, §9.3)
# ---------------------------------------------------------------------------

#: Gemini's ``Type`` enum (§5.4): the only values a projected ``type`` may hold.
EXPECTED_GEMINI_TYPES: Final[frozenset[str]] = frozenset(
    {"OBJECT", "STRING", "INTEGER", "NUMBER", "BOOLEAN", "ARRAY", "NULL"}
)

#: The lowercase canonical types that map onto that enum.
CANONICAL_TYPES: Final[tuple[str, ...]] = (
    "object",
    "string",
    "integer",
    "number",
    "boolean",
    "array",
    "null",
)


def _declarations(catalog: Catalog) -> list[dict[str, Any]]:
    """Return the declarations of the bare ``functionDeclarations`` fragment."""
    return gemini.tools(catalog)["functionDeclarations"]


def _type_values(value: Any) -> list[Any]:
    """Return every value stored under a ``type`` key at any depth (structural)."""
    found: list[Any] = []
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, Mapping):
            if "type" in node:
                found.append(node["type"])
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


def test_gemini_projection_is_the_bare_function_declarations_fragment(
    shipped_catalog: Catalog,
) -> None:
    """Exactly ``{functionDeclarations: [...]}`` -- no request-shaped ``tools`` key (§5.4)."""
    payload = gemini.tools(shipped_catalog)

    assert set(payload) == {"functionDeclarations"}
    assert "tools" not in payload
    assert len(payload["functionDeclarations"]) == len(shipped_catalog.tools)
    for declaration in payload["functionDeclarations"]:
        assert set(declaration) == {"name", "description", "parameters"}


def test_gemini_declarations_are_one_per_tool_in_catalog_order(
    shipped_catalog: Catalog,
) -> None:
    """One declaration per tool, in catalog order, identical to the alias (§4)."""
    payload = gemini_tools(shipped_catalog)

    assert [entry["name"] for entry in payload["functionDeclarations"]] == list(
        shipped_catalog.tool_names
    )
    assert payload == gemini.tools(shipped_catalog)
    assert gemini_tools is gemini.tools


def test_gemini_types_are_the_uppercase_enum_members(shipped_catalog: Catalog) -> None:
    """Every ``type`` in every declaration is an uppercase Gemini member (§5.4)."""
    for declaration in _declarations(shipped_catalog):
        types = _type_values(declaration)
        assert types, declaration["name"]
        assert set(types) <= EXPECTED_GEMINI_TYPES


def test_gemini_read_file_declaration_is_transformed_as_documented(
    shipped_catalog: Catalog,
) -> None:
    """``read_file`` shows all three effects: uppercase type, no extra keys, no ``nullable``."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    declaration = gemini.to_tool(tool)
    parameters = declaration["parameters"]

    assert set(declaration) == {"name", "description", "parameters"}
    assert declaration["name"] == tool.name
    assert declaration["description"] == tool.description
    assert parameters["type"] == "OBJECT"
    assert "additionalProperties" not in parameters
    assert list(parameters["properties"]) == ["path", "offset", "limit"]
    assert [parameters["properties"][name]["type"] for name in ("path", "offset", "limit")] == [
        "STRING",
        "INTEGER",
        "INTEGER",
    ]
    assert "nullable" not in parameters["properties"]["path"]
    assert parameters["properties"]["limit"]["default"] == 200


def test_gemini_projection_drops_additional_properties_everywhere(
    shipped_catalog: Catalog,
) -> None:
    """The recorded drop applies at every depth of every declaration (§6.2)."""
    assert "additionalProperties" in DROPS["gemini"]
    for declaration in _declarations(shipped_catalog):
        assert "additionalProperties" not in iter_keywords(declaration["parameters"])


def test_gemini_projection_carries_no_private_key(shipped_catalog: Catalog) -> None:
    """No ``x-*`` survives at any depth, for every shipped tool (P1, §1.2)."""
    for declaration in _declarations(shipped_catalog):
        parsed = json.loads(json.dumps(declaration))
        assert iter_private_keys(parsed) == frozenset()
        assert "x-validator" not in json.dumps(parsed)


def test_gemini_projection_keeps_the_documented_keywords(shipped_catalog: Catalog) -> None:
    """Everything else the provider can express survives verbatim (§5.4)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    parameters = gemini.to_tool(tool)["parameters"]

    assert parameters["required"] == ["path"]
    assert parameters["properties"]["path"]["minLength"] == 1
    assert parameters["properties"]["path"]["maxLength"] == 4096
    assert (
        parameters["properties"]["path"]["description"]
        == (tool.parameters["properties"]["path"]["description"])
    )


def test_gemini_projection_never_carries_a_validator_name(shipped_catalog: Catalog) -> None:
    """No payload value equals a validator name, structurally not by substring (D14)."""
    validator_names = set(VALIDATOR_NAMES)
    for declaration in _declarations(shipped_catalog):
        assert not (set(_payload_values(declaration)) & validator_names)


def test_gemini_projection_cannot_reach_the_catalog(shipped_catalog: Catalog) -> None:
    """Mutating the declaration leaves the tool and a fresh projection intact (P3)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    expected = tool.parameters["properties"]["path"]["maxLength"]

    declaration = gemini.to_tool(tool)
    declaration["parameters"]["properties"]["path"]["maxLength"] = 1

    assert tool.parameters["properties"]["path"]["maxLength"] == expected
    assert tool.parameters["properties"]["path"]["x-validator"] == "sandboxed-path"
    assert gemini.to_tool(tool)["parameters"]["properties"]["path"]["maxLength"] == expected


def test_gemini_normalises_a_nullable_union_to_type_plus_nullable() -> None:
    """``["integer", "null"]`` becomes ``type: INTEGER, nullable: true`` (§5.4)."""
    tool = _strict_tool(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["count"],
            "properties": {"count": {"type": ["integer", "null"], "minimum": 0}},
        }
    )

    parameters = gemini.to_tool(tool)["parameters"]

    count = parameters["properties"]["count"]
    assert list(count) == ["type", "nullable", "minimum"]
    assert count == {"type": "INTEGER", "nullable": True, "minimum": 0}
    assert parameters["type"] == "OBJECT"


def test_gemini_normalises_a_repeated_null_in_a_union() -> None:
    """``[X, "null", "null"]`` collapses to the two-member case, not a union."""
    tool = _strict_tool(
        {"type": "object", "properties": {"name": {"type": ["string", "null", "null"]}}}
    )

    name = gemini.to_tool(tool)["parameters"]["properties"]["name"]

    assert name == {"type": "STRING", "nullable": True}


def test_gemini_uppercases_a_single_member_union_without_nullable() -> None:
    """A one-member list carries no ``null``, so nothing becomes nullable."""
    tool = _strict_tool({"type": "object", "properties": {"name": {"type": ["string"]}}})

    name = gemini.to_tool(tool)["parameters"]["properties"]["name"]

    assert name == {"type": "STRING"}


@pytest.mark.parametrize("union", [["integer", "string"], ["string", "integer", "null"]])
def test_gemini_refuses_a_non_null_union(union: list[str]) -> None:
    """Gemini has no union type, so a two-member union is refused, never narrowed."""
    tool = _strict_tool({"type": "object", "properties": {"value": {"type": union}}})

    with pytest.raises(ProjectionError) as refused:
        gemini.to_tool(tool)

    assert refused.value.provider == "gemini"
    assert refused.value.tool_name == "synthetic"
    assert refused.value.reason == "type-union: $.value"
    assert "integer" not in str(refused.value)


def test_gemini_refuses_a_union_at_any_depth() -> None:
    """The transform walks ``properties`` and ``items``, not only the root (§5.4)."""
    tool = _strict_tool(
        {
            "type": "object",
            "properties": {
                "rows": {"type": "array", "items": {"type": ["integer", "string"]}},
            },
        }
    )

    with pytest.raises(ProjectionError) as refused:
        gemini.to_tool(tool)

    assert refused.value.reason == "type-union: $.rows[]"


def test_gemini_refuses_a_type_outside_its_enum() -> None:
    """A type the enum cannot express is refused; only the path is echoed."""
    tool = _strict_tool({"type": "object", "properties": {"id": {"type": "uuid"}}})

    with pytest.raises(ProjectionError) as refused:
        gemini.to_tool(tool)

    assert refused.value.reason == "type-unsupported: $.id"
    assert "uuid" not in str(refused.value)


def test_gemini_projection_re_raises_filter_refusal_with_context() -> None:
    """A context-free filter refusal gains both identifiers and echoes no value (§3.2)."""
    tool = _strict_tool({"type": "object", "format": "uuid"})

    with pytest.raises(ProjectionError) as refused:
        gemini.to_tool(tool)

    assert refused.value.provider == "gemini"
    assert refused.value.tool_name == "synthetic"
    assert refused.value.reason == "keyword-not-canonical: format"
    assert "uuid" not in str(refused.value)


@given(schema=CANONICAL_SCHEMAS)
@settings(max_examples=100, deadline=None)
def test_gemini_transformed_output_stays_inside_the_documented_subset(
    schema: dict[str, Any],
) -> None:
    """No lowercase type, no ``additionalProperties``, no ``x-*``, JSON-clean (§5.4)."""
    tool = _strict_tool(schema)

    try:
        parameters = gemini.to_tool(tool)["parameters"]
    except ProjectionError as refused:
        # Only the union branch may refuse a canonical-vocabulary schema; the
        # generated schemas carry string types, so this path should not happen.
        assert refused.reason.startswith("type-")
        return

    assert set(_type_values(parameters)) <= EXPECTED_GEMINI_TYPES
    assert "additionalProperties" not in iter_keywords(parameters)
    assert iter_private_keys(parameters) == frozenset()
    assert json.loads(json.dumps(parameters)) == parameters


@given(members=st.lists(st.sampled_from(CANONICAL_TYPES), min_size=0, max_size=4))
@settings(max_examples=100, deadline=None)
def test_gemini_only_normalises_a_single_member_union(members: list[str]) -> None:
    """``[X]``/``[X, "null"]`` normalise; every other union is refused (§5.4)."""
    tool = _strict_tool({"type": "object", "properties": {"value": {"type": members}}})
    distinct = list(dict.fromkeys(members))
    non_null = [member for member in distinct if member != "null"]

    if len(non_null) == 1:
        value = gemini.to_tool(tool)["parameters"]["properties"]["value"]
        assert value["type"] == non_null[0].upper()
        assert ("nullable" in value) is ("null" in distinct)
        if "nullable" in value:
            assert value["nullable"] is True
    else:
        with pytest.raises(ProjectionError) as refused:
            gemini.to_tool(tool)
        assert refused.value.reason == "type-union: $.value"


@pytest.mark.parametrize("value", [["integer", 3], 3, True])
def test_gemini_refuses_a_malformed_type_value(value: Any) -> None:
    """A type that is neither a string nor a list of strings is refused silently."""
    tool = _strict_tool({"type": "object", "properties": {"id": {"type": value}}})

    with pytest.raises(ProjectionError) as refused:
        gemini.to_tool(tool)

    assert refused.value.reason == "type-unsupported: $.id"
    assert refused.value.provider == "gemini"


def test_gemini_copies_a_non_schema_property_value_verbatim() -> None:
    """A malformed member is data: copied, never interpreted or transformed."""
    tool = _strict_tool({"type": "object", "properties": {"odd": ["not", "a", "schema"]}})

    parameters = gemini.to_tool(tool)["parameters"]

    assert parameters["properties"]["odd"] == ["not", "a", "schema"]
    assert parameters["type"] == "OBJECT"


# ---------------------------------------------------------------------------
# bedrock adapter (plan §5.5, §9.2)
# ---------------------------------------------------------------------------

#: Names Bedrock's ``[a-zA-Z0-9_-]{1,64}`` rule must refuse (§5.5): one illegal
#: character, and one legal character repeated past the length limit.
EXPECTED_INVALID_BEDROCK_NAMES: Final[tuple[str, ...]] = (
    "read-file!",
    "a" * 65,
)


def test_bedrock_projection_is_the_tool_spec_envelope(shipped_catalog: Catalog) -> None:
    """Exactly ``{toolSpec: {name, description, inputSchema: {json}}}`` (§5.5)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    entry = bedrock.to_tool(tool)

    assert set(entry) == {"toolSpec"}
    spec = entry["toolSpec"]
    assert set(spec) == {"name", "description", "inputSchema"}
    assert set(spec["inputSchema"]) == {"json"}
    assert spec["name"] == tool.name
    assert spec["description"] == tool.description
    assert spec["inputSchema"]["json"] == public_schema(
        tool.parameters, ALLOWLIST["bedrock"], DROPS["bedrock"]
    )


def test_bedrock_input_schema_json_is_a_mapping_not_a_string(
    shipped_catalog: Catalog,
) -> None:
    """The ``json`` member is the parsed document, not a serialised string (§5.5)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    schema = bedrock.to_tool(tool)["toolSpec"]["inputSchema"]["json"]

    assert isinstance(schema, dict)
    assert not isinstance(schema, str)
    assert schema["type"] == "object"


def test_bedrock_tools_projects_one_payload_per_tool(shipped_catalog: Catalog) -> None:
    """One element per tool, in catalog order, identical to the alias (§4)."""
    payload = bedrock_tools(shipped_catalog)

    assert len(payload) == len(shipped_catalog.tools)
    assert [entry["toolSpec"]["name"] for entry in payload] == list(shipped_catalog.tool_names)
    assert payload == bedrock.tools(shipped_catalog)
    assert bedrock_tools is bedrock.tools


def test_bedrock_projection_carries_no_private_key(shipped_catalog: Catalog) -> None:
    """No ``x-*`` survives at any depth, for every shipped tool (P1, §1.2)."""
    for entry in bedrock_tools(shipped_catalog):
        parsed = json.loads(json.dumps(entry))
        assert iter_private_keys(parsed) == frozenset()
        assert "x-validator" not in json.dumps(parsed)


def test_bedrock_projection_keeps_additional_properties_false(
    shipped_catalog: Catalog,
) -> None:
    """Bedrock accepts JSON Schema, so the closed-object constraint survives (§5.5)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    assert tool.parameters["additionalProperties"] is False

    schema = bedrock.to_tool(tool)["toolSpec"]["inputSchema"]["json"]

    assert schema["additionalProperties"] is False


def test_bedrock_projection_never_carries_a_validator_name(
    shipped_catalog: Catalog,
) -> None:
    """No payload value equals a validator name, structurally not by substring (D14)."""
    validator_names = set(VALIDATOR_NAMES)
    for entry in bedrock_tools(shipped_catalog):
        assert not (set(_payload_values(entry)) & validator_names)


@pytest.mark.parametrize("name", EXPECTED_INVALID_BEDROCK_NAMES)
def test_bedrock_projection_refuses_a_name_it_cannot_express(name: str) -> None:
    """A bad name is refused with context, never renamed (§5.5, D11)."""
    tool = CatalogTool(
        name=name,
        category="test",
        description="Synthetic tool.",
        parameters={"type": "object", "additionalProperties": False},
    )

    with pytest.raises(ProjectionError) as refused:
        bedrock.to_tool(tool)

    assert refused.value.provider == "bedrock"
    assert refused.value.tool_name == name
    assert refused.value.reason == "name-shape"


def test_bedrock_projection_accepts_every_shipped_name(shipped_catalog: Catalog) -> None:
    """All 23 shipped names satisfy the Bedrock name rule (§5.5, A3)."""
    projected = {entry["toolSpec"]["name"] for entry in bedrock_tools(shipped_catalog)}

    assert projected == set(shipped_catalog.tool_names)


def test_bedrock_projection_re_raises_filter_refusal_with_context() -> None:
    """A context-free filter refusal gains both identifiers and echoes no value (§3.2)."""
    tool = _strict_tool({"type": "object", "format": "uuid"})

    with pytest.raises(ProjectionError) as refused:
        bedrock.to_tool(tool)

    assert refused.value.provider == "bedrock"
    assert refused.value.tool_name == "synthetic"
    assert refused.value.reason == "keyword-not-canonical: format"
    assert "uuid" not in str(refused.value)


def test_bedrock_projection_cannot_reach_the_catalog(shipped_catalog: Catalog) -> None:
    """Mutating the payload leaves the tool and a fresh projection intact (P3)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    expected = tool.parameters["properties"]["path"]["maxLength"]

    payload = bedrock.to_tool(tool)
    payload["toolSpec"]["inputSchema"]["json"]["properties"]["path"]["maxLength"] = 1

    assert tool.parameters["properties"]["path"]["maxLength"] == expected
    assert tool.parameters["properties"]["path"]["x-validator"] == "sandboxed-path"
    fresh = bedrock.to_tool(tool)
    assert fresh["toolSpec"]["inputSchema"]["json"]["properties"]["path"]["maxLength"] == expected


# ---------------------------------------------------------------------------
# mcp adapter (plan §5.6, §9.2)
# ---------------------------------------------------------------------------

#: The exact annotation set a read-only tool must claim (§5.6, D12).
EXPECTED_MCP_ANNOTATIONS: Final[dict[str, Any]] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

#: ``returns`` shapes MCP must refuse: absent, a non-object type, and a union
#: that includes ``object`` -- MCP structured results are objects (§5.6, A4).
EXPECTED_INVALID_MCP_RETURNS: Final[tuple[Mapping[str, Any] | None, ...]] = (
    None,
    {"type": "array", "items": {"type": "string"}},
    {"type": ["object", "null"]},
)


def test_mcp_projection_is_the_tool_declaration(shipped_catalog: Catalog) -> None:
    """Exactly the six declaration fields of §5.6, both schemas sanitised."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    assert tool.returns is not None

    entry = mcp.to_tool(tool)

    assert set(entry) == {
        "name",
        "title",
        "description",
        "inputSchema",
        "outputSchema",
        "annotations",
    }
    assert entry["name"] == tool.name
    assert entry["title"] == tool.title
    assert entry["description"] == tool.description
    assert entry["inputSchema"] == public_schema(tool.parameters, ALLOWLIST["mcp"], DROPS["mcp"])
    assert entry["outputSchema"] == public_schema(tool.returns, ALLOWLIST["mcp"], DROPS["mcp"])


def test_mcp_output_schema_is_the_sanitised_returns_contract(
    shipped_catalog: Catalog,
) -> None:
    """``outputSchema`` is ``returns`` minus ``x-*``, unions included (§5.6, §5.4)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    assert tool.returns is not None

    output_schema = mcp.to_tool(tool)["outputSchema"]

    assert output_schema["type"] == "object"
    assert output_schema["required"] == list(tool.returns["required"])
    # Returns carry unions (24 in the catalog); MCP passes them through
    # unchanged because only Gemini has a transform pass (D7, §5.4).
    assert output_schema["properties"]["total_lines"]["type"] == ["integer", "null"]
    assert "x-validator" not in json.dumps(output_schema)


def test_mcp_annotations_claim_read_only_and_local_execution(
    shipped_catalog: Catalog,
) -> None:
    """The annotations are the fixed D12 claim, title included twice (§5.6, §13)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    annotations = mcp.to_tool(tool)["annotations"]

    assert annotations == {"title": tool.title, **EXPECTED_MCP_ANNOTATIONS}


def test_mcp_annotations_are_identical_for_every_shipped_tool(
    shipped_catalog: Catalog,
) -> None:
    """Every shipped tool is read-only and local, so the claim never varies (§12)."""
    for entry in mcp_tools(shipped_catalog):
        assert {
            key: value for key, value in entry["annotations"].items() if key != "title"
        } == EXPECTED_MCP_ANNOTATIONS


def test_mcp_projection_refuses_a_tool_that_is_not_read_only(
    shipped_catalog: Catalog,
) -> None:
    """D12: a writable tool fails loudly instead of being mislabelled (§5.6)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    writable = replace(tool, read_only=False)

    with pytest.raises(ProjectionError) as refused:
        mcp.to_tool(writable)

    assert refused.value.provider == "mcp"
    assert refused.value.tool_name == "read_file"
    assert refused.value.reason == "read-only-required"


@pytest.mark.parametrize("returns", EXPECTED_INVALID_MCP_RETURNS)
def test_mcp_projection_refuses_returns_it_cannot_carry(
    shipped_catalog: Catalog, returns: Mapping[str, Any] | None
) -> None:
    """A non-object ``returns`` is refused, never projected as an ``outputSchema``."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    unstructured = replace(tool, returns=returns)

    with pytest.raises(ProjectionError) as refused:
        mcp.to_tool(unstructured)

    assert refused.value.provider == "mcp"
    assert refused.value.tool_name == "read_file"
    assert refused.value.reason == "returns-not-object"


def test_mcp_projection_omits_a_title_the_tool_does_not_declare(
    shipped_catalog: Catalog,
) -> None:
    """MCP makes ``title`` optional; a missing title is omitted, never ``null``."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    untitled = replace(tool, title=None)

    entry = mcp.to_tool(untitled)

    assert set(entry) == {"name", "description", "inputSchema", "outputSchema", "annotations"}
    assert entry["annotations"] == EXPECTED_MCP_ANNOTATIONS


def test_mcp_projection_keeps_additional_properties_false(
    shipped_catalog: Catalog,
) -> None:
    """MCP accepts JSON Schema, so the closed-object constraint survives (§6.2)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    entry = mcp.to_tool(tool)

    assert entry["inputSchema"]["additionalProperties"] is False
    assert entry["outputSchema"]["additionalProperties"] is False


def test_mcp_tools_projects_one_payload_per_tool(shipped_catalog: Catalog) -> None:
    """One declaration per tool, in catalog order, identical to the alias (§4)."""
    payload = mcp_tools(shipped_catalog)

    assert len(payload) == len(shipped_catalog.tools)
    assert [entry["name"] for entry in payload] == list(shipped_catalog.tool_names)
    assert payload == mcp.tools(shipped_catalog)
    assert mcp_tools is mcp.tools


def test_mcp_projection_carries_no_private_key(shipped_catalog: Catalog) -> None:
    """No ``x-*`` survives at any depth, in either schema (P1, §1.2)."""
    for entry in mcp_tools(shipped_catalog):
        parsed = json.loads(json.dumps(entry))
        assert iter_private_keys(parsed) == frozenset()
        assert "x-validator" not in json.dumps(parsed)


def test_mcp_projection_never_carries_a_validator_name(shipped_catalog: Catalog) -> None:
    """No payload value equals a validator name, structurally not by substring (D14)."""
    validator_names = set(VALIDATOR_NAMES)
    for entry in mcp_tools(shipped_catalog):
        assert not (set(_payload_values(entry)) & validator_names)


def test_mcp_projection_re_raises_filter_refusal_with_context() -> None:
    """A context-free filter refusal gains both identifiers and echoes no value (§3.2)."""
    tool = CatalogTool(
        name="synthetic",
        category="test",
        description="Synthetic tool.",
        parameters={"type": "object", "format": "uuid"},
        returns={"type": "object", "properties": {}, "additionalProperties": False},
    )

    with pytest.raises(ProjectionError) as refused:
        mcp.to_tool(tool)

    assert refused.value.provider == "mcp"
    assert refused.value.tool_name == "synthetic"
    assert refused.value.reason == "keyword-not-canonical: format"
    assert "uuid" not in str(refused.value)


def test_mcp_projection_cannot_reach_the_catalog(shipped_catalog: Catalog) -> None:
    """Mutating either schema leaves the tool and a fresh projection intact (P3)."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None
    expected_max_length = tool.parameters["properties"]["path"]["maxLength"]
    assert tool.returns is not None
    expected_type = tool.returns["properties"]["content"]["type"]

    payload = mcp.to_tool(tool)
    payload["inputSchema"]["properties"]["path"]["maxLength"] = 1
    payload["outputSchema"]["properties"]["content"]["type"] = "integer"
    payload["annotations"]["readOnlyHint"] = False

    assert tool.parameters["properties"]["path"]["maxLength"] == expected_max_length
    assert tool.parameters["properties"]["path"]["x-validator"] == "sandboxed-path"
    assert tool.returns["properties"]["content"]["type"] == expected_type
    fresh = mcp.to_tool(tool)
    assert fresh["inputSchema"]["properties"]["path"]["maxLength"] == expected_max_length
    assert fresh["outputSchema"]["properties"]["content"]["type"] == expected_type
    assert fresh["annotations"]["readOnlyHint"] is True


# ---------------------------------------------------------------------------
# Provider registry and shared invariant matrix (plan §4, §9.1)
# ---------------------------------------------------------------------------

#: Execution metadata that must never appear as a payload key (P2, D14). The
#: check is structural: shipped descriptions contain ``binary``, ``cwd`` and
#: ``env``, so a substring search would be red before any adapter exists.
FORBIDDEN_PAYLOAD_KEYS: Final[frozenset[str]] = frozenset(
    {
        "handler",
        "binary",
        "argv",
        "slots",
        "cwd",
        "cwd_slot",
        "stdin",
        "env",
        "limits",
        "exec",
        "category",
        "read_only",
        "returns",
    }
)

#: Provider module and its aliased whole-catalog helper. They are paired here
#: so the dispatch tests cannot silently cover only five providers.
_PROVIDER_ADAPTERS: Final[dict[str, tuple[Any, Any]]] = {
    "openai_chat": (openai_chat, openai_chat_tools),
    "openai_responses": (openai_responses, openai_responses_tools),
    "anthropic": (anthropic, anthropic_tools),
    "gemini": (gemini, gemini_tools),
    "bedrock": (bedrock, bedrock_tools),
    "mcp": (mcp, mcp_tools),
}


def _entries(provider: str, payload: Any) -> list[dict[str, Any]]:
    """Return a provider's declaration list, flattening Gemini's fragment (§4)."""
    if provider == "gemini":
        fragment = cast(Mapping[str, Any], payload)
        return cast(list[dict[str, Any]], fragment["functionDeclarations"])
    return cast(list[dict[str, Any]], payload)


def _entry_name(provider: str, entry: Mapping[str, Any]) -> str:
    """Return the tool name from a provider-shaped declaration entry."""
    if provider == "openai_chat":
        function = cast(Mapping[str, Any], entry["function"])
        return cast(str, function["name"])
    if provider == "bedrock":
        tool_spec = cast(Mapping[str, Any], entry["toolSpec"])
        return cast(str, tool_spec["name"])
    return cast(str, entry["name"])


def _entry_description(provider: str, entry: Mapping[str, Any]) -> str:
    """Return the tool description from a provider-shaped declaration entry."""
    if provider == "openai_chat":
        function = cast(Mapping[str, Any], entry["function"])
        return cast(str, function["description"])
    if provider == "bedrock":
        tool_spec = cast(Mapping[str, Any], entry["toolSpec"])
        return cast(str, tool_spec["description"])
    return cast(str, entry["description"])


def _entry_schemas(provider: str, entry: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Return every JSON Schema document a declaration exposes (§5.1 to §5.6)."""
    if provider == "openai_chat":
        function = cast(Mapping[str, Any], entry["function"])
        return [cast(Mapping[str, Any], function["parameters"])]
    if provider == "anthropic":
        return [cast(Mapping[str, Any], entry["input_schema"])]
    if provider == "bedrock":
        tool_spec = cast(Mapping[str, Any], entry["toolSpec"])
        input_schema = cast(Mapping[str, Any], tool_spec["inputSchema"])
        return [cast(Mapping[str, Any], input_schema["json"])]
    if provider == "mcp":
        return [
            cast(Mapping[str, Any], entry["inputSchema"]),
            cast(Mapping[str, Any], entry["outputSchema"]),
        ]
    return [cast(Mapping[str, Any], entry["parameters"])]


def _payload_keys(value: Any) -> set[str]:
    """Return every mapping key in a parsed JSON payload, at any depth (D14)."""
    found: set[str] = set()
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, Mapping):
            for key, item in node.items():
                if isinstance(key, str):
                    found.add(key)
                stack.append(item)
        elif isinstance(node, list):
            stack.extend(node)
    return found


def _overwrite_leaves(value: Any) -> Any:
    """Replace every scalar in a parsed payload, in place, with a sentinel.

    Used by P3 to prove the returned tree shares no object with the catalog:
    if any nested value were borrowed, the next projection would see the
    sentinel instead of the canonical value.
    """
    if isinstance(value, MutableMapping):
        for key in list(value):
            value[key] = _overwrite_leaves(value[key])
        return value
    if isinstance(value, list):
        for index, item in enumerate(value):
            value[index] = _overwrite_leaves(item)
        return value
    return "mutated"


def _assert_unknown_provider(error: ProjectionError, requested: str) -> None:
    """Assert the refusal names the request and every selectable provider (§4)."""
    assert error.provider == requested
    assert error.tool_name is None
    assert error.reason.startswith("unknown-provider")
    for provider in PROVIDERS:
        assert provider in str(error)


@pytest.fixture(scope="module")
def independent_catalog() -> Catalog:
    """Return a second, independently loaded catalog for P4's cross-load check."""
    return load_catalog(CATALOG_PATH)


def test_registry_covers_every_published_provider() -> None:
    """No provider is published without dispatch, and no dispatch is orphaned."""
    assert set(_PROVIDER_ADAPTERS) == set(PROVIDERS)
    assert len(PROVIDERS) == 6


@pytest.mark.parametrize("provider", PROVIDERS)
def test_project_tools_dispatches_to_the_named_adapter(
    shipped_catalog: Catalog, provider: str
) -> None:
    """The generic entry point calls exactly the provider module's ``tools``."""
    module, alias = _PROVIDER_ADAPTERS[provider]

    payload = project_tools(shipped_catalog, provider)

    assert alias is module.tools
    assert payload == module.tools(shipped_catalog)
    assert payload == alias(shipped_catalog)


@pytest.mark.parametrize("provider", PROVIDERS)
def test_project_tool_dispatches_to_the_named_adapter(
    shipped_catalog: Catalog, provider: str
) -> None:
    """The generic single-tool entry point calls the provider module's ``to_tool``."""
    module, _ = _PROVIDER_ADAPTERS[provider]
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    assert project_tool(tool, provider) == module.to_tool(tool)


def test_project_tools_refuses_an_unknown_provider(shipped_catalog: Catalog) -> None:
    """An unknown name lists ``PROVIDERS``; there is no guess or fallback (§11)."""
    with pytest.raises(ProjectionError) as refused:
        project_tools(shipped_catalog, "nonexistent")

    _assert_unknown_provider(refused.value, "nonexistent")


def test_project_tool_refuses_an_unknown_provider(shipped_catalog: Catalog) -> None:
    """The single-tool dispatcher refuses the same way as the whole-catalog one."""
    tool = shipped_catalog.tool("read_file")
    assert tool is not None

    with pytest.raises(ProjectionError) as refused:
        project_tool(tool, "nonexistent")

    _assert_unknown_provider(refused.value, "nonexistent")


@given(provider=st.text())
def test_property_unpublished_providers_always_refuse(
    shipped_catalog: Catalog, provider: str
) -> None:
    """Every name outside ``PROVIDERS`` is refused, never guessed or dispatched."""
    assume(provider not in PROVIDERS)

    with pytest.raises(ProjectionError) as refused:
        project_tools(shipped_catalog, provider)

    _assert_unknown_provider(refused.value, provider)


@pytest.mark.parametrize("provider", PROVIDERS)
def test_shared_matrix_p1_payloads_contain_no_private_key(
    shipped_catalog: Catalog, provider: str
) -> None:
    """P1: no ``x-*`` key survives at any depth, for every provider and tool."""
    for entry in _entries(provider, project_tools(shipped_catalog, provider)):
        parsed = json.loads(json.dumps(entry))
        assert iter_private_keys(parsed) == frozenset()


@pytest.mark.parametrize("provider", PROVIDERS)
def test_shared_matrix_p2_payloads_contain_no_execution_metadata(
    shipped_catalog: Catalog, provider: str
) -> None:
    """P2: forbidden keys and validator names are checked structurally (D14)."""
    validator_names = set(VALIDATOR_NAMES)
    for entry in _entries(provider, project_tools(shipped_catalog, provider)):
        assert not (_payload_keys(entry) & FORBIDDEN_PAYLOAD_KEYS)
        assert not (set(_payload_values(entry)) & validator_names)


@pytest.mark.parametrize("provider", PROVIDERS)
def test_shared_matrix_p3_payloads_share_no_state_with_the_catalog(
    shipped_catalog: Catalog, provider: str
) -> None:
    """P3: overwriting every payload leaf cannot change the next projection."""
    entries = _entries(provider, project_tools(shipped_catalog, provider))

    for tool, entry in zip(shipped_catalog.tools, entries, strict=True):
        expected = copy.deepcopy(entry)
        _overwrite_leaves(entry)
        assert project_tool(tool, provider) == expected


@pytest.mark.parametrize("provider", PROVIDERS)
def test_shared_matrix_p4_projection_is_deterministic(
    shipped_catalog: Catalog, independent_catalog: Catalog, provider: str
) -> None:
    """P4: two calls and two independent loads project the same payload."""
    first = project_tools(shipped_catalog, provider)

    assert first == project_tools(shipped_catalog, provider)
    assert first == project_tools(independent_catalog, provider)


@pytest.mark.parametrize("provider", PROVIDERS)
def test_shared_matrix_p5_payload_fields_come_from_the_catalog(
    shipped_catalog: Catalog, provider: str
) -> None:
    """P5: adapters invent no name, description or keyword beyond a transform."""
    allowed_keywords = set(ALLOWLIST[provider])
    if provider == "gemini":
        allowed_keywords.add("nullable")

    entries = _entries(provider, project_tools(shipped_catalog, provider))
    for tool, entry in zip(shipped_catalog.tools, entries, strict=True):
        assert _entry_name(provider, entry) == tool.name
        assert _entry_description(provider, entry) == tool.description
        for schema in _entry_schemas(provider, entry):
            assert iter_keywords(schema) <= allowed_keywords


@pytest.mark.parametrize("provider", PROVIDERS)
def test_shared_matrix_payloads_are_json_serialisable(
    shipped_catalog: Catalog, provider: str
) -> None:
    """Every payload round-trips through JSON with ``sort_keys=True`` (§4)."""
    payload = project_tools(shipped_catalog, provider)

    encoded = json.dumps(payload, sort_keys=True)

    assert json.loads(encoded) == payload


@pytest.mark.parametrize("provider", PROVIDERS)
def test_shared_matrix_one_payload_per_tool_in_catalog_order(
    shipped_catalog: Catalog, provider: str
) -> None:
    """One declaration per tool, whose names match the catalog exactly (§4)."""
    entries = _entries(provider, project_tools(shipped_catalog, provider))

    assert len(entries) == EXPECTED_TOOL_COUNT
    assert [_entry_name(provider, entry) for entry in entries] == list(EXPECTED_TOOL_NAMES)
