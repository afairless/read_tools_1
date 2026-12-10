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

Catalog-against-table drift (§6.3) and the provider payload shapes (§9.2) are
asserted by the steps that add ``public_schema`` and the adapters.
"""

from __future__ import annotations

from collections.abc import MutableMapping
from typing import Final, cast

import pytest

from read_tools.projections import (
    ALLOWLIST,
    CANONICAL_KEYWORDS,
    CANONICAL_PARAMETER_KEYWORDS,
    CANONICAL_RETURN_KEYWORDS,
    DROPS,
    ProjectionError,
    _tables,
)
from read_tools.projections._errors import ProjectionError as PrivateProjectionError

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
