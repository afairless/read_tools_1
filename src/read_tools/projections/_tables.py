"""Normative keyword vocabulary and per-provider allowlist/drop tables (plan v1 §6).

Three kinds of constant, and the relationship between them is the contract:

* ``CANONICAL_PARAMETER_KEYWORDS`` / ``CANONICAL_RETURN_KEYWORDS`` — the closed
  vocabulary the canonical document may use, taken from
  ``tools/toolfile.schema.json`` and corroborated by the shipped catalog.
  ``x-validator`` is a member: the *document* keeps it (the executor dispatches
  on it, D1), which is exactly why it has to be dropped at projection time.
* ``CANONICAL_KEYWORDS`` — what every provider table must be *total* over, so a
  keyword is never silently forgotten (plan v1 §6.3).
* ``ALLOWLIST`` / ``DROPS`` — one pair per provider, mapping every canonical
  keyword to either "the target can express this verbatim" or "this is a
  recorded drop" (D2). A keyword in neither table is a ``ProjectionError`` at
  runtime and a red drift guard in the test suite.

The tables are frozen data with no adapter dependency (D13), so they are
complete for all six providers before the first provider module exists. They
are read-only at runtime: the mappings are ``MappingProxyType`` views and every
value is a ``frozenset``.

``CANONICAL_RETURN_KEYWORDS ⊆ CANONICAL_PARAMETER_KEYWORDS``, so
``CANONICAL_KEYWORDS`` equals the parameter set; that is not a mistake.
``returnsSchema`` reuses ``parameterSchema`` for nested properties, so
``x-validator``, ``const`` and ``default`` stay schema-legal inside a return
even though the shipped returns do not use them (plan v1 §6.1). The narrowing is
documentation; the set that is actually enforced is ``ALLOWLIST | DROPS``.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

__all__ = [
    "ALLOWLIST",
    "CANONICAL_KEYWORDS",
    "CANONICAL_PARAMETER_KEYWORDS",
    "CANONICAL_RETURN_KEYWORDS",
    "DROPS",
]

#: The one canonical keyword that is private executor taxonomy rather than JSON
#: Schema. ``projections._schema`` strips it generically by its ``x-`` prefix;
#: this name exists so the tables below can state the drop explicitly.
_X_VALIDATOR: Final[str] = "x-validator"

#: Every keyword a ``parameters`` schema (and its nested subschemas) may use.
CANONICAL_PARAMETER_KEYWORDS: Final[frozenset[str]] = frozenset(
    {
        "additionalProperties",
        "const",
        "default",
        "description",
        "enum",
        "items",
        "maxItems",
        "maxLength",
        "maximum",
        "minItems",
        "minLength",
        "minimum",
        "pattern",
        "properties",
        "required",
        "type",
        _X_VALIDATOR,
    }
)

#: Every keyword a ``returns`` schema may use: the parameter set minus the
#: executor-flavoured keywords.
CANONICAL_RETURN_KEYWORDS: Final[frozenset[str]] = CANONICAL_PARAMETER_KEYWORDS - {
    _X_VALIDATOR,
    "const",
    "default",
}

#: What the drift guard and ``public_schema`` both call "canonical".
CANONICAL_KEYWORDS: Final[frozenset[str]] = CANONICAL_PARAMETER_KEYWORDS | CANONICAL_RETURN_KEYWORDS

#: What a target accepts when it accepts JSON Schema: everything canonical
#: except the private keyword.
_FULL_SCHEMA_KEYWORDS: Final[frozenset[str]] = CANONICAL_KEYWORDS - {_X_VALIDATOR}

#: Gemini's schema object has no ``additionalProperties`` field and rejects
#: unknown keys more readily than the other targets (plan v1 §5.4).
_GEMINI_KEYWORDS: Final[frozenset[str]] = _FULL_SCHEMA_KEYWORDS - {"additionalProperties"}

#: Keywords each provider can express verbatim (§6.2).
ALLOWLIST: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "openai_chat": _FULL_SCHEMA_KEYWORDS,
        "openai_responses": _FULL_SCHEMA_KEYWORDS,
        "anthropic": _FULL_SCHEMA_KEYWORDS,
        "bedrock": _FULL_SCHEMA_KEYWORDS,
        "mcp": _FULL_SCHEMA_KEYWORDS,
        "gemini": _GEMINI_KEYWORDS,
    }
)

#: Keywords each provider provably cannot express, recorded so the drop is a
#: decision instead of an accident (§6.2, D2).
DROPS: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "openai_chat": frozenset({_X_VALIDATOR}),
        "openai_responses": frozenset({_X_VALIDATOR}),
        "anthropic": frozenset({_X_VALIDATOR}),
        "bedrock": frozenset({_X_VALIDATOR}),
        "mcp": frozenset({_X_VALIDATOR}),
        "gemini": frozenset({_X_VALIDATOR, "additionalProperties"}),
    }
)
