"""The canonical schema filter every provider adapter shares (plan v1 §3, D1/D2).

One function produces every model-visible schema, so the private-key fix, the
documented drops and the vocabulary guard cannot diverge between providers:

```text
CatalogTool.parameters  ──public_schema──▶  model-visible parameters
   (x-validator intact)                      (no x-*, no exec metadata)
```

Three rules carry the contract (§3.1):

* **``x-*`` is stripped generically at every depth.** The prefix, not the known
  name ``x-validator``, is matched, so a future ``x-anything`` cannot
  reintroduce the leak (D1). ``properties`` member names and ``required``
  entries are *names*, not keyword positions: they are copied verbatim and
  never filtered or reported, so a name shaped like ``x-foo`` survives and
  ``required`` can never dangle.
* **A keyword survives only if the provider allowlists it.** A canonical
  keyword outside its allowlist is removed only when the provider's normative
  drop table records it; otherwise the projection is refused (D2). A key that
  is neither private nor canonical is always refused — never forwarded to a
  provider that might interpret it.
* **The output is an independent deep copy in canonical insertion order.** No
  sorting: a stable diff against ``tools.json`` stays readable. The input is
  never mutated (P3), and nothing here reads a clock, the environment or disk
  (D10).

``public_schema`` receives no provider or tool context, so its
:class:`~read_tools.projections._errors.ProjectionError` is context-free; the
calling adapter re-raises the same ``reason`` with both filled in (§4).

Two walkers are exported for tests and for the drift guard (§6.3):

* :func:`iter_keywords` is *schema-aware*: it collects keyword positions only,
  never ``properties`` member names, because a parameter called ``path`` is not
  vocabulary.
* :func:`iter_private_keys` is a plain JSON walk: it answers "does this tree
  contain any ``x-`` key at any depth?", including a property member name. That
  is the question the payload invariant (P1) asks, and answering it
  conservatively is the safer direction.
"""

from __future__ import annotations

import copy
from collections.abc import Iterator, Mapping
from typing import Any, Final

from read_tools.projections._errors import ProjectionError
from read_tools.projections._tables import CANONICAL_KEYWORDS

__all__ = [
    "PRIVATE_PREFIX",
    "iter_keywords",
    "iter_private_keys",
    "public_schema",
]

#: The OpenAPI vendor-extension prefix (plan v1 §1.2). Matched, never listed:
#: removing ``x-validator`` by name would miss ``x-anything`` later.
PRIVATE_PREFIX: Final[str] = "x-"

#: Keywords whose values are nested schemas. Recursion is deliberately this
#: narrow: ``enum`` and ``default`` hold *values*, so a mapping inside them is
#: data, not a subschema whose keys need filtering (§3.2).
_SUBSCHEMA_KEYWORDS: Final[tuple[str, ...]] = ("items", "additionalProperties")


def _iter_subschemas(schema: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
    """Yield every direct child subschema of ``schema`` in canonical order."""
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for subschema in properties.values():
            if isinstance(subschema, Mapping):
                yield subschema
    for keyword in _SUBSCHEMA_KEYWORDS:
        value = schema.get(keyword)
        if isinstance(value, Mapping):
            yield value
        elif isinstance(value, (list, tuple)):
            for subschema in value:
                if isinstance(subschema, Mapping):
                    yield subschema


def _project_value(
    keyword: str,
    value: Any,
    allowlist: frozenset[str],
    documented_drops: frozenset[str],
) -> Any:
    """Return a deep copy of ``value``, filtering nested schemas in place."""
    if keyword == "properties" and isinstance(value, Mapping):
        projected: dict[str, Any] = {}
        for name, subschema in value.items():
            # The member name is data: copied verbatim, never filtered (D1).
            if isinstance(subschema, Mapping):
                projected[name] = _project(subschema, allowlist, documented_drops)
            else:
                projected[name] = copy.deepcopy(subschema)
        return projected
    if keyword in _SUBSCHEMA_KEYWORDS:
        if isinstance(value, Mapping):
            return _project(value, allowlist, documented_drops)
        if isinstance(value, (list, tuple)):
            return [
                _project(item, allowlist, documented_drops)
                if isinstance(item, Mapping)
                else copy.deepcopy(item)
                for item in value
            ]
    return copy.deepcopy(value)


def _project(
    schema: Mapping[str, Any],
    allowlist: frozenset[str],
    documented_drops: frozenset[str],
) -> dict[str, Any]:
    """Filter one schema level, recursing into its subschemas."""
    projected: dict[str, Any] = {}
    for keyword, value in schema.items():
        if keyword.startswith(PRIVATE_PREFIX):
            continue
        if keyword in allowlist:
            projected[keyword] = _project_value(keyword, value, allowlist, documented_drops)
            continue
        if keyword in documented_drops:
            continue
        if keyword not in CANONICAL_KEYWORDS:
            raise ProjectionError(f"keyword-not-canonical: {keyword}")
        raise ProjectionError(f"keyword-undocumented-drop: {keyword}")
    return projected


def public_schema(
    schema: Mapping[str, Any],
    allowlist: frozenset[str],
    documented_drops: frozenset[str],
) -> dict[str, Any]:
    """Return a filtered, deep-copied, model-visible copy of ``schema``.

    ``x-*`` keys are removed at every depth; allowlisted keywords are copied
    verbatim in canonical insertion order; a canonical keyword the provider
    cannot express is removed only if ``documented_drops`` records it.

    Raises:
        ProjectionError: the schema uses a key that is neither private nor
            canonical, or a canonical keyword that is neither allowlisted nor
            recorded as a documented drop. The reason names the keyword; the
            input ``schema`` is never mutated.
    """
    return _project(schema, allowlist, documented_drops)


def iter_keywords(schema: Mapping[str, Any]) -> frozenset[str]:
    """Return every keyword appearing at any depth in every subschema.

    ``properties`` member names are not keywords and are skipped; the recursion
    follows ``properties``, ``items`` and ``additionalProperties`` exactly as
    :func:`public_schema` does. ``x-*`` keys are reported: they are what the
    drift guard must find recorded in a drop table (§6.3).
    """
    found: set[str] = set()
    stack: list[Mapping[str, Any]] = [schema]
    while stack:
        node = stack.pop()
        found.update(key for key in node if isinstance(key, str))
        stack.extend(_iter_subschemas(node))
    return frozenset(found)


def iter_private_keys(value: Any) -> frozenset[str]:
    """Return every ``x-*`` key anywhere in ``value``'s mapping tree.

    This is a structural JSON walk, not a schema walk: a list element and a
    ``properties`` member name are both visited, because the payload invariant
    (P1) is about keys the model could see, not about vocabulary (D14).
    """
    found: set[str] = set()
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, Mapping):
            for key, child in node.items():
                if isinstance(key, str) and key.startswith(PRIVATE_PREFIX):
                    found.add(key)
                stack.append(child)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)
    return frozenset(found)
