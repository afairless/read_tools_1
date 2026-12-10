"""Gemini function-declaration projection (plan v1 §5.4, D7).

```json
{"functionDeclarations": [{"name": ..., "description": ..., "parameters": S_g}]}
```

The fragment is returned **bare** -- without the outer ``{"tools": [...]}`` --
because that placement is request-shaped, not tool-shaped (§5.4). This is the
one adapter whose :func:`tools` returns a mapping rather than a list: Gemini's
fragment is itself a keyed object, and splitting the key from its list would
force every caller to rebuild it. :func:`to_tool` still yields one declaration
per tool, which is what the per-tool tests and the golden payloads compare.

``S_g`` is ``S`` after the plan's **only** transform pass, applied to a schema
:func:`~read_tools.projections._schema.public_schema` has already filtered:

| Canonical | Gemini |
| --- | --- |
| ``type: "object"/…`` | ``"OBJECT"/…`` (the uppercase ``Type`` enum, §5.4) |
| ``type: [X, "null"]`` | ``type: "X-UPPER", nullable: true`` |
| ``type: [A, B]`` (both non-null) | refused: Gemini has no union type |
| ``type: [X, "null", "null"]`` | normalised to the two-member case |
| ``additionalProperties`` | dropped, recorded in ``DROPS["gemini"]`` (§6.2) |

The single semantic loss is deliberate and stated: a Gemini model is not told
"no extra arguments". If it emits an unexpected key, the executor's
``Draft202012Validator`` still refuses it with ``E_INVALID_ARGUMENT``; the
constraint moves from generation time to dispatch time, it does not disappear
(§6.2, §13). Nothing else is rewritten, so P5 holds: every field the model sees
exists verbatim in the catalog except for these documented transforms.

Provider-doc revision observed (plan v1 §13): Google *Gemini API* -- Function
calling -- ``Tool.functionDeclarations[]`` with a ``FunctionDeclaration`` of
``{name, description, parameters}``, where ``parameters`` is the OpenAPI-subset
``Schema`` object with an uppercase ``Type`` enum, ``nullable`` instead of union
types and no ``additionalProperties`` field -- as read on 2026-12-10. No network
check is possible offline (D9); re-verify at integration time.

The module is pure and deterministic (D10): no I/O, no cached payload, fresh
deep copies on every call, and the catalog types are imported only under
``TYPE_CHECKING`` so there is no import cycle with ``read_tools.catalog``.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final

from read_tools.projections._errors import ProjectionError
from read_tools.projections._schema import public_schema
from read_tools.projections._tables import ALLOWLIST, DROPS

if TYPE_CHECKING:
    from read_tools.catalog import Catalog, CatalogTool

__all__ = ["to_tool", "tools"]

#: The provider key this adapter reads from the shared tables (§6.2).
_PROVIDER: Final[str] = "gemini"

#: Label for the root schema in refusal reasons, as in ``openai_responses``.
_ROOT_PATH: Final[str] = "$"

#: The JSON Schema spelling of "no value", which becomes ``nullable`` (§5.4).
_NULL: Final[str] = "null"

#: The lowercase canonical types Gemini's ``Type`` enum can express. ``null``
#: is included because it is legal in a union; the enum member happens to be
#: ``NULL``, so uppercasing is total over this set.
_GEMINI_TYPES: Final[frozenset[str]] = frozenset(
    {"object", "string", "integer", "number", "boolean", "array", _NULL}
)


def _child_path(path: str, name: str) -> str:
    """Return the dotted path of a property below ``path``."""
    return f"{path}.{name}"


def _upper_type(member: str, path: str) -> str:
    """Return the uppercase Gemini ``Type`` member for one canonical type."""
    if member not in _GEMINI_TYPES:
        raise ProjectionError(f"type-unsupported: {path}")
    return member.upper()


def _normalise_type(value: Any, path: str) -> tuple[str, bool]:
    """Return ``(upper_type, nullable)`` for a canonical ``type`` value.

    A single string is uppercased. A list is deduplicated in place order; if one
    distinct non-``null`` member remains it is uppercased and ``nullable`` is
    true exactly when the list also contained ``null``. Any other list -- two
    distinct members, or none -- is refused: Gemini's schema object has no union
    type, and silently picking one member would change the contract (§5.4).

    Raises:
        ProjectionError: context-free, naming the schema path only; the
            offending values are never echoed. :func:`to_tool` re-raises it with
            the provider and tool name filled in.
    """
    if isinstance(value, str):
        return _upper_type(value, path), False
    if isinstance(value, (list, tuple)):
        members: list[str] = []
        for member in value:
            if not isinstance(member, str):
                raise ProjectionError(f"type-unsupported: {path}")
            if member not in members:
                members.append(member)
        non_null = [member for member in members if member != _NULL]
        if len(non_null) != 1:
            raise ProjectionError(f"type-union: {path}")
        return _upper_type(non_null[0], path), _NULL in members
    raise ProjectionError(f"type-unsupported: {path}")


def _transform_subschema(value: Any, path: str) -> Any:
    """Transform one nested schema value, copying anything that is not one."""
    if isinstance(value, Mapping):
        return _transform(value, path)
    return copy.deepcopy(value)


def _transform(schema: Mapping[str, Any], path: str) -> dict[str, Any]:
    """Return ``schema`` with every ``type`` mapped to Gemini's vocabulary.

    The walk mirrors :func:`~read_tools.projections._schema.public_schema`:
    ``properties`` subschemas, ``items`` (schema or list of schemas) and nothing
    else. ``additionalProperties`` needs no branch because the allowlist has
    already dropped it. Insertion order is preserved and ``nullable`` is placed
    directly after ``type``, so a diff against the catalog stays readable.
    """
    transformed: dict[str, Any] = {}
    for keyword, value in schema.items():
        if keyword == "type":
            upper, nullable = _normalise_type(value, path)
            transformed["type"] = upper
            if nullable:
                transformed["nullable"] = True
            continue
        if keyword == "properties" and isinstance(value, Mapping):
            members: dict[str, Any] = {}
            for name, subschema in value.items():
                members[name] = _transform_subschema(subschema, _child_path(path, name))
            transformed["properties"] = members
            continue
        if keyword == "items":
            if isinstance(value, (list, tuple)):
                transformed["items"] = [
                    _transform_subschema(subschema, f"{path}[]") for subschema in value
                ]
            else:
                transformed["items"] = _transform_subschema(value, f"{path}[]")
            continue
        transformed[keyword] = copy.deepcopy(value)
    return transformed


def to_tool(tool: CatalogTool) -> dict[str, Any]:
    """Return the single function declaration for one tool (§5.4).

    The filter and the transform are both context-free, so a refusal from
    either is re-raised with the provider and tool name filled in (§3.2, §4).
    The returned declaration shares no object with ``tool``.
    """
    try:
        parameters = public_schema(tool.parameters, ALLOWLIST[_PROVIDER], DROPS[_PROVIDER])
        parameters = _transform(parameters, _ROOT_PATH)
    except ProjectionError as exc:
        raise ProjectionError(exc.reason, provider=_PROVIDER, tool_name=tool.name) from exc
    return {
        "name": tool.name,
        "description": tool.description,
        "parameters": parameters,
    }


def tools(catalog: Catalog) -> dict[str, Any]:
    """Return the bare ``functionDeclarations`` fragment, one per tool (§5.4).

    One declaration per tool, in catalog order. The caller adds the surrounding
    ``{"tools": [...]}`` because that placement is request-shaped (§5.4).
    """
    return {"functionDeclarations": [to_tool(tool) for tool in catalog.tools]}
