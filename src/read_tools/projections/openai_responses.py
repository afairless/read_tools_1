"""OpenAI Responses tool projection (plan v1 §5.2, D6).

```json
{"type": "function", "name": ..., "description": ..., "parameters": S}
```

The Responses API takes a *flat* function tool object -- ``type`` is the only
sibling marker -- where Chat Completions nests the same three fields under
``function`` (§5.1 vs §5.2). ``S`` is
``public_schema(tool.parameters, ALLOWLIST["openai_responses"],
DROPS["openai_responses"])``: the canonical schema minus every ``x-*`` keyword,
identical to the chat payload because both anchors accept JSON Schema and the
tables are the same.

``strict`` is **not emitted by default** (D6). ``to_tool(tool, strict=True)``
appends ``"strict": true`` only after :func:`_require_strict_compatible` has
accepted the filtered schema, so a payload the API would reject is refused with
a :class:`ProjectionError` instead of being emitted. Strict mode requires, at
every object level, that every ``properties`` member is listed in ``required``
and that ``additionalProperties`` is ``False``. Seven of the 23 shipped tools
already satisfy this (``command_available``, ``read_env_var``,
``service_status``, ``memory_usage``, ``load_average``, ``git_show``,
``calculator``); the other sixteen carry optional parameters with defaults,
which strict mode forbids. The set is pinned test-side as
``EXPECTED_STRICT_COMPATIBLE``.

Provider-doc revision observed (plan v1 §13): OpenAI *Responses API* reference,
``POST /v1/responses`` function-tool schema -- flat ``{type, name, description,
parameters, strict}`` objects, with ``strict`` requiring every property to be
required and ``additionalProperties: false`` -- as read on 2026-12-10. No
network check is possible offline (D9); re-verify at integration time.

The module is pure and deterministic (D10): no I/O, no cached payload, fresh
deep copies on every call, and the catalog types are imported only under
``TYPE_CHECKING`` so there is no import cycle with ``read_tools.catalog``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final

from read_tools.projections._errors import ProjectionError
from read_tools.projections._schema import public_schema
from read_tools.projections._tables import ALLOWLIST, DROPS

if TYPE_CHECKING:
    from read_tools.catalog import Catalog, CatalogTool

__all__ = ["to_tool", "tools"]

#: The provider key this adapter reads from the shared tables (§6.2).
_PROVIDER: Final[str] = "openai_responses"

#: The JSON-pointer-ish label for the root schema, used in refusal reasons.
_ROOT_PATH: Final[str] = "$"


def _child_path(path: str, name: str) -> str:
    """Return the dotted path of a property below ``path``."""
    return f"{path}.{name}"


def _strict_violation(schema: Mapping[str, Any], path: str) -> str | None:
    """Return the first strict-mode violation in ``schema``, or ``None``.

    Every object level -- a schema declaring ``type: "object"`` or carrying
    ``properties`` -- must list all of its properties in ``required`` and set
    ``additionalProperties`` to ``False``. ``items`` subschemas are visited too,
    so a nested optional argument is caught at its own level rather than only
    at the root. Diagnostic paths use ``$`` for the root, ``.`` between levels
    and ``[]`` for array items; only property names appear, never values.
    """
    properties = schema.get("properties")
    if schema.get("type") == "object" or isinstance(properties, Mapping):
        if isinstance(properties, Mapping):
            required = schema.get("required")
            required_names = set(required) if isinstance(required, (list, tuple)) else set()
            for name in properties:
                if name not in required_names:
                    return f"strict-optional-property: {_child_path(path, name)}"
        if schema.get("additionalProperties") is not False:
            return f"strict-additional-properties: {path}"
    if isinstance(properties, Mapping):
        for name, subschema in properties.items():
            if isinstance(subschema, Mapping):
                violation = _strict_violation(subschema, _child_path(path, name))
                if violation is not None:
                    return violation
    items = schema.get("items")
    if isinstance(items, Mapping):
        return _strict_violation(items, f"{path}[]")
    if isinstance(items, (list, tuple)):
        for subschema in items:
            if isinstance(subschema, Mapping):
                violation = _strict_violation(subschema, f"{path}[]")
                if violation is not None:
                    return violation
    return None


def _require_strict_compatible(schema: Mapping[str, Any]) -> None:
    """Refuse a filtered schema that OpenAI ``strict`` mode cannot express.

    Raises:
        ProjectionError: context-free, naming the first offending property (or
            the object level whose ``additionalProperties`` is not ``False``);
            :func:`to_tool` re-raises it with the provider and tool name. The
            reason never carries a default, enum member or description.
    """
    violation = _strict_violation(schema, _ROOT_PATH)
    if violation is not None:
        raise ProjectionError(violation)


def to_tool(tool: CatalogTool, *, strict: bool = False) -> dict[str, Any]:
    """Return the Responses payload for one tool (§5.2).

    The filter is context-free, so a refusal from
    :func:`~read_tools.projections._schema.public_schema` -- and the strict
    compatibility check that follows it -- is re-raised with the provider and
    tool name filled in (§3.2, §4). ``strict`` is emitted only on request and
    only after the check passes (D6). The returned payload shares no object
    with ``tool``.
    """
    try:
        parameters = public_schema(tool.parameters, ALLOWLIST[_PROVIDER], DROPS[_PROVIDER])
        if strict:
            _require_strict_compatible(parameters)
    except ProjectionError as exc:
        raise ProjectionError(exc.reason, provider=_PROVIDER, tool_name=tool.name) from exc
    payload: dict[str, Any] = {
        "type": "function",
        "name": tool.name,
        "description": tool.description,
        "parameters": parameters,
    }
    if strict:
        payload["strict"] = True
    return payload


def tools(catalog: Catalog, *, strict: bool = False) -> list[dict[str, Any]]:
    """Return one payload element per tool, in catalog order (§4)."""
    return [to_tool(tool, strict=strict) for tool in catalog.tools]
