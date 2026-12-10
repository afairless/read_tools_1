"""Anthropic Tool Use tool projection (plan v1 §5.3, D8).

```json
{"name": ..., "description": ..., "input_schema": S}
```

The schema field is ``input_schema``, not ``parameters`` (§5.3): that is the
naming difference the provider reference documents, and the tool-use block
reuses it. ``S`` is
``public_schema(tool.parameters, ALLOWLIST["anthropic"], DROPS["anthropic"])``:
the canonical schema minus every ``x-*`` keyword. Anthropic accepts JSON Schema,
so ``additionalProperties: false`` survives and the "no extra arguments"
constraint reaches the model.

Anthropic requires a tool name matching ``^[a-zA-Z0-9_-]{1,64}$``. A mismatch is
refused with a :class:`ProjectionError`, never renamed: the result-mapping
contract between the tool name and the tool-use block depends on the names
matching exactly (D11, §5.3).

Provider-doc revision observed (plan v1 §13): Anthropic *Messages API* -- Tool
Use -- tool definition schema ``{name, description, input_schema}`` with the
``[a-zA-Z0-9_-]{1,64}`` name rule and JSON Schema input -- as read on
2026-12-10. No network check is possible offline (D9); re-verify at integration
time.

The module is pure and deterministic (D10): no I/O, no cached payload, fresh
deep copies on every call, and the catalog types are imported only under
``TYPE_CHECKING`` so there is no import cycle with ``read_tools.catalog``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Final

from read_tools.projections._errors import ProjectionError
from read_tools.projections._schema import public_schema
from read_tools.projections._tables import ALLOWLIST, DROPS

if TYPE_CHECKING:
    from read_tools.catalog import Catalog, CatalogTool

__all__ = ["to_tool", "tools"]

#: The provider key this adapter reads from the shared tables (§6.2).
_PROVIDER: Final[str] = "anthropic"

#: The name shape Anthropic documents for a tool definition (§5.3).
_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def _require_expressible_name(name: str) -> None:
    """Refuse a tool name Anthropic cannot carry, without renaming it.

    Raises:
        ProjectionError: context-free, tagged ``name-shape``; :func:`to_tool`
            re-raises it with the provider and tool name filled in. The reason
            carries no part of the rejected name, so a malformed identifier
            cannot leak into a log through the reason.
    """
    if _NAME_PATTERN.fullmatch(name) is None:
        raise ProjectionError("name-shape")


def to_tool(tool: CatalogTool) -> dict[str, Any]:
    """Return the Tool Use payload for one tool (§5.3).

    Both refusals -- the name shape and the context-free
    :func:`~read_tools.projections._schema.public_schema` filter -- are re-raised
    with the provider and tool name filled in (§3.2, §4). The returned payload
    shares no object with ``tool``.
    """
    try:
        _require_expressible_name(tool.name)
        input_schema = public_schema(tool.parameters, ALLOWLIST[_PROVIDER], DROPS[_PROVIDER])
    except ProjectionError as exc:
        raise ProjectionError(exc.reason, provider=_PROVIDER, tool_name=tool.name) from exc
    return {
        "name": tool.name,
        "description": tool.description,
        "input_schema": input_schema,
    }


def tools(catalog: Catalog) -> list[dict[str, Any]]:
    """Return one payload element per tool, in catalog order (§4)."""
    return [to_tool(tool) for tool in catalog.tools]
