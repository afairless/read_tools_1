"""Amazon Bedrock Converse ``toolSpec`` projection (plan v1 §5.5, D8).

```json
{"toolSpec": {"name": ..., "description": ..., "inputSchema": {"json": S}}}
```

Bedrock wraps the JSON Schema twice: the tool definition is a ``toolSpec``
object, and its ``inputSchema`` is a member holding the schema under ``json``.
``S`` is ``public_schema(tool.parameters, ALLOWLIST["bedrock"],
DROPS["bedrock"])`` -- the canonical schema minus every ``x-*`` keyword. Bedrock
accepts JSON Schema, so ``additionalProperties: false`` survives and the "no
extra arguments" constraint reaches the model. The schema is emitted as a
mapping, never as a JSON string: the ``json`` member is the parsed document
Bedrock's API takes.

Bedrock requires a tool name matching ``[a-zA-Z0-9_-]{1,64}``. A mismatch is
refused with a :class:`ProjectionError`, never renamed: the tool name is the
only handle a host has for matching a tool-use block back to its declaration
(D11, §5.5).

Provider-doc revision observed (plan v1 §13): Amazon Bedrock *Converse API* --
tool use -- a ``toolSpec`` object of
``{name, description, inputSchema: {json}}`` with the
``[a-zA-Z0-9_-]{1,64}`` tool-name rule and a JSON Schema document in the
``json`` member -- as read on 2026-12-10. No network check is possible offline
(D9); re-verify at integration time.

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
_PROVIDER: Final[str] = "bedrock"

#: The name shape Bedrock documents for a tool specification (§5.5).
_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def _require_expressible_name(name: str) -> None:
    """Refuse a tool name Bedrock cannot carry, without renaming it.

    Raises:
        ProjectionError: context-free, tagged ``name-shape``; :func:`to_tool`
            re-raises it with the provider and tool name filled in. The reason
            carries no part of the rejected name, so a malformed identifier
            cannot leak into a log through the reason.
    """
    if _NAME_PATTERN.fullmatch(name) is None:
        raise ProjectionError("name-shape")


def to_tool(tool: CatalogTool) -> dict[str, Any]:
    """Return the ``toolSpec`` payload for one tool (§5.5).

    Both refusals -- the name shape and the context-free
    :func:`~read_tools.projections._schema.public_schema` filter -- are re-raised
    with the provider and tool name filled in (§3.2, §4). The returned payload
    shares no object with ``tool``.
    """
    try:
        _require_expressible_name(tool.name)
        parameters = public_schema(tool.parameters, ALLOWLIST[_PROVIDER], DROPS[_PROVIDER])
    except ProjectionError as exc:
        raise ProjectionError(exc.reason, provider=_PROVIDER, tool_name=tool.name) from exc
    return {
        "toolSpec": {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": {"json": parameters},
        }
    }


def tools(catalog: Catalog) -> list[dict[str, Any]]:
    """Return one ``toolSpec`` payload per tool, in catalog order (§4)."""
    return [to_tool(tool) for tool in catalog.tools]
