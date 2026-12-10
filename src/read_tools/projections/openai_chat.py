"""OpenAI Chat Completions tool projection (plan v1 §5.1, D4).

```json
{"type": "function",
 "function": {"name": ..., "description": ..., "parameters": S}}
```

``S`` is ``public_schema(tool.parameters, ALLOWLIST["openai_chat"],
DROPS["openai_chat"])``: the canonical schema minus every ``x-*`` keyword, which
is the disclosure fix this module exists for (§1.2). Nothing else changes --
no rename, no reorder, no value change -- so the payload differs from the
pre-fix one by removed private keys alone.

The envelope carries exactly three ``function`` keys. Chat Completions accepts
``strict`` *inside* ``function``; it is not emitted, because the shipped
integration does not use it and adding it is a separate decision (D6, §5.1).
No metadata (``title``, ``category``, ``limits``, ``exec``) has a home in this
format, so none is projected (D8, §1.3).

``Catalog.to_openai_tool``/``to_openai_tools`` remain as compatibility aliases
that call :func:`to_tool` through a local import (D4, §7); this module therefore
imports the catalog types only under ``TYPE_CHECKING`` and there is no cycle.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

from read_tools.projections._errors import ProjectionError
from read_tools.projections._schema import public_schema
from read_tools.projections._tables import ALLOWLIST, DROPS

if TYPE_CHECKING:
    from read_tools.catalog import Catalog, CatalogTool

__all__ = ["to_tool", "tools"]

#: The provider key this adapter reads from the shared tables (§6.2).
_PROVIDER: Final[str] = "openai_chat"


def to_tool(tool: CatalogTool) -> dict[str, Any]:
    """Return the Chat Completions payload for one tool (§5.1).

    The filter is context-free, so a refusal from
    :func:`~read_tools.projections._schema.public_schema` is re-raised with the
    provider and tool name filled in (§3.2, §4). The returned payload shares no
    object with ``tool``.
    """
    try:
        parameters = public_schema(tool.parameters, ALLOWLIST[_PROVIDER], DROPS[_PROVIDER])
    except ProjectionError as exc:
        raise ProjectionError(exc.reason, provider=_PROVIDER, tool_name=tool.name) from exc
    function: dict[str, Any] = {
        "name": tool.name,
        "description": tool.description,
        "parameters": parameters,
    }
    return {"type": "function", "function": function}


def tools(catalog: Catalog) -> list[dict[str, Any]]:
    """Return one payload element per tool, in catalog order (§4)."""
    return [to_tool(tool) for tool in catalog.tools]
