"""Model Context Protocol tool-declaration projection (plan v1 §5.6, D8).

```json
{"name": ..., "title": ..., "description": ...,
 "inputSchema": S, "outputSchema": R,
 "annotations": {"title": ..., "readOnlyHint": true, "destructiveHint": false,
                 "idempotentHint": true, "openWorldHint": false}}
```

The payload is a ``tools/list`` *result* fragment, not a request: the caller
places the declarations under the protocol's ``tools`` key. No transport ships
with this adapter (D9, §12) -- an MCP server is a separate trust boundary, and
this plan stops at the declarations a server would serve.

MCP is the only target with a home for two fields the others drop (D8):

* ``returns`` becomes ``outputSchema``; ``R`` is
  ``public_schema(tool.returns, ALLOWLIST["mcp"], DROPS["mcp"])``, so the
  executor's ``x-*`` taxonomy stays out of it exactly as for ``S``.
* ``read_only`` becomes a claim, not a forwarded keyword: ``annotations`` is
  emitted only after D12's assertion that :attr:`CatalogTool.read_only` is
  ``True``. A catalog carrying a writable tool must fail loudly rather than be
  mislabelled ``readOnlyHint: true``.

``idempotentHint: true`` is a side-effect claim, not a determinism claim:
``disk_usage`` may return different numbers, but repeating it has no additional
effect. ``openWorldHint: false`` records that every tool reads the local system
only. ``title`` appears twice (top level and inside ``annotations``) because MCP
defines both and some clients read only one; there is no deduplication
heuristic (§13). ``category`` stays out entirely: MCP has no extension slot for
it, and inventing metadata the protocol does not define is worse than omitting
it. A tool that declares no ``title`` simply omits both surfaces rather than
serialising ``null``.

MCP expects an object output schema for structured results, so a ``returns``
that is missing or not ``type: "object"`` is refused rather than projected:
an ``outputSchema`` of another shape would misdescribe the tool (§5.6, A4).

Provider-doc revision observed (plan v1 §13): Model Context Protocol -- *Tools*
-- a ``tools/list`` result entry of ``{name, title, description, inputSchema,
outputSchema, annotations}``, where both schemas are JSON Schema objects and
``annotations`` carries ``{title, readOnlyHint, destructiveHint,
idempotentHint, openWorldHint}`` -- as read on 2026-12-10. No network check is
possible offline (D9); re-verify at integration time.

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
_PROVIDER: Final[str] = "mcp"

#: The only ``returns`` shape MCP can express as a structured output schema.
_OBJECT_TYPE: Final[str] = "object"


def _structured_returns(tool: CatalogTool) -> Mapping[str, Any]:
    """Return ``tool.returns`` if MCP can carry it as ``outputSchema``.

    Raises:
        ProjectionError: context-free, tagged ``returns-not-object``. The
            reason names neither the declared type nor any other schema value,
            so a malformed return cannot leak into a log (D11, §4).
    """
    returns = tool.returns
    if not isinstance(returns, Mapping) or returns.get("type") != _OBJECT_TYPE:
        raise ProjectionError("returns-not-object")
    return returns


def _require_read_only(tool: CatalogTool) -> None:
    """Assert D12 before ``annotations`` claims ``readOnlyHint: true``.

    Raises:
        ProjectionError: context-free, tagged ``read-only-required``. The
            projection refuses rather than mislabel a writable tool as read
            only, because that annotation is a safety claim about the tool.
    """
    if tool.read_only is not True:
        raise ProjectionError("read-only-required")


def _annotations(tool: CatalogTool) -> dict[str, Any]:
    """Return the D12 annotations for a read-only tool (§5.6).

    ``title`` is included only when the tool declares one: MCP allows a
    declaration without it, and a ``null`` title is not the same statement as
    an absent one.
    """
    annotations: dict[str, Any] = {}
    if tool.title is not None:
        annotations["title"] = tool.title
    annotations["readOnlyHint"] = True
    annotations["destructiveHint"] = False
    annotations["idempotentHint"] = True
    annotations["openWorldHint"] = False
    return annotations


def to_tool(tool: CatalogTool) -> dict[str, Any]:
    """Return the ``tools/list`` declaration for one tool (§5.6).

    Both invariants are checked before anything is projected: D12's read-only
    assertion, then the structured-returns shape. The filter refusals and the
    return-shape refusal are re-raised with the provider and tool name filled in
    (§3.2, §4). The returned declaration shares no object with ``tool``.
    """
    try:
        _require_read_only(tool)
        returns = _structured_returns(tool)
        input_schema = public_schema(tool.parameters, ALLOWLIST[_PROVIDER], DROPS[_PROVIDER])
        output_schema = public_schema(returns, ALLOWLIST[_PROVIDER], DROPS[_PROVIDER])
    except ProjectionError as exc:
        raise ProjectionError(exc.reason, provider=_PROVIDER, tool_name=tool.name) from exc

    declaration: dict[str, Any] = {"name": tool.name}
    if tool.title is not None:
        declaration["title"] = tool.title
    declaration["description"] = tool.description
    declaration["inputSchema"] = input_schema
    declaration["outputSchema"] = output_schema
    declaration["annotations"] = _annotations(tool)
    return declaration


def tools(catalog: Catalog) -> list[dict[str, Any]]:
    """Return one ``tools/list`` declaration per tool, in catalog order (§4)."""
    return [to_tool(tool) for tool in catalog.tools]
