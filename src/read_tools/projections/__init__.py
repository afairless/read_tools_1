"""Model-visible projections of the canonical catalog (plan v1 §7, D13).

``CatalogTool.parameters`` stays canonical because the executor dispatches on
``x-validator`` (D1); everything a model sees is built here instead, by
filtering that canonical schema through one per-provider keyword allowlist and
recording every drop (D2). Two layers, one boundary:

```text
tools/tools.json   →  CatalogTool.parameters  →  projections.<provider>  →  payload
   (canonical)          (executor-visible)         (filter, transform)     (model-visible)
```

This package re-exports the refusal type (``_errors``), the normative keyword
tables (``_tables``) and one aliased helper per provider module. ``PROVIDERS``
is finalised to the six targets of D5: a provider is listed here only once its
module can produce a payload, and every name in the tuple has an entry in the
dispatch tables below.

``project_tools``/``project_tool`` are the generic entry points (§4). They take
the provider name explicitly and never guess or fall back: an unknown provider
raises :class:`ProjectionError` listing ``PROVIDERS``. The typed helpers are
aliased because six modules each define a ``tools()`` (D5); a flat re-export
would keep only the last one. ``project_tools`` deliberately takes no options:
Responses ``strict`` is reached through that module so the uniform
``(tool, provider)`` signature stays (D6, §4).

:class:`ProjectionError` is a host wiring error, not a tool result: it never
becomes an envelope code and never reaches a caller mid-dispatch (D11).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from read_tools.projections import (
    anthropic,
    bedrock,
    gemini,
    mcp,
    openai_chat,
    openai_responses,
)
from read_tools.projections._errors import ProjectionError
from read_tools.projections._tables import (
    ALLOWLIST,
    CANONICAL_KEYWORDS,
    CANONICAL_PARAMETER_KEYWORDS,
    CANONICAL_RETURN_KEYWORDS,
    DROPS,
)
from read_tools.projections.anthropic import tools as anthropic_tools
from read_tools.projections.bedrock import tools as bedrock_tools
from read_tools.projections.gemini import tools as gemini_tools
from read_tools.projections.mcp import tools as mcp_tools
from read_tools.projections.openai_chat import tools as openai_chat_tools
from read_tools.projections.openai_responses import tools as openai_responses_tools

if TYPE_CHECKING:
    from read_tools.catalog import Catalog, CatalogTool

#: Providers this package can project, in plan v1 D5 order. The aliases above
#: are per-provider because six modules each define a ``tools()`` (D5).
PROVIDERS: Final[tuple[str, ...]] = (
    "openai_chat",
    "openai_responses",
    "anthropic",
    "gemini",
    "bedrock",
    "mcp",
)

#: Whole-catalog adapters, one per provider (§4). Gemini returns its bare
#: ``functionDeclarations`` mapping; every other provider returns a list.
_TOOLS: Final[Mapping[str, Callable[[Catalog], Any]]] = MappingProxyType(
    {
        "openai_chat": openai_chat.tools,
        "openai_responses": openai_responses.tools,
        "anthropic": anthropic.tools,
        "gemini": gemini.tools,
        "bedrock": bedrock.tools,
        "mcp": mcp.tools,
    }
)

#: Single-tool adapters, one per provider (§4). ``strict`` stays reachable
#: through ``openai_responses.to_tool`` because the dispatcher takes no options.
_TO_TOOL: Final[Mapping[str, Callable[[CatalogTool], Any]]] = MappingProxyType(
    {
        "openai_chat": openai_chat.to_tool,
        "openai_responses": openai_responses.to_tool,
        "anthropic": anthropic.to_tool,
        "gemini": gemini.to_tool,
        "bedrock": bedrock.to_tool,
        "mcp": mcp.to_tool,
    }
)


def _unknown_provider(provider: str) -> ProjectionError:
    """Return the refusal for a provider name that is not in ``PROVIDERS``.

    The reason lists every selectable provider, so a host typo is diagnosable
    from the message alone. It contains provider names only, never schema
    content (D11, §4).
    """
    return ProjectionError(
        f"unknown-provider: expected one of {', '.join(PROVIDERS)}",
        provider=provider,
    )


def project_tools(catalog: Catalog, provider: str) -> Any:
    """Return the whole model-visible payload for ``provider`` (§4).

    The shape is the adapter's: a list of declarations for five providers and
    Gemini's bare ``functionDeclarations`` mapping. Unknown providers are
    refused; there is no fallback.

    Raises:
        ProjectionError: if ``provider`` is not one of ``PROVIDERS``, listing
            the available names.
    """
    adapter = _TOOLS.get(provider)
    if adapter is None:
        raise _unknown_provider(provider)
    return adapter(catalog)


def project_tool(tool: CatalogTool, provider: str) -> Any:
    """Return the model-visible payload for one tool and ``provider`` (§4).

    ``openai_responses`` ``strict`` mode is deliberately not exposed here: use
    that module directly when the option is wanted (D6).

    Raises:
        ProjectionError: if ``provider`` is not one of ``PROVIDERS``, listing
            the available names, or if the named adapter refuses the tool.
    """
    adapter = _TO_TOOL.get(provider)
    if adapter is None:
        raise _unknown_provider(provider)
    return adapter(tool)


__all__ = [
    "ALLOWLIST",
    "CANONICAL_KEYWORDS",
    "CANONICAL_PARAMETER_KEYWORDS",
    "CANONICAL_RETURN_KEYWORDS",
    "DROPS",
    "PROVIDERS",
    "ProjectionError",
    "anthropic_tools",
    "bedrock_tools",
    "gemini_tools",
    "mcp_tools",
    "openai_chat_tools",
    "openai_responses_tools",
    "project_tool",
    "project_tools",
]
