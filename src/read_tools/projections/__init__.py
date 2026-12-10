"""Model-visible projections of the canonical catalog (plan v1 §7, D13).

``CatalogTool.parameters`` stays canonical because the executor dispatches on
``x-validator`` (D1); everything a model sees is built here instead, by
filtering that canonical schema through one per-provider keyword allowlist and
recording every drop (D2). Two layers, one boundary:

```text
tools/tools.json   →  CatalogTool.parameters  →  projections.<provider>  →  payload
   (canonical)          (executor-visible)         (filter, transform)     (model-visible)
```

This package re-exports the refusal type (``_errors``) and the normative keyword
tables (``_tables``), and publishes ``PROVIDERS`` with an aliased helper per
provider module that exists. The adapters arrive with their own steps, so
``PROVIDERS`` grows as each one lands: a provider is listed here only once its
module can produce a payload.

:class:`ProjectionError` is a host wiring error, not a tool result: it never
becomes an envelope code and never reaches a caller mid-dispatch (D11).
"""

from typing import Final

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

#: Providers this package can project today, in plan v1 D5 order. The aliases
#: above are per-provider because six modules each define a ``tools()`` (D5);
#: a flat re-export would keep only the last one.
PROVIDERS: Final[tuple[str, ...]] = (
    "openai_chat",
    "openai_responses",
    "anthropic",
    "gemini",
    "bedrock",
    "mcp",
)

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
]
