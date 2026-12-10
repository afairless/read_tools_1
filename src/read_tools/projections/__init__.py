"""Model-visible projections of the canonical catalog (plan v1 §7, D13).

``CatalogTool.parameters`` stays canonical because the executor dispatches on
``x-validator`` (D1); everything a model sees is built here instead, by
filtering that canonical schema through one per-provider keyword allowlist and
recording every drop (D2). Two layers, one boundary:

```text
tools/tools.json   →  CatalogTool.parameters  →  projections.<provider>  →  payload
   (canonical)          (executor-visible)         (filter, transform)     (model-visible)
```

This package re-exports only what the shared private modules own: the refusal
type (``_errors``) and the normative keyword tables (``_tables``). The provider
adapters and the ``PROVIDERS`` registry arrive with their own steps, so there is
nothing else to import yet.

:class:`ProjectionError` is a host wiring error, not a tool result: it never
becomes an envelope code and never reaches a caller mid-dispatch (D11).
"""

from read_tools.projections._errors import ProjectionError
from read_tools.projections._tables import (
    ALLOWLIST,
    CANONICAL_KEYWORDS,
    CANONICAL_PARAMETER_KEYWORDS,
    CANONICAL_RETURN_KEYWORDS,
    DROPS,
)

__all__ = [
    "ALLOWLIST",
    "CANONICAL_KEYWORDS",
    "CANONICAL_PARAMETER_KEYWORDS",
    "CANONICAL_RETURN_KEYWORDS",
    "DROPS",
    "ProjectionError",
]
