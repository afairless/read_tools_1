"""Anchored catalog ingestion for the committed provider specs (export plan §2-§5).

The six provider payloads are committed JSON artifacts, not a runtime
dependency: a harness that runs no Python reads ``specs/<provider>.json``. This
module is the ingestion layer of the build step that produces them, and it sits
beside :mod:`read_tools.catalog` rather than inside
:mod:`read_tools.projections`, because the projection package is pure,
deterministic and I/O-free (model projections plan v1 §2, export plan §5.1):

```text
tools/tools.json  →  load_for_export  →  Catalog + raw bytes  →  projections
```

This file currently carries the load half of the exporter only; the payload
builders, the writer and the drift checker arrive with later steps of the
implementation plan. The load is defined here — not in the CLI — because two
rules must hold for every call and cannot be the caller's responsibility
(export plan §2-§5):

* **The export cwd is pinned to :data:`EXPORT_CWD`.** ``load_catalog`` expands
  ``{cwd}`` in ``policy.allowed_roots`` and in path-parameter defaults, so
  loading with the process directory would bake a machine-specific string into
  a committed artifact.
* **Policy roots are anchored first.** The catalog linter refuses ``/`` as an
  allowed root (``L_ROOT_UNSAFE``), so :func:`anchor_policy_roots` replaces
  ``{cwd}`` in ``policy.allowed_roots`` with the catalog's own resolved
  directory *before* the load. Policy is never projected, so the anchor cannot
  reach an artifact; it exists only so the linter validates an honest policy.

``Catalog`` is imported under ``TYPE_CHECKING`` only: the runtime import graph
stays ``export`` → ``catalog`` → ``projections`` and nothing in
``projections/``, ``native/``, ``argv/`` or ``__init__.py`` imports this module.
Import-time side effects: none; the module writes nothing.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from read_tools.catalog import (
    CWD_PLACEHOLDER,
    REASON_PARSE,
    REASON_READ,
    REASON_STRUCTURE,
    CatalogError,
    load_catalog,
)

if TYPE_CHECKING:
    from read_tools.catalog import Catalog

__all__ = [
    "ALL_PROVIDERS",
    "EXPORT_CWD",
    "GENERATOR",
    "MANIFEST_FILENAME",
    "SPEC_FORMAT_VERSION",
    "anchor_policy_roots",
    "load_for_export",
]

#: Manifest ``format_version`` for this artifact layout (export plan §3, E16).
#: Any change that moves a byte of a payload -- indent, key order, newline
#: policy or a filename rule -- bumps it, not only a shape change.
SPEC_FORMAT_VERSION: Final[int] = 1

#: The ``cwd`` every export load pins (export plan §3, E6). A committed file
#: must not carry a machine-specific path, so ``{cwd}`` defaults record ``/``.
EXPORT_CWD: Final[str] = "/"

#: The manifest filename inside the output directory (export plan §2, §3).
MANIFEST_FILENAME: Final[str] = "manifest.json"

#: The manifest's ``generator`` value: the emitter, not a package version. The
#: repository is not installed as a distribution, so no version is recorded.
GENERATOR: Final[str] = "read_tools.export"

#: CLI sentinel for "every provider" (export plan §5.2). Never a provider name,
#: so it cannot be confused with one of ``projections.PROVIDERS``.
ALL_PROVIDERS: Final[str] = "all"


def anchor_policy_roots(document: Mapping[str, Any], *, anchor: Path) -> dict[str, Any]:
    """Return a deep copy of ``document`` with ``policy.allowed_roots`` anchored.

    Every ``{cwd}`` in a string entry of ``policy.allowed_roots`` is replaced by
    ``anchor``; nothing else is touched, so parameters, defaults, descriptions
    and the rest of the policy reach the loader exactly as written (export plan
    §5.2, E6). The replacement exists only because the catalog linter refuses
    ``/`` as an allowed root: the exporter pins ``cwd="/"`` for the artifacts,
    so the document must carry an absolute, non-root anchor instead.

    A document without a ``policy`` mapping or without an ``allowed_roots``
    list passes through unchanged (as a deep copy). The input is never mutated.
    """
    anchored: dict[str, Any] = copy.deepcopy(dict(document))
    policy = anchored.get("policy")
    if not isinstance(policy, dict):
        return anchored
    roots = policy.get("allowed_roots")
    if not isinstance(roots, list):
        return anchored
    replacement = str(anchor)
    policy["allowed_roots"] = [
        root.replace(CWD_PLACEHOLDER, replacement) if isinstance(root, str) else root
        for root in roots
    ]
    return anchored


def load_for_export(
    catalog_path: Path,
    *,
    loader: Callable[..., Catalog] = load_catalog,
) -> tuple[Catalog, bytes]:
    """Load the catalog the way an export must: anchored roots, pinned cwd.

    The one load path for the exporter (export plan §5.2, §5.3). It reads the
    catalog bytes, parses them, anchors ``policy.allowed_roots`` at the
    catalog's own resolved directory, and calls ``loader(anchored_document,
    cwd=EXPORT_CWD)``. The raw bytes are returned alongside the
    :class:`Catalog` because they are the identity the manifest records
    (``catalog.sha256``) and the only bytes the parse consumed.

    ``OSError`` becomes :class:`CatalogError` with the loader's own
    :data:`REASON_READ`, a ``JSONDecodeError`` becomes one with
    :data:`REASON_PARSE`, and a document that is not a JSON object becomes one
    with :data:`REASON_STRUCTURE`, so a missing, malformed or non-object
    catalog is a refusal the caller maps to exit status ``2`` rather than an
    escaping exception. The ``loader`` seam receives the anchored **mapping**,
    not a path, so a test can supply a prepared catalog without touching the
    filesystem contract.
    """
    try:
        raw = catalog_path.read_bytes()
    except OSError as exc:
        raise CatalogError(REASON_READ, path=str(catalog_path), detail=type(exc).__name__) from exc
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CatalogError(REASON_PARSE, path=str(catalog_path), detail=exc.msg) from exc
    if not isinstance(document, Mapping):
        # ``load_catalog`` reads a non-mapping argument as a *path*, so a JSON
        # array must be refused here, with the loader's own reason and detail,
        # rather than surfacing a ``TypeError`` from ``Path``.
        raise CatalogError(
            REASON_STRUCTURE,
            path=str(catalog_path),
            detail="document must be a JSON object",
        )
    anchored = anchor_policy_roots(document, anchor=catalog_path.resolve().parent)
    catalog = loader(anchored, cwd=EXPORT_CWD)
    return catalog, raw
