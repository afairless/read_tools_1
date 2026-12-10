"""Anchored catalog ingestion for the committed provider specs (export plan §2-§5).

The six provider payloads are committed JSON artifacts, not a runtime
dependency: a harness that runs no Python reads ``specs/<provider>.json``. This
module is the ingestion layer of the build step that produces them, and it sits
beside :mod:`read_tools.catalog` rather than inside
:mod:`read_tools.projections`, because the projection package is pure,
deterministic and I/O-free (model projections plan v1 §2, export plan §5.1):

```text
tools/tools.json  →  load_for_export  →  Catalog + raw bytes
                  →  build_specs  →  render_payload  →  payloads_digest
                  →  build_manifest  →  render_manifest
```

This file carries the ingestion and transformation layers of the exporter: the
anchored load, the payload builders and every rendering rule. The writer and
the drift checker arrive with a later step of the implementation plan. The
transformation layer is pure: :func:`build_spec` is a thin call to
``projections.project_tools``, :func:`build_specs` walks ``PROVIDERS``, and the
renderers apply the byte contract (export plan §4) -- payloads keep the
adapter's key order (``sort_keys=False``) and carry exactly one trailing
newline, while the manifest is the only document rendered with
``sort_keys=True``. :func:`payloads_digest` is fed by the same renders a writer
will emit, so the digest cannot describe a set different from the files (E13).

The load is defined here — not in the CLI — because two rules must hold for
every call and cannot be the caller's responsibility (export plan §2-§5):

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
import hashlib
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
from read_tools.projections import PROVIDERS, project_tools

if TYPE_CHECKING:
    from read_tools.catalog import Catalog

__all__ = [
    "ALL_PROVIDERS",
    "EXPORT_CWD",
    "GENERATOR",
    "MANIFEST_FILENAME",
    "SPEC_FORMAT_VERSION",
    "anchor_policy_roots",
    "build_manifest",
    "build_spec",
    "build_specs",
    "load_for_export",
    "payloads_digest",
    "render_manifest",
    "render_payload",
    "spec_filename",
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


def spec_filename(provider: str) -> str:
    """Return the artifact filename for one provider: ``<provider>.json``.

    The filename is derived rather than stored in a table, so the provider file
    set is exactly ``{f"{p}.json" for p in PROVIDERS}`` and a new provider
    cannot ship without a name (export plan §2).
    """
    return f"{provider}.json"


def build_spec(catalog: Catalog, provider: str) -> Any:
    """Return the payload that belongs in ``spec_filename(provider)``.

    A thin call to :func:`read_tools.projections.project_tools`, so tests, the
    writer and the manifest share one definition of "what goes in a file"
    (export plan §5.2). Nothing is renamed, sorted, filtered, wrapped or
    re-keyed: element order is catalog order and key order is the adapter's.

    Raises:
        ProjectionError: if ``provider`` is not one of ``PROVIDERS``; the
            dispatcher, not this function, owns that refusal.
    """
    return project_tools(catalog, provider)


def build_specs(catalog: Catalog) -> dict[str, Any]:
    """Return ``{provider: payload}`` for every provider, in ``PROVIDERS`` order.

    The order is the signed-off D5 order, not a set: the manifest, the digest
    and the writer all consume it, so the payload set has one canonical
    sequence (export plan §3, §5.2).
    """
    return {provider: build_spec(catalog, provider) for provider in PROVIDERS}


def render_payload(payload: Any) -> str:
    """Serialise one provider payload per the byte contract (export plan §4).

    ``indent=2``, ``ensure_ascii=False`` and ``sort_keys=False``: indentation
    is for a human reading the artifact, non-ASCII text stays literal, and key
    order remains the adapter's insertion order (v1 D10). Exactly one trailing
    newline is appended. The result is deterministic for the same payload.
    """
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def render_manifest(manifest: Mapping[str, Any]) -> str:
    """Serialise the manifest: same byte contract, but keys sorted.

    ``sort_keys=True`` applies to the manifest only. It is a small,
    human-read document whose structure must not depend on the order of a dict
    literal in this module, while payloads keep the adapter's order (export
    plan §4). Exactly one trailing newline is appended.
    """
    return json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def payloads_digest(payloads: Mapping[str, Any]) -> str:
    """Return the SHA-256 of the rendered payloads, in ``PROVIDERS`` order.

    Each render already carries its trailing newline and the six renders are
    concatenated with no separator, so a host reproduces the digest by hashing
    its ``specs/<provider>.json`` files in ``PROVIDERS`` order (export plan §3,
    E13). Only the six provider names are read from ``payloads``: insertion
    order and additional keys do not affect the result.

    Raises:
        KeyError: if ``payloads`` is missing one of ``PROVIDERS``.
    """
    rendered = "".join(render_payload(payloads[provider]) for provider in PROVIDERS)
    return hashlib.sha256(rendered.encode("utf-8")).hexdigest()


def _declaration_count(payload: Any) -> int:
    """Return how many tool declarations one whole-catalog payload carries.

    Gemini is the only adapter whose payload is a mapping -- the bare
    ``{"functionDeclarations": [...]}`` -- so its count is the length of that
    list; for the other five the payload is the list itself (export plan §3).
    """
    if isinstance(payload, Mapping):
        return len(payload["functionDeclarations"])
    return len(payload)


def build_manifest(
    catalog: Catalog, *, catalog_sha256: str, payloads_sha256: str
) -> dict[str, Any]:
    """Return the manifest document for a full export (export plan §3).

    The manifest records the pinned export cwd and format version, the emitter,
    the catalog's identity and declared version, the digest of the rendered
    payloads, and a per-provider ``file``/``declaration_count`` table. It
    deliberately records no filesystem path, no timestamp and no payload
    content: identity is the two digests and freshness is ``--check`` (E7,
    E13). Key order here is irrelevant -- :func:`render_manifest` sorts it.

    ``catalog_sha256`` and ``payloads_sha256`` are passed in rather than
    recomputed so the writer can supply the bytes it actually read and the
    renders it actually writes; :func:`build_specs` is called once more for the
    declaration counts.
    """
    payloads = build_specs(catalog)
    return {
        "catalog": {
            "schema_version": catalog.schema_version,
            "sha256": catalog_sha256,
            "tool_count": len(catalog.tools),
        },
        "export_cwd": EXPORT_CWD,
        "format_version": SPEC_FORMAT_VERSION,
        "generator": GENERATOR,
        "payloads_sha256": payloads_sha256,
        "providers": {
            provider: {
                "file": spec_filename(provider),
                "declaration_count": _declaration_count(payloads[provider]),
            }
            for provider in PROVIDERS
        },
    }
