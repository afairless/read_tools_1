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

This file carries every layer of the exporter: the anchored load, the payload
builders and rendering rules, the committed-tree writer and the drift checker.
The transformation layer is pure: :func:`build_spec` is a thin call to
``projections.project_tools``, :func:`build_specs` walks ``PROVIDERS``, and the
renderers apply the byte contract (export plan §4) -- payloads keep the
adapter's key order (``sort_keys=False``) and carry exactly one trailing
newline, while the manifest is the only document rendered with
``sort_keys=True``. :func:`payloads_digest` is fed by the same renders the
writer emits, so the digest cannot describe a set different from the files
(E13).

The output layer (:func:`write_specs`, :func:`check_specs`) is where this module
touches the filesystem, and only when explicitly invoked (E4, E5):

* :func:`write_specs` builds every requested payload and the full manifest in
  memory *before* the first write, so a ``CatalogError`` or ``ProjectionError``
  leaves the output tree exactly as it was (E8). It creates an absent output
  directory but refuses a symlink, a non-directory or a non-regular target with
  ``NotADirectoryError``, and writes one file per provider plus -- for a full
  export only -- ``manifest.json`` (E15).
* :func:`check_specs` compares bytes instead of writing (E9, E10): it returns
  ordered ``"<file>: missing"``, ``"<file>: content differs"`` and
  ``"<entry>: unexpected"`` findings, uses one global expected set whatever
  ``--provider`` says (E14), and never creates the output directory.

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
    "check_specs",
    "load_for_export",
    "payloads_digest",
    "render_manifest",
    "render_payload",
    "spec_filename",
    "write_specs",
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


def _selected_providers(provider: str) -> tuple[str, ...]:
    """Return the providers one write or check covers.

    :data:`ALL_PROVIDERS` selects every name in ``PROVIDERS`` (the signed-off
    D5 order); anything else is passed through as a single name so an unknown
    provider is refused by :func:`build_spec` (the dispatcher owns that
    refusal), never silently ignored.
    """
    if provider == ALL_PROVIDERS:
        return PROVIDERS
    return (provider,)


def _require_safe_directory(out: Path) -> None:
    """Refuse an output directory that would be followed or written through.

    Tested in this order: ``is_symlink`` before ``exists`` so a dangling link
    is caught too, then a non-directory. An absent path is safe: the writer
    creates it (export plan §5.2, §7).
    """
    if out.is_symlink():
        raise NotADirectoryError(f"refusing symlink output directory: {out}")
    if out.exists() and not out.is_dir():
        raise NotADirectoryError(f"refusing non-directory output path: {out}")


def _require_safe_target(target: Path) -> None:
    """Refuse a target that is a symlink or not a regular file.

    ``is_symlink`` is tested before ``exists`` (a dangling link exists as a
    link, not as a path), and a target that exists but is a FIFO or directory
    is refused rather than written through (export plan §5.2, §7).
    """
    if target.is_symlink():
        raise NotADirectoryError(f"refusing symlink export target: {target}")
    if target.exists() and not target.is_file():
        raise NotADirectoryError(f"refusing non-regular export target: {target}")


def write_specs(
    out: Path,
    *,
    catalog_path: Path,
    provider: str = ALL_PROVIDERS,
    loader: Callable[..., Catalog] = load_catalog,
) -> tuple[Path, ...]:
    """Write the committed provider specs (and manifest) into ``out``.

    The all-or-nothing writer (export plan §5.2, §5.3, E8): load and hash the
    catalog, build every requested payload, render every document and -- for a
    full export -- build and render the manifest, all in memory, before the
    first byte is written. A ``CatalogError`` or ``ProjectionError`` therefore
    leaves ``out`` exactly as it was.

    An absent ``out`` is created (parents included). A symlink, an existing
    non-directory, or a target that is a symlink or not a regular file is
    refused with ``NotADirectoryError`` before anything is written, so an
    unsafe entry anywhere in the set cannot leave a partial tree behind.

    Files are written in ``PROVIDERS`` order, followed by ``manifest.json``
    only when ``provider == ALL_PROVIDERS``. A partial ``--provider`` write is
    a debugging convenience and never touches the manifest, because a
    one-entry manifest would misrepresent the set (E15).

    Returns:
        The paths written, in write order (providers, then the manifest).
    """
    catalog, raw = load_for_export(catalog_path, loader=loader)
    selected = _selected_providers(provider)
    payloads = {name: build_spec(catalog, name) for name in selected}
    documents: dict[str, str] = {
        spec_filename(name): render_payload(payloads[name]) for name in selected
    }
    if provider == ALL_PROVIDERS:
        manifest = build_manifest(
            catalog,
            catalog_sha256=hashlib.sha256(raw).hexdigest(),
            payloads_sha256=payloads_digest(payloads),
        )
        documents[MANIFEST_FILENAME] = render_manifest(manifest)

    # Every payload and the manifest are in memory; only the filesystem checks
    # and the writes remain, and all checks precede the first write.
    _require_safe_directory(out)
    targets = {name: out / name for name in documents}
    for target in targets.values():
        _require_safe_target(target)
    if not out.exists():
        out.mkdir(parents=True, exist_ok=True)

    written: list[Path] = []
    for name, text in documents.items():
        target = targets[name]
        target.write_text(text, encoding="utf-8", newline="\n")
        written.append(target)
    return tuple(written)


def check_specs(
    out: Path,
    *,
    catalog_path: Path,
    provider: str = ALL_PROVIDERS,
    loader: Callable[..., Catalog] = load_catalog,
) -> tuple[str, ...]:
    """Return the drift findings for ``out``; an empty tuple means fresh.

    A comparison mode, not a repair mode (E10): nothing is written and ``out``
    is never created. The expected content is rebuilt exactly as
    :func:`write_specs` would render it -- same load, same builders, same byte
    contract -- and compared as bytes, so a semantically neutral edit is still
    drift (E9).

    Findings are short, ordered strings: ``"<file>: missing"`` and
    ``"<file>: content differs"`` for the files selected by ``provider`` (and
    ``manifest.json`` on a full check), plus ``"<entry>: unexpected"`` for any
    entry outside the one global expected set ``{<p>.json for p in PROVIDERS}``
    plus ``manifest.json``, whatever ``--provider`` says (E14). Ordering is by
    filename, so stderr is stable.

    Returns:
        The findings, sorted by filename; empty when the tree is fresh.
    """
    catalog, raw = load_for_export(catalog_path, loader=loader)
    selected = _selected_providers(provider)
    payloads = {name: build_spec(catalog, name) for name in selected}
    expected: dict[str, str] = {
        spec_filename(name): render_payload(payloads[name]) for name in selected
    }
    if provider == ALL_PROVIDERS:
        manifest = build_manifest(
            catalog,
            catalog_sha256=hashlib.sha256(raw).hexdigest(),
            payloads_sha256=payloads_digest(payloads),
        )
        expected[MANIFEST_FILENAME] = render_manifest(manifest)

    findings: list[str] = []
    for name, text in expected.items():
        target = out / name
        if not target.is_file():
            findings.append(f"{name}: missing")
        elif target.read_bytes() != text.encode("utf-8"):
            findings.append(f"{name}: content differs")

    global_expected = {spec_filename(name) for name in PROVIDERS} | {MANIFEST_FILENAME}
    if out.is_dir():
        findings.extend(
            f"{entry.name}: unexpected"
            for entry in out.iterdir()
            if entry.name not in global_expected
        )
    findings.sort()
    return tuple(findings)
