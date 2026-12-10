"""Tests for ``src/read_tools/export.py`` -- the load, build and render layers.

The load is the one door the catalog comes through for a build step, so it must
be impossible to forget either half of the pin (export plan E6):

* ``policy.allowed_roots`` is anchored at the catalog's own resolved directory
  before the load, because the linter refuses ``/`` as an allowed root
  (``L_ROOT_UNSAFE``);
* ``cwd`` is pinned to :data:`read_tools.export.EXPORT_CWD` so no
  machine-specific path can reach a committed artifact.

These tests pin the load contract at its seams:

* :func:`anchor_policy_roots` replaces ``{cwd}`` in ``policy.allowed_roots``
  only, deep-copies, never mutates its input and passes a document without the
  list through unchanged;
* :func:`load_for_export` returns the ``Catalog`` with exactly the bytes it
  parsed, refuses a missing/unreadable/unparseable/non-object catalog as a
  :class:`CatalogError` (never an escaping ``OSError``), and pins the cwd
  through its seam;
* the shipped catalog loads through the anchored path and is refused when the
  anchor is skipped;
* the builders are the adapter's payload, never a re-derivation: one payload,
  every payload in ``PROVIDERS`` order, and a manifest whose fields and
  declaration counts match the plan's table;
* the renderers pin the byte contract exactly -- ``indent=2``, literal
  non-ASCII, adapter key order for payloads, ``sort_keys=True`` for the
  manifest, and exactly one trailing newline;
* ``payloads_digest`` is the SHA-256 of the six renders in ``PROVIDERS`` order,
  independent of mapping insertion order and extra keys;
* ``write_specs`` builds every payload and the full manifest in memory before
  the first write, creates an absent output directory, writes providers then
  the manifest (only on a full export), and refuses a symlink, a non-directory
  or a non-regular target with ``NotADirectoryError`` without leaving a partial
  tree (E8, E15);
* ``check_specs`` compares bytes and never writes: a fresh tree has no
  findings, a missing or edited file is a finding, ``unexpected`` is measured
  against one global expected set whatever ``--provider`` says, and a partial
  check compares only the selected file (E9, E10, E14);
* writing twice into one directory is idempotent and writing into two
  directories is byte-identical;
* ``export`` is not imported by ``projections/``, ``native/``, ``argv/`` or
  ``__init__.py``, so the "nothing is written" guarantee stays dispatch-scoped.

``EXPECTED_TOOL_NAMES`` is imported from ``tests/test_tools_json.py`` and
never redefined here.
"""

from __future__ import annotations

import ast
import copy
import fnmatch
import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import read_tools
from read_tools import export
from read_tools.catalog import (
    CWD_PLACEHOLDER,
    EXPECTED_TOOL_COUNT,
    REASON_PARSE,
    REASON_READ,
    REASON_STRUCTURE,
    SUPPORTED_SCHEMA_VERSION,
    Catalog,
    CatalogError,
    load_catalog,
)
from read_tools.export import (
    ALL_PROVIDERS,
    EXPORT_CWD,
    GENERATOR,
    MANIFEST_FILENAME,
    SPEC_FORMAT_VERSION,
    anchor_policy_roots,
    build_manifest,
    build_spec,
    build_specs,
    check_specs,
    load_for_export,
    payloads_digest,
    render_manifest,
    render_payload,
    spec_filename,
    write_specs,
)
from read_tools.projections import PROVIDERS, ProjectionError, project_tools
from read_tools.projections._schema import iter_private_keys
from read_tools.validate import VALIDATOR_NAMES
from tests.test_tools_json import EXPECTED_TOOL_NAMES

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "read_tools"
CATALOG_PATH = REPO_ROOT / "tools" / "tools.json"
SPECS_ROOT = REPO_ROOT / "specs"
GITIGNORE_PATH = REPO_ROOT / ".gitignore"

#: The seven committed artifacts: six provider payloads plus the manifest.
EXPECTED_ARTIFACT_FILES: Final[frozenset[str]] = frozenset(
    {spec_filename(provider) for provider in PROVIDERS} | {MANIFEST_FILENAME}
)

#: Namespace packages that must stay free of a dependency on the exporter
#: (export plan §5.2): dispatch, the pure adapters and the public API.
NON_EXPORTING_MODULES: Final[tuple[Path, ...]] = (
    SRC_ROOT / "__init__.py",
    *sorted((SRC_ROOT / "projections").glob("*.py")),
    *sorted((SRC_ROOT / "native").glob("*.py")),
    *sorted((SRC_ROOT / "argv").glob("*.py")),
)

JSON_SCALARS = st.none() | st.booleans() | st.integers() | st.text()
JSON_VALUES = st.recursive(
    JSON_SCALARS,
    lambda children: (
        st.lists(children, max_size=3) | st.dictionaries(st.text(), children, max_size=3)
    ),
    max_leaves=10,
)
JSON_DOCUMENTS = st.dictionaries(st.text(), JSON_VALUES, max_size=4)


def imported_modules(path: Path) -> set[str]:
    """Return every dotted name imported by ``path`` (``from x import y`` included)."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names.update(f"{module}.{alias.name}" if module else alias.name for alias in node.names)
    return names


# ---------------------------------------------------------------------------
# Module surface
# ---------------------------------------------------------------------------


def test_module_docstring_names_both_plans() -> None:
    """The module names model projections plan v1 §2 and this plan §2-§5."""
    docstring = export.__doc__ or ""
    assert "§2" in docstring
    assert "§5" in docstring
    assert "model projections plan v1" in docstring
    assert "ingestion" in docstring


def test_constants_pin_the_artifact_contract() -> None:
    """The five constants are the values the manifest and the CLI rely on."""
    assert SPEC_FORMAT_VERSION == 1
    assert EXPORT_CWD == "/"
    assert MANIFEST_FILENAME == "manifest.json"
    assert GENERATOR == "read_tools.export"
    assert ALL_PROVIDERS == "all"
    assert set(export.__all__) == {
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
    }


# ---------------------------------------------------------------------------
# anchor_policy_roots
# ---------------------------------------------------------------------------


def test_anchor_replaces_cwd_in_policy_roots_only(tmp_path: Path) -> None:
    """Only ``policy.allowed_roots`` changes; every other member is preserved."""
    document = json.loads(CATALOG_PATH.read_bytes())
    anchored = anchor_policy_roots(document, anchor=tmp_path)

    pinned = document["policy"]["allowed_roots"].index(CWD_PLACEHOLDER)
    assert anchored["policy"]["allowed_roots"][pinned] == str(tmp_path)
    assert CWD_PLACEHOLDER not in anchored["policy"]["allowed_roots"]
    for key, value in document.items():
        if key == "policy":
            continue
        assert anchored[key] == value
    for key, value in document["policy"].items():
        if key == "allowed_roots":
            continue
        assert anchored["policy"][key] == value
    # The input document is untouched, and the result shares no mutable state.
    assert document["policy"]["allowed_roots"][pinned] == CWD_PLACEHOLDER
    anchored["policy"]["allowed_roots"].append("mutated")
    anchored["tools"].clear()
    assert len(document["tools"]) == EXPECTED_TOOL_COUNT


def test_anchor_replaces_every_occurrence(tmp_path: Path) -> None:
    """A root that repeats the placeholder is fully expanded."""
    document = {"policy": {"allowed_roots": [f"{CWD_PLACEHOLDER}/sub/{CWD_PLACEHOLDER}", "~"]}}
    anchored = anchor_policy_roots(document, anchor=tmp_path)
    assert anchored["policy"]["allowed_roots"] == [f"{tmp_path}/sub/{tmp_path}", "~"]


@pytest.mark.parametrize(
    "document",
    [
        {},
        {"tools": []},
        {"policy": None},
        {"policy": "not a mapping"},
        {"policy": {}},
        {"policy": {"allowed_roots": "{cwd}"}},
        {"policy": {"allowed_roots": None}},
    ],
)
def test_anchor_passes_a_document_without_the_list_through(
    document: Mapping[str, Any], tmp_path: Path
) -> None:
    """A document without ``policy.allowed_roots`` is returned unchanged."""
    anchored = anchor_policy_roots(document, anchor=tmp_path)
    assert anchored == document
    assert anchored is not document


def test_anchor_preserves_non_string_roots(tmp_path: Path) -> None:
    """A non-string entry is not a path and is carried through verbatim."""
    document = {"policy": {"allowed_roots": [1, None, CWD_PLACEHOLDER]}}
    anchored = anchor_policy_roots(document, anchor=tmp_path)
    assert anchored["policy"]["allowed_roots"] == [1, None, str(tmp_path)]


@given(roots=st.lists(st.one_of(st.text(), st.integers(), st.none()), max_size=6))
def test_anchoring_is_a_pure_replacement(
    roots: list[Any], tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Property: every string root is expanded and nothing else moves."""
    anchor = tmp_path_factory.mktemp("anchor")
    document: dict[str, Any] = {
        "policy": {"allowed_roots": copy.deepcopy(roots), "denied_paths": [f"{CWD_PLACEHOLDER}/x"]},
        "tools": [{"name": "demo", "default": CWD_PLACEHOLDER}],
    }
    anchored = anchor_policy_roots(document, anchor=anchor)

    expected = [
        root.replace(CWD_PLACEHOLDER, str(anchor)) if isinstance(root, str) else root
        for root in roots
    ]
    assert anchored["policy"]["allowed_roots"] == expected
    assert anchored["policy"]["denied_paths"] == [f"{CWD_PLACEHOLDER}/x"]
    assert anchored["tools"] == [{"name": "demo", "default": CWD_PLACEHOLDER}]
    assert anchor_policy_roots(anchored, anchor=anchor) == anchored


@given(document=JSON_DOCUMENTS)
@settings(max_examples=50, deadline=None)
def test_anchoring_only_ever_touches_policy_roots(
    document: dict[str, Any], tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Property: for any JSON object the result differs at most in allowed roots."""
    anchor = tmp_path_factory.mktemp("anchor")
    original = copy.deepcopy(document)
    anchored = anchor_policy_roots(document, anchor=anchor)

    assert document == original
    policy = document.get("policy")
    roots = policy.get("allowed_roots") if isinstance(policy, dict) else None
    expected = copy.deepcopy(original)
    if isinstance(roots, list):
        expected["policy"]["allowed_roots"] = [
            root.replace(CWD_PLACEHOLDER, str(anchor)) if isinstance(root, str) else root
            for root in roots
        ]
    assert anchored == expected


# ---------------------------------------------------------------------------
# load_for_export
# ---------------------------------------------------------------------------


def test_load_for_export_loads_the_shipped_catalog() -> None:
    """The shipped catalog loads with anchored roots and a pinned cwd."""
    catalog, raw = load_for_export(CATALOG_PATH)

    assert isinstance(catalog, Catalog)
    assert raw == CATALOG_PATH.read_bytes()
    assert catalog.tool_names == EXPECTED_TOOL_NAMES
    assert len(catalog.tools) == EXPECTED_TOOL_COUNT
    roots = catalog.policy.allowed_roots
    assert str(CATALOG_PATH.resolve().parent) in roots
    assert CWD_PLACEHOLDER not in "".join(roots)

    expanded = catalog.document
    disk_usage = next(tool for tool in expanded["tools"] if tool["name"] == "disk_usage")
    assert disk_usage["parameters"]["properties"]["path"]["default"] == EXPORT_CWD


def test_load_for_export_pins_cwd_and_anchors_before_the_loader() -> None:
    """The loader seam receives the anchored mapping, not a path, and cwd ``/``."""
    seen: dict[str, Any] = {}

    def loader(document: Mapping[str, Any], *, cwd: str) -> Catalog:
        seen["document"] = document
        seen["cwd"] = cwd
        return load_catalog(document, cwd=cwd)

    catalog, raw = load_for_export(CATALOG_PATH, loader=loader)

    assert raw == CATALOG_PATH.read_bytes()
    assert isinstance(catalog, Catalog)
    assert seen["cwd"] == EXPORT_CWD
    document = seen["document"]
    assert CWD_PLACEHOLDER not in document["policy"]["allowed_roots"]
    assert str(CATALOG_PATH.resolve().parent) in document["policy"]["allowed_roots"]


def test_unanchored_load_with_the_export_cwd_is_refused(tmp_path: Path) -> None:
    """Regression guard: the anchor is what makes the pinned cwd loadable."""
    document = json.loads(CATALOG_PATH.read_bytes())

    with pytest.raises(CatalogError) as caught:
        load_catalog(document, cwd=EXPORT_CWD)
    assert caught.value.reason == "linter"
    assert [violation.code for violation in caught.value.violations] == ["L_ROOT_UNSAFE"]

    anchored = anchor_policy_roots(document, anchor=tmp_path)
    assert load_catalog(anchored, cwd=EXPORT_CWD).tool_names == EXPECTED_TOOL_NAMES


def test_missing_catalog_is_a_read_refusal(tmp_path: Path) -> None:
    """A missing catalog is a ``CatalogError``, never an escaping ``OSError``."""
    missing = tmp_path / "absent.json"
    with pytest.raises(CatalogError) as caught:
        load_for_export(missing)
    assert caught.value.reason == REASON_READ
    assert caught.value.path == str(missing)
    assert caught.value.detail == "FileNotFoundError"


def test_unreadable_catalog_path_is_a_read_refusal(tmp_path: Path) -> None:
    """A directory is unreadable as bytes and is refused the same way."""
    directory = tmp_path / "catalog-dir"
    directory.mkdir()
    with pytest.raises(CatalogError) as caught:
        load_for_export(directory)
    assert caught.value.reason == REASON_READ
    assert caught.value.detail == "IsADirectoryError"


def test_invalid_json_is_a_parse_refusal(tmp_path: Path) -> None:
    """Invalid JSON is refused with the parse reason and the decoder's message."""
    broken = tmp_path / "broken.json"
    broken.write_text('{"tools": [', encoding="utf-8")
    with pytest.raises(CatalogError) as caught:
        load_for_export(broken)
    assert caught.value.reason == REASON_PARSE
    assert caught.value.path == str(broken)
    assert caught.value.detail


def test_non_object_catalog_is_a_structure_refusal(tmp_path: Path) -> None:
    """A JSON array is handed to the loader, which refuses it by structure."""
    array_document = tmp_path / "array.json"
    array_document.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    with pytest.raises(CatalogError) as caught:
        load_for_export(array_document)
    assert caught.value.reason == REASON_STRUCTURE
    assert caught.value.detail == "document must be a JSON object"


# ---------------------------------------------------------------------------
# Import isolation
# ---------------------------------------------------------------------------


def test_dispatch_packages_do_not_import_the_exporter() -> None:
    """``projections/``, ``native/``, ``argv/`` and ``__init__.py`` stay exporter-free."""
    assert NON_EXPORTING_MODULES
    for path in NON_EXPORTING_MODULES:
        assert "read_tools.export" not in imported_modules(path), path


def test_the_package_does_not_re_export_the_exporter() -> None:
    """E5: a host never inherits a filesystem-writing function by accident."""
    assert "export" not in read_tools.__all__
    assert "load_for_export" not in read_tools.__all__


# ---------------------------------------------------------------------------
# Builders: filenames, one payload, every payload in PROVIDERS order
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def shipped_catalog() -> Catalog:
    """The shipped catalog, loaded exactly as every export loads it."""
    catalog, _ = load_for_export(CATALOG_PATH)
    return catalog


def declaration_names(provider: str, payload: Any) -> list[str]:
    """Return a payload's tool names in adapter order, whatever the nesting."""
    items = payload["functionDeclarations"] if provider == "gemini" else payload
    if provider == "openai_chat":
        return [item["function"]["name"] for item in items]
    if provider == "bedrock":
        return [item["toolSpec"]["name"] for item in items]
    return [item["name"] for item in items]


def test_spec_filename_is_the_provider_plus_json() -> None:
    """Filenames are derived from the provider name, one per ``PROVIDERS``."""
    assert [spec_filename(provider) for provider in PROVIDERS] == [
        f"{provider}.json" for provider in PROVIDERS
    ]
    assert MANIFEST_FILENAME not in {spec_filename(provider) for provider in PROVIDERS}


def test_build_spec_is_the_adapter_payload(shipped_catalog: Catalog) -> None:
    """Each spec is exactly ``project_tools`` -- never a re-derivation (§5.2)."""
    for provider in PROVIDERS:
        payload = build_spec(shipped_catalog, provider)
        assert payload == project_tools(shipped_catalog, provider)
        assert declaration_names(provider, payload) == list(EXPECTED_TOOL_NAMES)


@pytest.mark.parametrize("provider", ["", "openai", "OpenAI_Chat", "manifest", ALL_PROVIDERS])
def test_build_spec_refuses_an_unknown_provider(provider: str, shipped_catalog: Catalog) -> None:
    """The dispatcher owns the refusal; the exporter adds no fallback."""
    with pytest.raises(ProjectionError) as caught:
        build_spec(shipped_catalog, provider)
    assert caught.value.reason.startswith("unknown-provider")
    assert caught.value.provider == provider


@given(provider=st.sampled_from(PROVIDERS))
def test_build_spec_accepts_every_known_provider(provider: str, shipped_catalog: Catalog) -> None:
    """Property: every name in ``PROVIDERS`` builds without a refusal."""
    assert build_spec(shipped_catalog, provider) == project_tools(shipped_catalog, provider)


def test_build_specs_returns_every_provider_in_order(shipped_catalog: Catalog) -> None:
    """The dict order is the signed-off D5 order, and every payload is present."""
    specs = build_specs(shipped_catalog)
    assert list(specs) == list(PROVIDERS)
    assert set(specs) == set(PROVIDERS)
    for provider in PROVIDERS:
        assert specs[provider] == build_spec(shipped_catalog, provider)


def test_build_specs_does_not_mutate_the_catalog(shipped_catalog: Catalog) -> None:
    """Building twice yields the same payloads and leaves the catalog alone."""
    before = shipped_catalog.document
    assert build_specs(shipped_catalog) == build_specs(shipped_catalog)
    assert shipped_catalog.document == before


# ---------------------------------------------------------------------------
# Rendering: the byte contract (export plan §4)
# ---------------------------------------------------------------------------


def test_render_payload_pins_the_byte_contract(shipped_catalog: Catalog) -> None:
    """``indent=2``, literal non-ASCII, adapter key order, one trailing newline."""
    for provider in PROVIDERS:
        payload = build_spec(shipped_catalog, provider)
        text = render_payload(payload)
        assert text == json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
        assert text.endswith("\n")
        assert not text.endswith("\n\n")
        assert json.loads(text) == payload


def test_render_payload_preserves_key_order() -> None:
    """Keys keep insertion order, which is the adapter's contract (v1 D10)."""
    text = render_payload({"z": 1, "a": 2, "m": 3})
    assert text.index('"z"') < text.index('"a"') < text.index('"m"')
    assert json.loads(render_payload({"z": 1, "a": 2})) == {"a": 2, "z": 1}


def test_render_payload_writes_non_ascii_literally() -> None:
    """``ensure_ascii=False``: a description is not escaped into ASCII."""
    text = render_payload({"description": "café — 漢字"})
    assert "café — 漢字" in text
    assert "\\u" not in text


@given(payload=JSON_VALUES)
@settings(max_examples=50, deadline=None)
def test_render_payload_round_trips_any_json_value(payload: Any) -> None:
    """Property: every rendered payload parses back to the same value."""
    text = render_payload(payload)
    assert json.loads(text) == payload
    assert text.endswith("\n")
    assert not text.endswith("\n\n")


@given(payload=JSON_VALUES)
@settings(max_examples=50, deadline=None)
def test_render_payload_is_deterministic(payload: Any) -> None:
    """Property: the same payload renders byte-identically every time."""
    assert render_payload(payload) == render_payload(copy.deepcopy(payload))


def test_render_manifest_pins_the_byte_contract() -> None:
    """The manifest is the only document with ``sort_keys=True``."""
    manifest = {"z": 1, "a": {"n": None}, "m": [1, 2]}
    text = render_manifest(manifest)
    assert text == json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    assert text.index('"a"') < text.index('"m"') < text.index('"z"')
    assert text.endswith("\n")
    assert not text.endswith("\n\n")
    assert json.loads(text) == manifest


@given(document=JSON_DOCUMENTS)
@settings(max_examples=50, deadline=None)
def test_render_manifest_ignores_insertion_order(document: dict[str, Any]) -> None:
    """Property: two spellings of the same mapping render identically."""
    reversed_document = dict(reversed(list(document.items())))
    assert render_manifest(document) == render_manifest(reversed_document)


# ---------------------------------------------------------------------------
# payloads_digest (export plan §3, E13)
# ---------------------------------------------------------------------------


def test_payloads_digest_is_a_sha256_of_the_rendered_payloads(
    shipped_catalog: Catalog,
) -> None:
    """The digest is exactly the six renders concatenated in ``PROVIDERS`` order."""
    payloads = build_specs(shipped_catalog)
    expected = hashlib.sha256(
        "".join(render_payload(payloads[provider]) for provider in PROVIDERS).encode("utf-8")
    ).hexdigest()
    digest = payloads_digest(payloads)
    assert digest == expected
    assert len(digest) == 64
    assert digest == digest.lower()
    assert set(digest) <= set("0123456789abcdef")


def test_payloads_digest_reads_only_the_six_providers(shipped_catalog: Catalog) -> None:
    """Mapping insertion order and extra keys cannot move the digest."""
    payloads = build_specs(shipped_catalog)
    shuffled: dict[str, Any] = {provider: payloads[provider] for provider in reversed(PROVIDERS)}
    shuffled["unexpected.json"] = {"ignored": True}
    assert payloads_digest(shuffled) == payloads_digest(payloads)


def test_payloads_digest_changes_with_one_payload(shipped_catalog: Catalog) -> None:
    """A single drifted payload moves the digest -- that is why it exists."""
    payloads = build_specs(shipped_catalog)
    mutated = {**payloads, "gemini": {"functionDeclarations": []}}
    assert payloads_digest(mutated) != payloads_digest(payloads)


def test_payloads_digest_requires_every_provider() -> None:
    """A partial set is a programming error, not a digest of fewer files."""
    with pytest.raises(KeyError):
        payloads_digest({})


@given(payloads=st.dictionaries(st.sampled_from(PROVIDERS), JSON_VALUES, min_size=len(PROVIDERS)))
@settings(max_examples=25, deadline=None)
def test_payloads_digest_is_lowercase_hex(payloads: dict[str, Any]) -> None:
    """Property: any six-payload mapping digests to 64 lowercase hex digits."""
    digest = payloads_digest(payloads)
    assert len(digest) == 64
    assert set(digest) <= set("0123456789abcdef")


@given(payload=JSON_VALUES)
@settings(max_examples=25, deadline=None)
def test_payloads_digest_ignores_mapping_insertion_order(payload: Any) -> None:
    """Property: insertion order is irrelevant; ``PROVIDERS`` order is used."""
    ordered = {provider: payload for provider in PROVIDERS}
    reversed_mapping = {provider: payload for provider in reversed(PROVIDERS)}
    assert payloads_digest(ordered) == payloads_digest(reversed_mapping)


# ---------------------------------------------------------------------------
# build_manifest (export plan §3)
# ---------------------------------------------------------------------------


def test_build_manifest_records_the_contract(shipped_catalog: Catalog) -> None:
    """Every field, and only those fields, as the plan's table spells them."""
    catalog_sha256 = hashlib.sha256(CATALOG_PATH.read_bytes()).hexdigest()
    payloads = build_specs(shipped_catalog)
    digest = payloads_digest(payloads)
    manifest = build_manifest(
        shipped_catalog, catalog_sha256=catalog_sha256, payloads_sha256=digest
    )

    assert set(manifest) == {
        "catalog",
        "export_cwd",
        "format_version",
        "generator",
        "payloads_sha256",
        "providers",
    }
    assert set(manifest["catalog"]) == {"schema_version", "sha256", "tool_count"}
    assert manifest["catalog"]["sha256"] == catalog_sha256
    assert manifest["catalog"]["schema_version"] == SUPPORTED_SCHEMA_VERSION
    assert manifest["catalog"]["tool_count"] == EXPECTED_TOOL_COUNT
    assert manifest["catalog"]["tool_count"] == len(shipped_catalog.tools)
    assert manifest["export_cwd"] == EXPORT_CWD == "/"
    assert manifest["format_version"] == SPEC_FORMAT_VERSION == 1
    assert manifest["generator"] == GENERATOR
    assert manifest["payloads_sha256"] == digest

    providers = manifest["providers"]
    assert list(providers) == list(PROVIDERS)
    assert set(providers) == set(PROVIDERS)
    for provider, entry in providers.items():
        assert set(entry) == {"file", "declaration_count"}
        assert entry["file"] == spec_filename(provider) == f"{provider}.json"
        assert entry["declaration_count"] == EXPECTED_TOOL_COUNT
    assert providers["gemini"]["declaration_count"] == len(
        payloads["gemini"]["functionDeclarations"]
    )


def test_build_manifest_is_a_pure_build(shipped_catalog: Catalog) -> None:
    """Building the manifest twice is equal and does not mutate the catalog."""
    before = shipped_catalog.document
    digest = "0" * 64
    first = build_manifest(shipped_catalog, catalog_sha256=digest, payloads_sha256=digest)
    second = build_manifest(shipped_catalog, catalog_sha256=digest, payloads_sha256=digest)
    assert first == second
    assert shipped_catalog.document == before
    assert first["catalog"]["sha256"] == digest
    assert first["payloads_sha256"] == digest


def test_rendered_manifest_round_trips(shipped_catalog: Catalog) -> None:
    """The manifest renders to valid JSON with exactly one trailing newline."""
    digest = hashlib.sha256(b"catalog").hexdigest()
    manifest = build_manifest(shipped_catalog, catalog_sha256=digest, payloads_sha256=digest)
    text = render_manifest(manifest)
    assert json.loads(text) == manifest
    assert text.endswith("\n")
    assert not text.endswith("\n\n")


def test_declaration_count_handles_both_payload_shapes() -> None:
    """The one private helper reads Gemini's mapping and the five lists."""
    assert export._declaration_count([1, 2, 3]) == 3
    assert export._declaration_count({"functionDeclarations": [{}, {}]}) == 2


# ---------------------------------------------------------------------------
# write_specs: the committed-tree writer (export plan §5.2, §5.3, E8, E15)
# ---------------------------------------------------------------------------


def tree_bytes(root: Path) -> dict[str, bytes]:
    """Return ``{name: bytes}`` for every regular entry in ``root``."""
    return {entry.name: entry.read_bytes() for entry in sorted(root.iterdir()) if entry.is_file()}


def expected_documents() -> dict[str, str]:
    """Return the seven documents a full export must produce, as text."""
    catalog, raw = load_for_export(CATALOG_PATH)
    payloads = build_specs(catalog)
    documents = {
        spec_filename(provider): render_payload(payloads[provider]) for provider in PROVIDERS
    }
    manifest = build_manifest(
        catalog,
        catalog_sha256=hashlib.sha256(raw).hexdigest(),
        payloads_sha256=payloads_digest(payloads),
    )
    documents[MANIFEST_FILENAME] = render_manifest(manifest)
    return documents


def test_write_specs_writes_every_provider_then_the_manifest(tmp_path: Path) -> None:
    """A full export writes the six payloads in ``PROVIDERS`` order, then the manifest."""
    out = tmp_path / "specs"

    written = write_specs(out, catalog_path=CATALOG_PATH)

    assert [path.name for path in written] == [
        *(f"{provider}.json" for provider in PROVIDERS),
        MANIFEST_FILENAME,
    ]
    assert all(path.parent == out for path in written)
    assert all(path.is_file() for path in written)
    assert tree_bytes(out) == {
        name: text.encode("utf-8") for name, text in expected_documents().items()
    }


def test_write_specs_is_idempotent(tmp_path: Path) -> None:
    """Rewriting a correct directory changes no byte (export plan §4)."""
    out = tmp_path / "specs"
    first = write_specs(out, catalog_path=CATALOG_PATH)
    before = tree_bytes(out)

    second = write_specs(out, catalog_path=CATALOG_PATH)

    assert [path.name for path in second] == [path.name for path in first]
    assert tree_bytes(out) == before


def test_write_specs_is_deterministic_across_directories(tmp_path: Path) -> None:
    """Two runs, two directories, two machine paths: byte-identical artifacts."""
    first = tmp_path / "first"
    second = tmp_path / "nested" / "second"

    write_specs(first, catalog_path=CATALOG_PATH)
    write_specs(second, catalog_path=CATALOG_PATH)

    assert tree_bytes(first) == tree_bytes(second)


def test_write_specs_partial_provider_writes_one_file_and_no_manifest(tmp_path: Path) -> None:
    """E15: a ``--provider`` write is one payload and never touches the manifest."""
    out = tmp_path / "specs"

    written = write_specs(out, catalog_path=CATALOG_PATH, provider="gemini")

    assert [path.name for path in written] == ["gemini.json"]
    assert set(tree_bytes(out)) == {"gemini.json"}
    assert (out / "gemini.json").read_text(encoding="utf-8") == (
        expected_documents()["gemini.json"]
    )


def test_write_specs_refuses_an_unknown_provider_without_writing(tmp_path: Path) -> None:
    """The dispatcher's refusal reaches the caller before any filesystem step."""
    out = tmp_path / "specs"

    with pytest.raises(ProjectionError):
        write_specs(out, catalog_path=CATALOG_PATH, provider="bogus")

    assert not out.exists()


def crafted_catalog(tmp_path: Path) -> Path:
    """Write a catalog with one tool name Anthropic cannot carry (valid to the linter)."""
    document = json.loads(CATALOG_PATH.read_bytes())
    for tool in document["tools"]:
        if tool["name"] == "read_file":
            tool["name"] = "read-file!"
    path = tmp_path / "crafted-catalog.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_write_specs_builds_everything_before_writing_anything(tmp_path: Path) -> None:
    """E8: a ``ProjectionError`` leaves an absent output directory absent."""
    out = tmp_path / "specs"
    crafted = crafted_catalog(tmp_path)
    assert "read-file!" in load_for_export(crafted)[0].tool_names

    with pytest.raises(ProjectionError) as refused:
        write_specs(out, catalog_path=crafted)

    assert refused.value.reason == "name-shape"
    assert refused.value.tool_name == "read-file!"
    assert not out.exists()


def test_write_specs_leaves_a_populated_directory_unchanged_on_refusal(tmp_path: Path) -> None:
    """E8: no partial artifact and no half-updated manifest after a refusal."""
    out = tmp_path / "specs"
    out.mkdir()
    sentinel = out / "notes.txt"
    sentinel.write_text("keep me", encoding="utf-8")
    crafted = crafted_catalog(tmp_path)

    with pytest.raises(ProjectionError):
        write_specs(out, catalog_path=crafted)

    assert sentinel.read_text(encoding="utf-8") == "keep me"
    assert set(tree_bytes(out)) == {"notes.txt"}


def test_write_specs_refuses_a_non_directory_out(tmp_path: Path) -> None:
    """An existing regular file where the directory belongs is refused."""
    out = tmp_path / "specs"
    out.write_text("not a directory", encoding="utf-8")

    with pytest.raises(NotADirectoryError):
        write_specs(out, catalog_path=CATALOG_PATH)

    assert out.read_text(encoding="utf-8") == "not a directory"


def test_write_specs_refuses_a_symlinked_out(tmp_path: Path) -> None:
    """A symlinked output directory is refused, not followed."""
    real = tmp_path / "real"
    real.mkdir()
    out = tmp_path / "specs"
    out.symlink_to(real, target_is_directory=True)

    with pytest.raises(NotADirectoryError):
        write_specs(out, catalog_path=CATALOG_PATH)

    assert out.is_symlink()
    assert list(real.iterdir()) == []


def test_write_specs_refuses_a_dangling_symlinked_out(tmp_path: Path) -> None:
    """``is_symlink`` precedes ``exists``, so a dangling link is caught too."""
    out = tmp_path / "specs"
    out.symlink_to(tmp_path / "absent", target_is_directory=True)

    with pytest.raises(NotADirectoryError):
        write_specs(out, catalog_path=CATALOG_PATH)

    assert out.is_symlink()


@pytest.mark.parametrize("kind", ["symlink", "dangling", "directory", "fifo"])
def test_write_specs_refuses_an_unsafe_target_without_writing_anything(
    kind: str, tmp_path: Path
) -> None:
    """An unsafe target anywhere in the set is caught before the first write."""
    out = tmp_path / "specs"
    out.mkdir()
    target = out / "anthropic.json"
    if kind == "symlink":
        elsewhere = tmp_path / "elsewhere.json"
        elsewhere.write_text("{}", encoding="utf-8")
        target.symlink_to(elsewhere)
    elif kind == "dangling":
        target.symlink_to(tmp_path / "absent.json")
    elif kind == "directory":
        target.mkdir()
    else:
        os.mkfifo(target)

    with pytest.raises(NotADirectoryError):
        write_specs(out, catalog_path=CATALOG_PATH)

    assert [entry.name for entry in out.iterdir()] == ["anthropic.json"]
    assert target.is_symlink() or not target.is_file()


# ---------------------------------------------------------------------------
# check_specs: the drift comparison (export plan §7, E9, E10, E14)
# ---------------------------------------------------------------------------


@pytest.fixture()
def fresh_tree(tmp_path: Path) -> Path:
    """A full, freshly written artifact directory."""
    out = tmp_path / "specs"
    write_specs(out, catalog_path=CATALOG_PATH)
    return out


def test_check_specs_reports_no_drift_on_a_fresh_tree(fresh_tree: Path) -> None:
    """An empty tuple means fresh."""
    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH) == ()


def test_check_specs_reports_a_missing_file(fresh_tree: Path) -> None:
    """A deleted payload is ``missing``, not ``content differs``."""
    (fresh_tree / "anthropic.json").unlink()

    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH) == ("anthropic.json: missing",)


def test_check_specs_reports_a_differing_payload(fresh_tree: Path) -> None:
    """A one-byte edit is drift, even when the parsed JSON stays valid."""
    target = fresh_tree / "gemini.json"
    target.write_bytes(target.read_bytes() + b" ")

    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH) == ("gemini.json: content differs",)


def test_check_specs_reports_a_differing_manifest(fresh_tree: Path) -> None:
    """A full check also compares the manifest (E14)."""
    target = fresh_tree / MANIFEST_FILENAME
    target.write_bytes(target.read_bytes() + b"\n")

    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH) == (
        f"{MANIFEST_FILENAME}: content differs",
    )


@pytest.mark.parametrize("name", ["openai.json", "notes.txt"])
def test_check_specs_reports_an_unexpected_file(fresh_tree: Path, name: str) -> None:
    """Any entry outside the one global expected set is ``unexpected`` (E14)."""
    (fresh_tree / name).write_text("stray", encoding="utf-8")

    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH) == (f"{name}: unexpected",)


def test_check_specs_reports_an_unexpected_subdirectory(fresh_tree: Path) -> None:
    """A directory entry is unexpected too; the comparison does not recurse."""
    (fresh_tree / "archive").mkdir()

    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH) == ("archive: unexpected",)


def test_check_specs_orders_findings_by_filename(fresh_tree: Path) -> None:
    """Findings are sorted by filename, so stderr is stable across runs."""
    (fresh_tree / "anthropic.json").unlink()
    (fresh_tree / "gemini.json").write_bytes(b"tampered")
    (fresh_tree / "notes.txt").write_text("stray", encoding="utf-8")
    (fresh_tree / "archive").mkdir()

    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH) == (
        "anthropic.json: missing",
        "archive: unexpected",
        "gemini.json: content differs",
        "notes.txt: unexpected",
    )


def test_check_specs_never_writes(fresh_tree: Path) -> None:
    """A comparison mode is not a repair mode (E10)."""
    (fresh_tree / "notes.txt").write_text("stray", encoding="utf-8")
    before = tree_bytes(fresh_tree)
    names_before = sorted(entry.name for entry in fresh_tree.iterdir())

    check_specs(fresh_tree, catalog_path=CATALOG_PATH)
    check_specs(fresh_tree, catalog_path=CATALOG_PATH, provider="gemini")

    assert tree_bytes(fresh_tree) == before
    assert sorted(entry.name for entry in fresh_tree.iterdir()) == names_before


def test_check_specs_does_not_create_a_missing_directory(tmp_path: Path) -> None:
    """A check against an absent directory reports missing and creates nothing."""
    out = tmp_path / "specs"

    findings = check_specs(out, catalog_path=CATALOG_PATH)

    assert findings == tuple(
        sorted([f"{provider}.json: missing" for provider in PROVIDERS] + ["manifest.json: missing"])
    )
    assert not out.exists()


def test_check_specs_partial_provider_compares_only_that_file(fresh_tree: Path) -> None:
    """E14: a partial check names no other file and no unexpected entry."""
    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH, provider="gemini") == ()

    (fresh_tree / "anthropic.json").write_bytes(b"tampered")
    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH, provider="gemini") == ()

    (fresh_tree / "gemini.json").write_bytes(b"tampered")
    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH, provider="gemini") == (
        "gemini.json: content differs",
    )


def test_check_specs_partial_provider_still_reports_unexpected_entries(fresh_tree: Path) -> None:
    """``unexpected`` always uses the global expected set (E14)."""
    (fresh_tree / "notes.txt").write_text("stray", encoding="utf-8")

    assert check_specs(fresh_tree, catalog_path=CATALOG_PATH, provider="gemini") == (
        "notes.txt: unexpected",
    )


def test_check_specs_refuses_an_unknown_provider_without_writing(tmp_path: Path) -> None:
    """The dispatcher's refusal reaches the checker; nothing is created."""
    out = tmp_path / "specs"

    with pytest.raises(ProjectionError):
        check_specs(out, catalog_path=CATALOG_PATH, provider="bogus")

    assert not out.exists()


@given(data=st.binary(max_size=64))
@settings(max_examples=15, deadline=None)
def test_check_specs_reports_any_byte_change(
    data: bytes, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Property: any byte string other than the expected render is exactly one finding."""
    out = tmp_path_factory.mktemp("specs")
    write_specs(out, catalog_path=CATALOG_PATH)
    target = out / "anthropic.json"
    expected_bytes = target.read_bytes()
    assume(data != expected_bytes)
    target.write_bytes(data)

    assert check_specs(out, catalog_path=CATALOG_PATH, provider="anthropic") == (
        "anthropic.json: content differs",
    )
    assert target.read_bytes() == data


# ---------------------------------------------------------------------------
# Artifact gate: the committed files under specs/ (export plan §9.2)
# ---------------------------------------------------------------------------


def leaf_values(value: Any) -> list[Any]:
    """Return every scalar leaf of a parsed JSON value, at any depth."""
    found: list[Any] = []
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, Mapping):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
        else:
            found.append(node)
    return found


def every_key(value: Any) -> set[str]:
    """Return every mapping key in a parsed JSON value, at any depth."""
    found: set[str] = set()
    stack: list[Any] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, Mapping):
            for key, child in node.items():
                if isinstance(key, str):
                    found.add(key)
                stack.append(child)
        elif isinstance(node, list):
            stack.extend(node)
    return found


def gitignore_patterns() -> tuple[str, ...]:
    """Return the active ignore patterns, parsed without a ``git`` child process."""
    patterns: list[str] = []
    for raw in GITIGNORE_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        patterns.append(line.rstrip("/").lstrip("/"))
    return tuple(patterns)


def path_is_ignored(relative: str, patterns: tuple[str, ...]) -> bool:
    """Return whether ``relative`` matches any ignore pattern (E2 guard)."""
    path = relative.strip("/")
    for pattern in patterns:
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(Path(path).name, pattern):
            return True
        if path.startswith(f"{pattern}/"):
            return True
    return False


@pytest.fixture(scope="module")
def committed_texts() -> dict[str, str]:
    """Every committed artifact as UTF-8 text, keyed by filename."""
    return {
        entry.name: entry.read_text(encoding="utf-8")
        for entry in SPECS_ROOT.iterdir()
        if entry.is_file()
    }


@pytest.fixture(scope="module")
def committed_payloads() -> dict[str, Any]:
    """Every committed provider payload, parsed."""
    return {
        provider: json.loads((SPECS_ROOT / spec_filename(provider)).read_text(encoding="utf-8"))
        for provider in PROVIDERS
    }


@pytest.fixture(scope="module")
def committed_manifest() -> dict[str, Any]:
    """The committed manifest, parsed."""
    return json.loads((SPECS_ROOT / MANIFEST_FILENAME).read_text(encoding="utf-8"))


def test_specs_directory_contains_exactly_the_seven_regular_files() -> None:
    """The directory set is the six provider files plus ``manifest.json`` (AC 2)."""
    entries = list(SPECS_ROOT.iterdir())

    assert {entry.name for entry in entries} == EXPECTED_ARTIFACT_FILES
    assert len(entries) == len(EXPECTED_ARTIFACT_FILES)
    for entry in entries:
        assert not entry.is_symlink(), entry
        assert entry.is_file(), entry


def test_committed_artifacts_equal_a_fresh_export(committed_texts: dict[str, str]) -> None:
    """Every byte equals ``render_*(build_*(load_for_export(tools/tools.json)))``."""
    assert committed_texts == expected_documents()


@pytest.mark.parametrize("provider", PROVIDERS)
def test_committed_payloads_carry_every_declaration_in_catalog_order(
    provider: str, committed_payloads: dict[str, Any], committed_manifest: dict[str, Any]
) -> None:
    """All 23 declarations appear in ``EXPECTED_TOOL_NAMES`` order (AC 7)."""
    payload = committed_payloads[provider]

    assert len(EXPECTED_TOOL_NAMES) == EXPECTED_TOOL_COUNT == 23
    assert declaration_names(provider, payload) == list(EXPECTED_TOOL_NAMES)
    provider_entry = committed_manifest["providers"][provider]
    assert provider_entry["declaration_count"] == len(EXPECTED_TOOL_NAMES)


@pytest.mark.parametrize("provider", PROVIDERS)
def test_committed_payloads_carry_no_private_key_or_validator_name(
    provider: str, committed_payloads: dict[str, Any]
) -> None:
    """No ``x-`` key at any depth and no value equal to a validator name (AC 6)."""
    payload = committed_payloads[provider]

    assert iter_private_keys(payload) == frozenset()
    assert not (set(leaf_values(payload)) & set(VALIDATOR_NAMES))


def test_openai_responses_artifact_has_no_strict_key(
    committed_payloads: dict[str, Any],
) -> None:
    """The Responses artifact is the default payload; ``strict`` stays call-time."""
    assert "strict" not in every_key(committed_payloads["openai_responses"])


def test_committed_manifest_pins_the_artifact_contract(
    committed_manifest: dict[str, Any],
) -> None:
    """Every pinned value in the manifest is the one the plan records (AC 8)."""
    assert set(committed_manifest) == {
        "catalog",
        "export_cwd",
        "format_version",
        "generator",
        "payloads_sha256",
        "providers",
    }

    catalog = committed_manifest["catalog"]
    assert set(catalog) == {"schema_version", "sha256", "tool_count"}
    assert catalog["sha256"] == hashlib.sha256(CATALOG_PATH.read_bytes()).hexdigest()
    assert catalog["schema_version"] == SUPPORTED_SCHEMA_VERSION
    assert catalog["tool_count"] == EXPECTED_TOOL_COUNT == 23

    assert committed_manifest["export_cwd"] == EXPORT_CWD == "/"
    assert committed_manifest["format_version"] == SPEC_FORMAT_VERSION == 1
    assert committed_manifest["generator"] == GENERATOR

    providers = committed_manifest["providers"]
    assert set(providers) == set(PROVIDERS)
    for provider, entry in providers.items():
        assert set(entry) == {"file", "declaration_count"}
        assert entry["file"] == spec_filename(provider)
        assert entry["declaration_count"] == EXPECTED_TOOL_COUNT == 23


def test_committed_payloads_digest_matches_the_committed_files(
    committed_manifest: dict[str, Any],
) -> None:
    """``payloads_sha256`` is the SHA-256 of the six files in ``PROVIDERS`` order."""
    committed = b"".join(
        (SPECS_ROOT / spec_filename(provider)).read_bytes() for provider in PROVIDERS
    )
    digest = hashlib.sha256(committed).hexdigest()

    assert committed_manifest["payloads_sha256"] == digest
    assert digest == payloads_digest(build_specs(load_for_export(CATALOG_PATH)[0]))


def test_specs_directory_is_not_matched_by_gitignore() -> None:
    """E2: the artifact set stays tracked; an ignore rule cannot hide it."""
    patterns = gitignore_patterns()
    assert patterns
    # Prove the matcher is live before relying on its negative answer.
    assert path_is_ignored(".coverage", patterns)
    assert path_is_ignored("build/output", patterns)

    assert not path_is_ignored("specs", patterns)
    for name in EXPECTED_ARTIFACT_FILES:
        assert not path_is_ignored(f"specs/{name}", patterns), name
