"""Tests for ``src/read_tools/export.py`` -- the ingestion half (export plan v1 §2-§5).

The exporter's load is the one door the catalog comes through for a build
step, so it must be impossible to forget either half of the pin (export plan
E6):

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
* ``export`` is not imported by ``projections/``, ``native/``, ``argv/`` or
  ``__init__.py``, so the "nothing is written" guarantee stays dispatch-scoped.

``EXPECTED_TOOL_NAMES`` is imported from ``tests/test_tools_json.py`` and
never redefined here.
"""

from __future__ import annotations

import ast
import copy
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import read_tools
from read_tools import export
from read_tools.catalog import (
    CWD_PLACEHOLDER,
    EXPECTED_TOOL_COUNT,
    REASON_PARSE,
    REASON_READ,
    REASON_STRUCTURE,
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
    load_for_export,
)
from tests.test_tools_json import EXPECTED_TOOL_NAMES

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "read_tools"
CATALOG_PATH = REPO_ROOT / "tools" / "tools.json"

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
        "load_for_export",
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
