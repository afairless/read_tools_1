"""Documentation contract tests (v1.1 plan §11 step 17, acceptance criterion 11).

Documentation that can silently rot is documentation that will. These tests pin
the parts a reviewer would otherwise have to re-check by hand:

* every source module and every published native handler carries a docstring;
* each module adapted from OpenJarvis names both its plan section and the
  Apache-2.0 provenance (plan §9);
* the README declares exactly 23 tools, names every one of them, lists every
  error code, and documents the three new validators, ``exec.cwd_slot``, the
  ``pypdf`` dependency and the v1.1 residual risks.
"""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import read_tools
from read_tools.catalog import load_catalog
from read_tools.envelope import ErrorCode
from read_tools.native.compute import HANDLERS as COMPUTE_HANDLERS
from read_tools.native.config import HANDLERS as CONFIG_HANDLERS
from read_tools.native.db import HANDLERS as DB_HANDLERS
from read_tools.native.documents import HANDLERS as DOCUMENT_HANDLERS
from read_tools.native.env import HANDLERS as ENV_HANDLERS
from read_tools.native.files import HANDLERS as FILES_HANDLERS
from read_tools.native.metrics import HANDLERS as METRICS_HANDLERS
from read_tools.native.search import HANDLERS as SEARCH_HANDLERS

REPO_ROOT = Path(__file__).resolve().parents[1]
README_PATH = REPO_ROOT / "README.md"
CATALOG_PATH = REPO_ROOT / "tools" / "tools.json"

#: Modules whose capability was adapted from OpenJarvis (plan §9). Each must
#: name the plan section and the upstream source in its module docstring.
ADAPTED_MODULES = (
    "read_tools.argv.git",
    "read_tools.native.db",
    "read_tools.native.documents",
    "read_tools.native.compute",
)

#: The v1.1 documentation surface the README must carry (acceptance 11).
README_V1_1_TOKENS = (
    "`git-revision`",
    "`repo-relative-path`",
    "`table-identifier`",
    "`exec.cwd_slot`",
    "pypdf",
    "R-G5",
    "R-S3",
    "R-D3",
    "R-C1",
)

HANDLER_MAPS = (
    FILES_HANDLERS,
    SEARCH_HANDLERS,
    CONFIG_HANDLERS,
    ENV_HANDLERS,
    METRICS_HANDLERS,
    DB_HANDLERS,
    DOCUMENT_HANDLERS,
    COMPUTE_HANDLERS,
)


def readme() -> str:
    """Return the README text, read once per call."""
    return README_PATH.read_text(encoding="utf-8")


def source_modules() -> Iterator[ModuleType]:
    """Yield every importable module in the ``read_tools`` package.

    Namespace packages (``read_tools.argv``, ``read_tools.native``) have no
    ``__file__`` and no docstring of their own; their submodules carry the
    documentation, so those two directories are skipped rather than demanded to
    grow a synthetic ``__init__.py``.
    """
    yield read_tools
    for info in pkgutil.walk_packages(read_tools.__path__, read_tools.__name__ + "."):
        module = importlib.import_module(info.name)
        if module.__file__ is not None:
            yield module


# ---------------------------------------------------------------------------
# Docstrings
# ---------------------------------------------------------------------------


def test_every_source_module_has_a_docstring() -> None:
    """A module without a docstring hides its plan provenance."""
    missing = [module.__name__ for module in source_modules() if not (module.__doc__ or "").strip()]

    assert missing == []


def test_every_published_handler_has_a_docstring() -> None:
    """Every handler id resolves to a documented function."""
    missing = [
        handler_id
        for handler_map in HANDLER_MAPS
        for handler_id, handler in handler_map.items()
        if not (handler.__doc__ or "").strip()
    ]

    assert missing == []


def test_adapted_modules_name_their_plan_section_and_provenance() -> None:
    """Plan §9: an adapted module says what it took and from where."""
    for name in ADAPTED_MODULES:
        docstring = importlib.import_module(name).__doc__ or ""
        assert "plan" in docstring.lower(), name
        assert "OpenJarvis" in docstring, name
        assert "Apache-2.0" in docstring, name


def test_every_tool_description_is_present_in_the_catalog() -> None:
    """The published ``description`` is the only model-facing prose."""
    catalog = load_catalog(CATALOG_PATH)
    for tool in catalog.tools:
        assert tool.description.strip(), tool.name


# ---------------------------------------------------------------------------
# README
# ---------------------------------------------------------------------------


def test_readme_declares_23_tools_and_names_each_one() -> None:
    """Acceptance criterion 11: the README's count and table match the catalog."""
    text = readme()
    catalog = load_catalog(CATALOG_PATH)

    assert "contains exactly 23 tools" in text
    assert len(catalog.tool_names) == 23
    for name in catalog.tool_names:
        assert f"`{name}`" in text, name


def test_readme_lists_every_error_code() -> None:
    """The error table stays complete as the enum grows."""
    text = readme()
    for code in ErrorCode:
        assert f"`{code.value}`" in text, code.value


def test_readme_documents_the_v1_1_surface() -> None:
    """The new validators, cwd_slot, pypdf and residual risks are documented."""
    text = readme()
    for token in README_V1_1_TOKENS:
        assert token in text, token


def test_readme_says_which_dependency_is_the_pdf_parser() -> None:
    """The dependency list names pypdf, its version and its role."""
    text = readme()

    assert "`pypdf`" in text
    assert "7.2.0" in text
    assert "the only PDF parser" in text


def test_readme_says_the_bwrap_proof_is_mandatory() -> None:
    """The verification section matches the hard-failure gate in check.sh."""
    text = readme()

    assert "**mandatory**" in text
    assert "hard failure" in text
