"""Documentation contract tests (v1.1 plan §11 step 17, acceptance criterion 11).

Documentation that can silently rot is documentation that will. These tests pin
the parts a reviewer would otherwise have to re-check by hand:

* every source module and every published native handler carries a docstring;
* each module adapted from OpenJarvis names both its plan section and the
  Apache-2.0 provenance (plan §9);
* the README declares exactly 23 tools, names every one of them, lists every
  error code, documents the three new validators, ``exec.cwd_slot``, the
  ``pypdf`` dependency and the v1.1 residual risks;
* the README documents all six model projections, their payload shapes, the
  Gemini ``additionalProperties`` loss and the remaining executor enforcement,
  and its projection snippet executes as written (model projections plan §10);
* every projection module names the plan sections it implements;
* the README documents the committed provider spec artifacts, the ``export``
  subcommand, both manifest digests, the pinned ``cwd`` and exit status ``3``,
  and its read-only ``--check`` snippet executes as written without writing
  (export plan §9.4, §10, acceptance criterion 12).
"""

from __future__ import annotations

import importlib
import pkgutil
import re
import runpy
import subprocess
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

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
from read_tools.projections import PROVIDERS

REPO_ROOT = Path(__file__).resolve().parents[1]
README_PATH = REPO_ROOT / "README.md"
CATALOG_PATH = REPO_ROOT / "tools" / "tools.json"
SPECS_DIR = REPO_ROOT / "specs"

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

#: The model projection surface the README must carry (model projections plan
#: §10): six providers, their payload shapes, the Gemini note, the no-transport
#: disclaimer and the compatibility alias.
README_MODEL_PROJECTION_TOKENS = (
    "### Model projections",
    "`openai_chat`",
    "`openai_responses`",
    "`anthropic`",
    "`gemini`",
    "`bedrock`",
    "`mcp`",
    "`x-validator`",
    "`additionalProperties`",
    "`functionDeclarations`",
    "input_schema",
    "toolSpec",
    "inputSchema",
    "outputSchema",
    "readOnlyHint",
    "`PROVIDERS`",
    "`project_tools`",
    "`project_tool`",
    "`ProjectionError`",
    "`E_INVALID_ARGUMENT`",
    "No transport ships",
    "Compatibility: `Catalog.to_openai_tools()`",
    "`x-`-clean",
)

#: The generated artifact surface the README must carry (export plan §10,
#: acceptance 12): the section, the command, the three options, both digests,
#: the manifest fields, the pinned cwd, the Gemini wrapper, the no-transport
#: statement and the drift exit status.
README_SPEC_EXPORT_TOKENS = (
    "### Generated provider specs",
    "read-tools export",
    "`--provider`",
    "`--out`",
    "`--check`",
    "export --check",
    "exits `0`",
    "exit status `3`",
    "`format_version`",
    "`generator`",
    "`export_cwd`",
    "`catalog.sha256`",
    "`payloads_sha256`",
    "`catalog.schema_version`",
    "`catalog.tool_count`",
    "declaration_count",
    '`cwd="/"`',
    "annotation-only",
    '`{"tools": [<file content>]}`',
    "No MCP server and no transport ship",
)

#: The seven committed artifacts the README must name.
SPEC_FILENAMES = (*(f"{provider}.json" for provider in PROVIDERS), "manifest.json")

#: Every projection module names the plan sections it implements.
PROJECTION_MODULES = (
    "read_tools.projections",
    "read_tools.projections._errors",
    "read_tools.projections._schema",
    "read_tools.projections._tables",
    "read_tools.projections.openai_chat",
    "read_tools.projections.openai_responses",
    "read_tools.projections.anthropic",
    "read_tools.projections.gemini",
    "read_tools.projections.bedrock",
    "read_tools.projections.mcp",
)


def readme() -> str:
    """Return the README text, read once per call."""
    return README_PATH.read_text(encoding="utf-8")


def model_projection_section() -> str:
    """Return the body of the README's ``### Model projections`` section."""
    match = re.search(r"(?ms)^### Model projections\n(?P<body>.*?)(?=^### |^## )", readme())
    assert match is not None, "README has no Model projections section"
    return match.group("body")


def spec_export_section() -> str:
    """Return the body of the README's ``### Generated provider specs`` section."""
    match = re.search(r"(?ms)^### Generated provider specs\n(?P<body>.*?)(?=^### |^## )", readme())
    assert match is not None, "README has no Generated provider specs section"
    return match.group("body")


def layout_section() -> str:
    """Return the body of the README's ``## Layout`` section."""
    match = re.search(r"(?ms)^## Layout\n(?P<body>.*)\Z", readme())
    assert match is not None, "README has no Layout section"
    return match.group("body")


def specs_tree_snapshot() -> dict[str, bytes]:
    """Return every committed artifact's bytes, keyed by repository-relative path."""
    return {
        str(path.relative_to(REPO_ROOT)): path.read_bytes() for path in sorted(SPECS_DIR.iterdir())
    }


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


def test_every_projection_module_names_its_plan_sections() -> None:
    """A projection module without a plan reference hides its provenance."""
    missing = [
        name
        for name in PROJECTION_MODULES
        if "plan v1 §" not in (importlib.import_module(name).__doc__ or "")
    ]

    assert missing == []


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


def test_readme_documents_every_model_projection() -> None:
    """The section names six providers, their shapes and the documented drops."""
    text = readme()
    for token in README_MODEL_PROJECTION_TOKENS:
        assert token in text, token


def test_readme_model_projection_snippet_runs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Acceptance 9: the snippet executes from its documented preamble."""
    snippets = re.findall(r"```python\n(.*?)```", model_projection_section(), re.DOTALL)
    assert len(snippets) == 1
    script = tmp_path / "readme_model_projections.py"
    script.write_text(snippets[0], encoding="utf-8")
    monkeypatch.chdir(REPO_ROOT)

    namespace = runpy.run_path(str(script))

    providers = namespace["PROVIDERS"]
    assert isinstance(providers, tuple)
    assert len(providers) == 6
    payload = namespace["payload"]
    assert isinstance(payload, list)
    assert len(payload) == 23


def test_readme_documents_the_generated_spec_surface() -> None:
    """The export section names the command, the options and both digests."""
    text = readme()
    for token in README_SPEC_EXPORT_TOKENS:
        assert token in text, token


def test_readme_names_every_committed_spec_file() -> None:
    """Acceptance 12: all seven artifacts are documented by name."""
    text = readme()
    for filename in SPEC_FILENAMES:
        assert f"specs/{filename}" in text, filename


def test_readme_layout_names_the_specs_directory() -> None:
    """Acceptance 12: the layout block points at the artifact directory."""
    assert "specs/" in layout_section()


def test_readme_export_check_snippet_runs_read_only() -> None:
    """Acceptance 12: the documented CI command runs as written, writing nothing."""
    snippets = [
        snippet
        for snippet in re.findall(r"```bash\n(.*?)```", spec_export_section(), re.DOTALL)
        if "export --check" in snippet
    ]
    assert len(snippets) == 1
    before = specs_tree_snapshot()
    readme_before = README_PATH.read_bytes()

    completed = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", snippets[0].strip()],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == ""
    assert specs_tree_snapshot() == before
    assert README_PATH.read_bytes() == readme_before
