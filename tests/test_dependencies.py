"""Smoke tests for the pinned PDF dependency (v1.1 plan §10, step 12).

``pypdf`` is the only third-party package added by v1.1. It must be pinned to
one exact version in three places that can drift apart: ``pyproject.toml``
(what a new environment installs), ``uv.lock`` (what ``uv sync --frozen``
installs offline), and the installed metadata (what actually runs). The plan's
audit gate, ``pip-audit``, matches the installed distribution, so the three
must agree.
"""

from __future__ import annotations

import importlib.metadata
import tomllib
from pathlib import Path

import pypdf

REPO_ROOT = Path(__file__).resolve().parents[1]

#: The exact version resolved for v1.1 and recorded in the plan and README.
PINNED_VERSION = "7.2.0"


def test_pypdf_imports_and_the_installed_version_matches_the_pin() -> None:
    """The runtime parser is the pinned build, not another resolver's choice."""
    assert importlib.metadata.version("pypdf") == PINNED_VERSION
    assert pypdf.__version__ == PINNED_VERSION


def test_pyproject_pins_the_exact_version() -> None:
    """A new environment cannot float to a different pypdf minor."""
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = project["project"]["dependencies"]

    assert f"pypdf=={PINNED_VERSION}" in dependencies
    assert "jsonschema>=4.21" in dependencies, "the existing pins are unchanged"


def test_uv_lock_records_the_same_version() -> None:
    """``uv sync --frozen`` installs exactly the version the tests import."""
    lock = tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))
    packages = {entry["name"]: entry.get("version") for entry in lock["package"]}

    assert packages["pypdf"] == PINNED_VERSION
    assert packages["jsonschema"] is not None
