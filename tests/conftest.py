"""Shared fixtures for the ``read_tools`` suite (v1.1 plan §12.1).

The git family is exercised against a **generated** repository: a checked-in
``.git`` directory would be binary fixture noise, and the history has to be
predictable. :func:`build_git_repo` therefore builds a three-commit repository
with an explicit identity and fixed author/committer dates, so two runs produce
the same hashes and the same subjects in the same order.

``HOME`` alone supplies no identity, so ``git commit`` would refuse; the builder
passes ``-c user.name=… -c user.email=…`` explicitly and keeps global and system
configuration out of the child environment. A host without ``git`` skips only
the tests that request a git fixture.

Two fixtures use the builder. :func:`git_repo` is built once per session for
read-only tests. :func:`fresh_git_repo` builds a private repository per test,
which a test may modify; building rather than copying matters, because a copied
repository carries an index whose stat data no longer matches the copied
worktree files, and even a read-only ``git diff`` then refreshes (rewrites) the
index. A freshly built index is stat-fresh, so the read-only assertion is about
git's behaviour rather than about the copy.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Final

import pytest

#: Identity flags every generated ``git`` invocation carries.
GIT_IDENTITY: Final[tuple[str, ...]] = (
    "-c",
    "user.name=read-tools",
    "-c",
    "user.email=read-tools@example.invalid",
)

#: The three commits of the fixture repository, oldest first:
#: ``(relative path, content, subject, author date)``.
GIT_COMMITS: Final[tuple[tuple[str, str, str, str], ...]] = (
    ("first.txt", "alpha\n", "first commit", "2023-01-01T00:00:00+00:00"),
    ("second.txt", "beta\n", "second commit", "2023-01-02T00:00:00+00:00"),
    ("first.txt", "alpha beta\n", "third commit", "2023-01-03T00:00:00+00:00"),
)


def build_git_repo(repo: Path) -> Path:
    """Create the three-commit fixture repository at ``repo`` and return it.

    The repository has the commits of :data:`GIT_COMMITS`, an explicit identity
    and fixed author/committer dates, so its hashes, subjects and order are
    reproducible. The caller has already checked that ``git`` exists and that
    ``repo`` does not exist yet.
    """
    git = shutil.which("git")
    assert git is not None, "build_git_repo requires git"
    repo.mkdir(parents=True)
    environment = {
        "PATH": "/usr/bin:/usr/sbin",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }

    def run(*arguments: str, date: str | None = None) -> int:
        env = dict(environment)
        if date is not None:
            env["GIT_AUTHOR_DATE"] = date
            env["GIT_COMMITTER_DATE"] = date
        completed = subprocess.run(
            [git, *GIT_IDENTITY, *arguments],
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return completed.returncode

    # ``--initial-branch`` needs git 2.28; an older git still builds the same
    # three commits, only on its default branch name.
    if run("init", "--quiet", "--initial-branch=main") != 0:
        assert run("init", "--quiet") == 0
    for name, content, subject, date in GIT_COMMITS:
        (repo / name).write_text(content, encoding="utf-8")
        assert run("add", "--", name) == 0
        assert run("commit", "--quiet", "--message", subject, date=date) == 0
    return repo


def _require_git() -> None:
    """Skip the requesting test when the host has no ``git``."""
    if shutil.which("git") is None:
        pytest.skip("git is not installed; the git tools cannot be exercised")


@pytest.fixture(scope="session")
def git_repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Return a generated three-commit repository, or skip without ``git``.

    The repository is built once per session because no test mutates it. A test
    that needs a repository it may modify asks for :func:`fresh_git_repo`
    instead of copying this one.
    """
    _require_git()
    return build_git_repo(tmp_path_factory.mktemp("git-repo") / "repo")


@pytest.fixture()
def fresh_git_repo(tmp_path: Path) -> Path:
    """Return a private, freshly built repository a test may modify.

    Building rather than copying keeps the index stat-fresh, so an assertion
    that ``git diff`` never rewrites the index measures git and not the copy
    (see the module docstring).
    """
    _require_git()
    return build_git_repo(tmp_path / "repo")
