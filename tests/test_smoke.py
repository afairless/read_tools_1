"""Smoke test proving the pytest harness is wired up.

Without at least one collected test, pytest exits with status 5 and the
verification gate would fail on an empty suite (finding M28 in the plan).
"""


def test_true() -> None:
    """The suite collects and passes a trivial assertion."""
    assert True
