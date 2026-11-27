#!/usr/bin/env bash
# Verification gate for the read_tools project (plan R14).
#
#   bash scripts/check.sh              # offline: ruff, format, pyright, pytest, linter
#   bash scripts/check.sh --network    # also run pip-audit against the advisory DB
#
# Stages whose deliverables do not exist yet are skipped with a notice rather
# than silently (plan §9 Step 0). The coverage gate switches on as soon as
# src/read_tools/ exists (plan Notes: Steps 1-4 have no source package).
#
# Since v1.1 the bwrap read-only proof is mandatory: the git family is the
# largest child surface a Python audit hook cannot see, so a missing bwrap is a
# hard failure for that stage (plan §12.4 item 4, acceptance criterion 2).
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

NETWORK=0
case "${1:-}" in
  --network) NETWORK=1 ;;
  "") ;;
  *)
    printf 'usage: %s [--network]\n' "$0" >&2
    exit 2
    ;;
esac

notice() { printf '[check] %s\n' "$*"; }

# Strict-returns mode makes dispatch validate handler output against the
# catalog's declared `returns` (plan §5.2). Setting it now is harmless.
export READ_TOOLS_STRICT_RETURNS=1

notice "ruff check"
uv run --frozen ruff check .

notice "ruff format --check"
uv run --frozen ruff format --check .

notice "pyright"
uv run --frozen pyright

if [ -d src/read_tools ]; then
  notice "pytest with coverage gate (--cov-fail-under=95)"
  # The bwrap-marked read-only proof needs a child-process jail; it runs as a
  # separate stage below so the main suite does not depend on namespaces.
  uv run --frozen pytest --cov=read_tools --cov-fail-under=95 -m "not bwrap"
else
  notice "src/read_tools absent; running pytest without the coverage gate"
  uv run --frozen pytest -m "not bwrap"
fi

if [ -f tools/lint_catalog.py ] && [ -f tools/tools.json ]; then
  notice "catalog linter"
  uv run --frozen python tools/lint_catalog.py tools/tools.json
else
  notice "catalog linter skipped: tools/lint_catalog.py or tools/tools.json not present yet"
fi

if command -v bwrap >/dev/null 2>&1; then
  notice "bwrap read-only proof (child-process writes, plan section 12.4)"
  uv run --frozen pytest -m bwrap tests/test_no_write.py
else
  notice "FAIL: 'bwrap' is required for the read-only proof (plan section 12.4 item 4)."
  notice "      The git family is the largest unauditable child surface; install bubblewrap."
  exit 1
fi

if [ "$NETWORK" -eq 1 ]; then
  notice "pip-audit (network)"
  uv run --frozen pip-audit
else
  notice "pip-audit skipped: needs the advisory database; run 'bash scripts/check.sh --network'"
fi

notice "all checks passed"
