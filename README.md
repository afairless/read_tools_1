# read_tools

Read-only inspection tools for a local Linux system: a language-neutral tool
catalog (`tools.json`) plus a reference Python executor. No tool may modify
state, and no tool input may reach a shell.

This is a **scaffold stub**. The catalog, executor, and full usage
documentation are added by later steps of
[`docs/research/read-only-tool-catalog-plan.md`](docs/research/read-only-tool-catalog-plan.md).
The frozen prototype [`docs/research/tool.py`](docs/research/tool.py) is kept
byte-identical as historical reference and is never imported or executed.

## Requirements

- Linux (v1 is Linux-only; unsupported platforms return `E_UNSUPPORTED_PLATFORM`)
- Python 3.12
- [`uv`](https://docs.astral.sh/uv/) for the pinned environment and `uv.lock`

## Verification

```bash
uv sync                    # create .venv from uv.lock
bash scripts/check.sh      # offline gate
bash scripts/check.sh --network   # also runs pip-audit
```

`scripts/check.sh` runs, in order, `ruff check`, `ruff format --check`,
`pyright`, `pytest` (with the `--cov-fail-under=95` gate once `src/read_tools/`
exists), and the catalog linter once its files exist. Stages whose deliverables
are not present yet are skipped with a printed notice.

The default gate is network-free. `pip-audit` needs the advisory database, so
it is opt-in via `--network`; a clean checkout can still be verified offline.

## Assumptions and known risks (stub)

- **No writes.** The executor writes nothing: no logs, caches, temp files, or
  pid files. Audit records live in a bounded in-memory ring buffer.
- **No shell.** Child processes, when unavoidable, receive argv arrays built
  from templates; `shell=True` is never used.
- **Symlinks are refused.** Acceptable paths have no symlink component, which
  also means hardlinks to denied inodes cannot be detected by path checks
  (residual risk; kernel-enforced Landlock is deferred).
- **NSS.** `list_processes` does not resolve user/group names by default; no
  name-service lookup happens on the default path. A single blocking syscall
  cannot be interrupted, so cooperative deadlines are best-effort.
- **Dependencies.** All tooling is pinned in `uv.lock`; vulnerability auditing
  requires network access as described above.

## Layout

```text
src/read_tools/      # executor package (added by later steps)
tools/               # catalog, JSON Schema, linter (added by later steps)
scripts/check.sh     # verification gate
tests/               # pytest suite
docs/research/       # plan and frozen historical prototype
```
