# Implementation Plan: Read-Only Tool Catalog v1.1 Extension

Source: `docs/research/read-only-tool-catalog-v1.1-extension-plan.md` (v3, decisions D1–D18
resolved, review findings F1–F23 folded in)

Normative predecessor: `docs/research/read-only-tool-catalog-plan.md` (v2 — still the source
for the sixteen v1 tools, the dispatch pipeline, the envelope, the glob grammar and the path
policy). Frozen reference: `docs/research/tool.py` (byte-identical, v2 R15).

Every step is one logical unit: code + tests + `bash scripts/check.sh` green + one conventional
commit, per the incremental-development workflow. Steps build strictly on earlier ones; no step
may be started while its predecessor is uncommitted. Target end state: 23 tools,
`schema_version` `1.1.0`, four capability families added (vcs, database, document, compute).

## Steps

| # | Commit message | Logical unit | Key deliverables | Tests |
| --- | --- | --- | --- | --- |
| 1 | chore: bump catalog schema version to 1.1.0 | Catalog version constants | `src/read_tools/catalog.py` (`SUPPORTED_SCHEMA_VERSION`, `SUPPORTED_MINOR`), `tests/test_catalog.py` version-policy cases (`1.2.0` mismatch, `1.1.7` patch silence), 31 `tests/fixtures/**/*.json` bumped to `1.1.0`, README version note. `EXPECTED_TOOL_COUNT` stays `16` (see Notes) | unit |
| 2 | feat: add max_document_bytes catalog limit | Limit key | `tools/toolfile.schema.json` (limit key in all three limit sets), `limits_defaults` in `tools/tools.json`, closed key set in `tools/lint_catalog.py`, docs pointer to plan §2.4 | unit |
| 3 | feat: add E_UNSUPPORTED_FORMAT error code | Envelope error code | `src/read_tools/envelope.py` enum member + fixed `ERROR_MESSAGES` entry with no interpolation, README error table row | unit |
| 4 | feat: add git-revision and repo-relative-path validators | Two validators | `src/read_tools/validate.py` (both validators, `_reason` vocabulary, `VALIDATOR_NAMES`), schema `validatorName` enum, `tests/fixtures/injection/must_reject.json` and `must_be_inert.json` extended to seven classes | unit, property-based |
| 5 | feat: add table-identifier validator | Validator | `src/read_tools/validate.py` + `_reason` tags, schema `validatorName` enum, injection classes to eight; no `native/db.py` stub — the module belongs to step 10 (F23) | unit, property-based |
| 6 | feat: add exec.cwd_slot for argv tools | Executor argv seam | schema `argvExec.cwd_slot`, `src/read_tools/catalog.py` host cross-check (slot names a required `sandboxed-path` param, `cwd` + `cwd_slot` mutually exclusive), `L_CWD_SLOT_INVALID` in `tools/lint_catalog.py`, `cwd_slot` resolution + `lstat` directory check in `BoundedCommandRunner.run`, no audit-record change (A8) | unit |
| 7 | feat: add git_log tool for commit history | git history tool | `src/read_tools/argv/git.py` (base-template assertion + closed append renderer), `src/read_tools/cli.py` (git branch in `CatalogCommandRunner`, registry wiring), `git_log` entry with the exhaustive §7.1 `exec.env`, `binary_allowlist` += `git`, `EXPECTED_TOOL_COUNT` 16→17 with names/linter defaults/assertions, generated-repo fixture | unit, integration |
| 8 | feat: add git_diff tool for worktree changes | git diff tool | `git_diff` catalog entry, `--staged` / `--` append sets in `src/read_tools/argv/git.py`, `EXPECTED_TOOL_COUNT` 17→18 with expectations | unit, integration |
| 9 | feat: add git_show tool for object contents | git show tool | `git_show` catalog entry, single positional revision append with defence-in-depth `-` refusal, `EXPECTED_TOOL_COUNT` 18→19 with expectations | unit, integration |
| 10 | feat: add sqlite_schema tool for table listing | SQLite schema tool | `src/read_tools/native/db.py` (header verify, `mode=ro&immutable=1` URI, identifier quote-doubling helper, `wal`/`stale` flags), `cli.py` handler map entry, `sqlite_schema` catalog entry, `EXPECTED_TOOL_COUNT` 19→20 | unit, integration |
| 11 | feat: add sqlite_table tool for row inspection | SQLite table tool | `sqlite_table` catalog entry, `cli.py` handler map entry, bound-parameter statement, per-cell 4096 cap and `cells_skipped`, `EXPECTED_TOOL_COUNT` 20→21 | unit, integration |
| 12 | chore: pin pypdf dependency | PDF parser dependency | `pyproject.toml` (`pypdf==<resolved>`), `uv.lock` re-resolved and committed, README dependency list entry, provenance note for plan §10 | smoke |
| 13 | feat: add read_document docx and markdown extraction | Document tool (non-PDF) | `src/read_tools/native/documents.py` (magic-first detection, ZIP inflation caps, dependency-free frontmatter subset parser), `cli.py` handler map entry, `read_document` catalog entry, `EXPECTED_TOOL_COUNT` 21→22; `.pdf` returns `E_UNSUPPORTED_FORMAT` until step 14 | unit, integration |
| 14 | feat: add read_document pdf page extraction | PDF extraction path | `pypdf` branch in `src/read_tools/native/documents.py` (encrypted refusal, `max_pages`, deadline between pages, control-character stripping), `pages_total`/`pages_extracted` population, `null` for non-PDF (D16) | unit |
| 15 | feat: add calculator tool | Arithmetic tool | `src/read_tools/native/compute.py` (`ast` walk, `Decimal` context `prec=34`, one frozen name table for `pi`/`e` and the 32 functions, exponent magnitude cap, decimal-string `value`), `cli.py` handler map entry, catalog entry, `EXPECTED_TOOL_COUNT` 22→23 | unit, property-based |
| 16 | test: extend read-only proof and integration suite to 23 tools | Verification harness | `tests/test_no_write.py` + `tests/no_write_probe.py` (git repo and WAL DB in `tmp_path`, index-mtime and sidecar assertions, new forbidden-API checks, per-module `mode=ro` marker rule), `tests/test_integration.py`, poisoned-catalog cases, `scripts/check.sh` treats missing `bwrap` as a hard failure for the proof stage, final 23-tool count assertions | integration |
| 17 | docs: document v1.1 tools, validators and residual risks | Documentation | README (23-tool table, three new validators, `E_UNSUPPORTED_FORMAT`, `cwd_slot`, `pypdf`, residual risks §15), module and handler docstrings with plan §/OpenJarvis provenance lines | unit |

## Notes

**Source documents.** Primary: `docs/research/read-only-tool-catalog-v1.1-extension-plan.md`
(normative for everything v1.1 adds). Predecessor: `docs/research/read-only-tool-catalog-plan.md`
(normative for the v1 tools). Frozen: `docs/research/tool.py`. Plan §11 supplies the step
sequence; this file only re-shapes it into the commit-by-commit contract.

**Resolved planning questions.**

- **Expected tool count moves with the catalog document.** `load_catalog` passes
  `EXPECTED_TOOL_COUNT` into the linter, and `tools/lint_catalog.py` defaults to the same number,
  so a single upfront bump to 23 would fail `tests/test_tools_json.py` and the linter stage from
  step 1 until the document is complete (and leaving it at 16 fails from step 7 instead). Step 1
  therefore moves only the schema-version constants and the 31 fixture catalogs; each step that
  appends tools to `tools/tools.json` (7, 8, 9, 10, 11, 13, 15) bumps `EXPECTED_TOOL_COUNT`,
  `EXPECTED_TOOL_NAMES`, the linter default and the count assertions by exactly the tools it
  adds (16→17→18→19→20→21→22→23). No step weakens the gate and every commit is green.
- **Split of `read_document`.** Steps 13 and 14 stay separate: step 13 ships detection, ZIP caps,
  frontmatter and the DOCX/Markdown paths while `.pdf` still returns `E_UNSUPPORTED_FORMAT`; step
  14 flips that single behaviour once `pypdf` is pinned (step 12).
- **Native handler count.** `tests/test_tools_json.py` moves from `len(native_handlers) == 14`
  to `18` in the step that adds the fourth new native handler (step 15); steps 7–9 add argv
  tools only.
- **`docs/research/tool.py` stays frozen** and is never reformatted; it is already excluded from
  ruff (v2 R15).

**Deferred / out of scope** (plan §16, recorded as decisions, not omissions): free-form SQL and
`sqlite_query`; `git_status`, `git_blame`, `git_reflog`, `git_remote`; PDF page ranges,
annotations, images, OCR, metadata; YAML/TOML 1.1/`.env`; network-backed fetchers; Landlock /
`openat2` hardlink-proof denylisting; `max_file_bytes` rename (F19), bare-repository support
(F20).

**Definition of done for every step**: `bash scripts/check.sh` green (ruff, `ruff format
--check`, pyright, pytest at the 95% coverage gate, catalog linter, `bwrap` proof), `git status`
clean after the commit, no code from a later step included, and a conventional commit subject
exactly as listed in the table.
