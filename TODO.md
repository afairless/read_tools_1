# Implementation Plan: Read-Only Local System Tool Catalog

Source: `docs/research/read-only-tool-catalog-plan.md` (v2, reviewed 2025-11-25)
Reference (frozen, never modified): `docs/research/tool.py` — historical prototype, R15

Every step is one logical unit: code + tests + `bash scripts/check.sh` green + one
conventional commit, per the incremental-development workflow. Steps build strictly on
earlier ones; no step may be started while its predecessor is uncommitted.

## Steps

| # | Commit message | Logical unit | Key deliverables | Tests |
| --- | --- | --- | --- | --- |
| 1 | chore: scaffold uv project and verification script | Scaffold | git init, pyproject.toml, uv.lock, .gitignore, scripts/check.sh, tests/test_smoke.py, README.md stub | smoke |
| 2 | docs: specify denied-path glob semantics | Glob semantics spec | docs/research/denied-path-glob-semantics.md (tokens, anchoring, non-goals, 20-row decision table) | — |
| 3 | feat: add catalog JSON schema | Catalog schema | tools/toolfile.schema.json (draft 2020-12, §5.6 only), tests/test_toolfile_schema.py, tests/fixtures/catalog/ negative docs | unit |
| 4 | feat: add catalog linter for non-schema rules | Catalog linter | tools/lint_catalog.py (§5.7 codes), tests/test_lint_catalog.py, one negative fixture per L_* code | unit |
| 5 | feat: add response envelope and error codes | Envelope + errno mapping | src/read_tools/__init__.py, envelope.py, tests/test_envelope.py | unit |
| 6 | feat: implement sandboxed path policy | Path policy + deny glob matcher | src/read_tools/policy.py (component lstat walk, no realpath, deny matching per Step 2 table), tests/test_policy.py, tests/fixtures/sandbox/ | unit, property-based |
| 7 | feat: implement parameter validator chain | Validators | src/read_tools/validate.py (§7.2 chain), tests/test_validate.py, tests/fixtures/injection/ MUST_REJECT vs MUST_BE_INERT corpora | unit, property-based |
| 8 | feat: add catalog loader with schema and linter validation | Catalog loader | src/read_tools/catalog.py (~/{cwd} expansion, version policy, to_openai_tools(), poisoned-catalog rejection), tests/test_catalog.py | unit |
| 9 | feat: implement executor dispatch pipeline with audit trail | Executor pipeline + registry | src/read_tools/executor.py (§7.1 steps 1–4, 9–10), registry.py, tests/test_executor.py, poisoned-catalog suite | unit |
| 10 | feat: add bounded argv runner and native deadline | Bounded subprocess runner + Deadline | src/read_tools/executor.py (§7.1 steps 6–8, §7.5 incremental reader, Deadline), tests/test_argv_runner.py | unit |
| 11 | feat: implement read_file handler | read_file | src/read_tools/native/files.py, tests/fixtures/files/, tests/test_native_read_file.py (magic bytes, FIFO, 10 MB, 0-byte /proc goldens) | unit |
| 12 | feat: implement list_directory handler | list_directory | src/read_tools/native/files.py, tests/test_native_list_directory.py (deterministic sort, denied omitted, symlinks listed not descended) | unit |
| 13 | feat: implement stat_path handler | stat_path | src/read_tools/native/files.py, tests/test_native_stat_path.py (lstat only, resolve_names default false) | unit |
| 14 | feat: implement hash_file handler | hash_file | src/read_tools/native/files.py, tests/test_native_hash_file.py (partial hash, complete flag, deadline) | unit |
| 15 | feat: implement find_paths handler | find_paths + walker | src/read_tools/native/search.py (in-process glob walk, max_visited budget), tests/test_native_find_paths.py | unit |
| 16 | feat: implement search_text handler | search_text | src/read_tools/native/search.py, tests/test_native_search_text.py (regex vs literal, match caps, deadline partials) | unit |
| 17 | feat: implement command_available handler | command_available | src/read_tools/native/search.py, tests/test_native_command_available.py (never executes, never returns /bin/*) | unit |
| 18 | feat: implement read_structured_config handler | read_structured_config | src/read_tools/native/config.py, tests/test_native_read_structured_config.py (json/toml/ini, E_PARSE_FAILED, no interpolation) | unit |
| 19 | feat: implement environment name and value tools | list_env_names + read_env_var | src/read_tools/native/env.py, tests/test_native_env.py (denied patterns, _FILE suffix, 4096-byte truncation) | unit |
| 20 | feat: implement disk_usage handler | disk_usage | src/read_tools/native/metrics.py, tests/test_native_disk_usage.py (statvfs, {cwd} default, inodes) | unit |
| 21 | feat: implement memory_usage and load_average handlers | memory_usage + load_average | src/read_tools/native/metrics.py, tests/test_native_memory_load.py (recorded /proc/meminfo, uptime, stat fixtures) | unit |
| 22 | feat: implement list_processes handler | list_processes | src/read_tools/native/metrics.py, tests/test_native_list_processes.py (comm with space and paren, vanished pids, no NSS by default) | unit |
| 23 | feat: implement service_status handler | service_status | src/read_tools/argv/services.py, tests/test_argv_services.py (byte-identical argv, --guard, devnull stdin, cwd /) | unit |
| 24 | feat: implement list_installed_packages handler | list_installed_packages | src/read_tools/argv/packages.py, tests/test_argv_packages.py (auto detection without probing, bounded output, missing binary) | unit |
| 25 | feat: add read-tools CLI with explain mode | CLI | src/read_tools/cli.py (call, --explain, env-selected catalog path), tests/test_cli.py | unit |
| 26 | feat: assemble the sixteen-tool catalog document | tools.json | tools/tools.json (all 16 tools of §6), tests/test_tools_json.py (schema + linter clean, count 16, read_only true) | integration |
| 27 | feat: add offline catalog load-and-call example | Offline example | examples/load_and_call.py (recorded tool-call fixture, stub transport, optional --live), tests/test_example.py | integration |
| 28 | test: add read-only proof and forbidden-API harness | Read-only proof | tests/test_no_write.py (metadata snapshot + sys.addaudithook), forbidden-API grep lint, optional bwrap job in scripts/check.sh | integration |
| 29 | test: add cross-tool integration suite | Integration suite | tests/test_integration.py (all 16 tools through dispatch, strict-returns mode, idempotency f(x)==f(f(x))) | integration |
| 30 | docs: document catalog usage and residual risks | README + docstrings | README.md (loading, adding a tool, dropped capabilities §6.1, residual risks §16), module and handler docstrings, glob spec cross-check | — |

## Notes

**Source documents.** Primary: `docs/research/read-only-tool-catalog-plan.md`. Frozen
reference: `docs/research/tool.py`. New spec written by this plan:
`docs/research/denied-path-glob-semantics.md` (Step 2).

**Resolved planning questions.**

- Granularity: one step per tool, so every handler gets its own write → test →
  verify → commit cycle. This splits §9 Steps 7, 8, 10 into per-tool steps.
- `src/read_tools/cli.py` has no step in §9 although §8 lists it and R12 depends on
  `--explain`. It is now Step 25, after both argv handlers and before catalog assembly.
- Landlock (§17, §9 Step 16) stays deferred: it is not a row here. A separate follow-up
  plan owns it.
- `pip-audit` needs the advisory DB, so it leaves the offline gate: `scripts/check.sh`
  stays network-free (ruff, ruff-format, pyright, pytest, catalog linter) and the audit
  runs as `bash scripts/check.sh --network` (documented in README, Step 30). Acceptance
  criterion 2 is therefore met by the offline suite; criterion 2's `pip-audit` item is
  met by the `--network` target.
- Coverage: `--cov-fail-under=95` is enabled in `scripts/check.sh` from Step 5 onward,
  i.e. as soon as `src/read_tools/` exists to measure. Steps 1–4 (scaffold, spec, schema,
  linter) would otherwise fail a source-coverage gate while no source package exists.

**Deferred / out of scope** (from plan §11, recorded as decisions, not omissions):
Landlock launcher; YAML config format; darwin profile; second-language catalog loader;
`read_bytes`/base64 reads; `read_os_release`, `list_mounts`, `network_interfaces`,
`listening_ports` (§6.1 dropped capabilities); persistent audit logs; hardlink-proof
denylisting (T13); hosted CI.

**Definition of done for every step**: `bash scripts/check.sh` green, `git status`
clean after the commit, no code from a later step included, conventional commit
subject exactly as listed in the table.
