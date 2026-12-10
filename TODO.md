# Implementation Plan: Model Projections — Private-Keyword Fix and Provider Adapters

Source: `docs/research/model-projections-plan.md` (v1, decisions D1–D14 and §15
assumptions resolved, review findings folded in)

Normative predecessors: `docs/research/read-only-tool-catalog-plan.md` (v2) and
`docs/research/read-only-tool-catalog-v1.1-extension-plan.md` (v1.1) remain
normative for the catalog document, dispatch pipeline, envelope, validators,
glob grammar and path policy. Frozen reference: `docs/research/tool.py`
(byte-identical, v2 R15).

Every step is one logical unit: code + tests + `bash scripts/check.sh` green +
one conventional commit, per the incremental-development workflow. No step may
start while its predecessor is uncommitted. Target end state: six provider
projection modules behind one canonical schema filter, zero `x-*` keys in any
model-visible payload, and `Catalog.to_openai_tools()` retained as an
`x-`-clean compatibility alias. No tool, validator, envelope, catalog byte or
`schema_version` changes.

## Steps

| # | Commit message | Logical unit | Key deliverables | Tests | Plan §8 |
| --- | --- | --- | --- | --- | --- |
| 1 | feat: add projection error and keyword tables | Projection error and keyword vocabulary | `src/read_tools/projections/_errors.py` (`ProjectionError`: `ValueError` subclass carrying `provider`, `tool_name`, `reason`; `str()` never echoes schema values); `src/read_tools/projections/_tables.py` (`CANONICAL_PARAMETER_KEYWORDS`, `CANONICAL_RETURN_KEYWORDS`, `CANONICAL_KEYWORDS`, and all six `ALLOWLIST`/`DROPS` pairs from §6.1–§6.2, including `x-validator` and Gemini's `additionalProperties` drop); `projections/__init__.py` minimal re-exports per D13 | unit | row 1 (error and tables part) |
| 2 | feat: add public schema filter for model-visible payloads | Public schema filter | `src/read_tools/projections/_schema.py` (`PRIVATE_PREFIX`, `public_schema(schema, allowlist, documented_drops)`, `iter_keywords`, `iter_private_keys`; `x-*` removed at every depth, `properties` member names and `required` copied verbatim, insertion order kept, retained values deep-copied, input never mutated); new `tests/test_projections.py` filter tests | unit, property-based | row 1 (schema part) |
| 3 | fix: strip x-validator from the OpenAI chat tool projection | OpenAI chat projection (defect fix) | `src/read_tools/projections/openai_chat.py` (`to_tool`, `tools`); `catalog.py` `to_openai_tool`/`to_openai_tools` delegate through a local import; `projections/__init__.py` adds `PROVIDERS = ("openai_chat",)` and the `openai_chat_tools` alias; `tests/test_catalog.py::test_openai_projection_shape` compares against fixture parameters minus `x-validator` and asserts its absence explicitly | unit | row 1 (adapter and delegation part) |
| 4 | feat: add OpenAI Responses tool projection | OpenAI Responses provider | `src/read_tools/projections/openai_responses.py` (`to_tool(tool, *, strict=False)`, `tools(*, strict=False)`, `_require_strict_compatible`); `EXPECTED_STRICT_COMPATIBLE` pinned in `tests/test_projections.py`; provider docstring records the observed provider-doc revision (§13) | unit | row 3 |
| 5 | feat: add Anthropic tool projection | Anthropic provider | `src/read_tools/projections/anthropic.py` (`input_schema` envelope, `^[a-zA-Z0-9_-]{1,64}$` name refusal); provider docstring records the observed provider-doc revision | unit | row 4 |
| 6 | feat: add Gemini function-declaration projection | Gemini provider | `src/read_tools/projections/gemini.py` (allowlist plus uppercase `type` transform, union-to-`nullable` normalisation, non-null union refusal; `additionalProperties` already recorded in `DROPS["gemini"]`); provider docstring records the observed provider-doc revision | unit, property-based | row 5 |
| 7 | feat: add Bedrock toolSpec projection | Bedrock provider | `src/read_tools/projections/bedrock.py` (`toolSpec.inputSchema.json` wrapper; `[a-zA-Z0-9_-]{1,64}` name refusal); provider docstring records the observed provider-doc revision | unit | row 6 |
| 8 | feat: add MCP tool declaration projection | MCP provider | `src/read_tools/projections/mcp.py` (`title`, `inputSchema`, `outputSchema` from sanitised `returns`, `annotations`, D12 `read_only is True` assertion, non-object `returns` refusal); provider docstring records the observed provider-doc revision | unit | row 7 |
| 9 | feat: add provider projection registry and shared invariants | Provider registry and dispatch | `projections/__init__.py` (`PROVIDERS` finalised to six; `project_tools`/`project_tool` dispatch; `ProjectionError` and table re-exports; aliased helpers `openai_chat_tools`, `openai_responses_tools`, `anthropic_tools`, `gemini_tools`, `bedrock_tools`, `mcp_tools`); shared invariant matrix in `tests/test_projections.py` (P1–P5, structural forbidden-key and validator-value checks per D14) | unit, property-based | row 2 (reshaped) |
| 10 | test: add projection drift guard and golden payloads | Projection verification harness | `tests/test_projections.py` drift guard over `PROVIDERS` × `EXPECTED_TOOL_NAMES` (imported from `tests/test_tools_json.py`, never redefined); `tests/fixtures/projections/<provider>/read_file.json` goldens for all six providers; removal of duplicated per-provider assertions | property-based, golden | row 8 |
| 11 | docs: document model projections and provider keyword coverage | Documentation | README "Model projections" section replacing the chat-only snippet (six providers, a provider-to-function-to-payload-shape table, notable drops, the Gemini `additionalProperties` note plus the executor-still-enforces sentence, no-transport disclaimer, compatibility note); module docstrings with plan § references; `read_tools/__init__.py` and `catalog.py` docstrings updated from "the OpenAI projection" to "the model projections"; `tests/test_docs.py` README assertions and executable snippet; `tools/lint_catalog.py` untouched | unit | row 9 |

## Notes

**Reshaping decisions (user-confirmed).**

- **Registry moved after the providers.** Plan §8 row 2 finalises `PROVIDERS` to
  six, dispatches every provider and re-exports six aliased helpers, but rows
  3–7 create the five provider modules it needs. Its own "for every provider"
  tests cannot be green before those modules exist. This plan therefore lands
  the six adapters first (steps 4–8) and the registry/dispatch step last among
  the code steps (step 9), following the "wiring last" ordering principle.
  Steps 1–3 already ship the disclosure fix, so the defect still closes even if
  a later adapter stalls.
- **Plan step 1 split into three.** The foundation (error type and normative
  tables), the filter engine and the adapter-plus-delegation fix each get their
  own write-test-verify cycle. The defect fix remains the third commit.
- **All six table pairs live in step 1.** The tables are frozen data with no
  adapter dependency (D13), so completing them once lets every provider commit
  be a pure filter plus envelope and lets the drift guard assert table totality
  over the final six. Plan §8 row 2's "six table pairs completed" therefore
  folds into step 1 rather than the registry step.

**Verified against the shipped catalog** (not re-derived during implementation):
23 tools; 50 `x-validator` occurrences in `tools/tools.json`; ten validator
names in `VALIDATOR_NAMES`; no validator-name string occurs outside an
`x-validator` value; no forbidden execution key occurs inside any
`parameters`/`returns` schema; exactly seven strict-compatible tools
(`command_available`, `read_env_var`, `service_status`, `memory_usage`,
`load_average`, `git_show`, `calculator`); every tool name matches
`[a-zA-Z0-9_-]{1,64}`; every `returns` is `type: "object"` with non-empty
`required` and `properties`; all 23 tools are `read_only`; parameters contain no
union types while returns contain 24 `type: [X, "null"]` occurrences.

**Test ownership.** `tests/test_projections.py` is created in step 2 and
extended by later steps; provider shape tests are added in their own provider
steps, and step 10 removes duplicates rather than introducing a second copy.
`EXPECTED_TOOL_NAMES` is always imported from `tests/test_tools_json.py`.
`tests/test_docs.py` already walks every importable module for docstrings, so
new projection modules are covered automatically.

**Out of scope (plan §12, deferred as decisions, not omissions):** MCP server
transport, OpenAPI document projection, any provider SDK or network conformance
run, `strict: true` by default, a writable-capability variant, per-tool
`openWorldHint`, and Chat Completions `strict` inside `function`. The plan's
next-plan items (a)–(d) are non-blocking and stay unaddressed here.

**Open questions.** None. Plan §14 records no unresolved open items, and the
two ordering questions raised while writing this file were resolved by the user
above.

**Definition of done for every step:** `bash scripts/check.sh` green (ruff,
`ruff format --check`, pyright, pytest at the `--cov-fail-under=95` gate, catalog
linter, mandatory `bwrap` read-only proof), `git status` clean after the commit,
no code from a later step included, and a conventional commit subject exactly as
listed in the table. `tools/tools.json`, `toolfile.schema.json`,
`lint_catalog.py`, `EXPECTED_TOOL_COUNT`, `SUPPORTED_SCHEMA_VERSION` and
`uv.lock` stay byte-identical to `edda81b`.
