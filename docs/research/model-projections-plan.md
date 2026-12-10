# Model Projections — Private-Keyword Fix and Provider Adapters (v1)

**Status:** Decisions resolved (D1–D14, §15) and review findings folded in.
Ready for implementation.
**Date:** 2026-12-10
**Extends:** `docs/research/read-only-tool-catalog-plan.md` (v2) and
`docs/research/read-only-tool-catalog-v1.1-extension-plan.md` (v1.1). Those
documents remain normative for the catalog document, the dispatch pipeline, the
envelope, the validators, the glob grammar and the path policy. **This document
is normative for everything it adds**: the public parameter-schema contract and
the provider projections. It changes no tool, no validator, no envelope code and
no catalog byte.
**Touches:** `src/read_tools/catalog.py` (projection methods and module
docstring), `src/read_tools/projections/` (new package), `README.md`,
`src/read_tools/__init__.py` (docstring), `tests/` (new + two updated tests;
`EXPECTED_TOOL_NAMES` is imported from `tests/test_tools_json.py`, never
redefined).
**Does not touch:** `tools/tools.json`, `tools/toolfile.schema.json`,
`tools/lint_catalog.py`, `EXPECTED_TOOL_COUNT`, `schema_version`, any handler,
`docs/research/tool.py` (still frozen, v2 R15).

## Decisions recorded (v1)

| ID | Decision |
| --- | --- |
| D1 | **`x-*` keywords are stripped at projection time, never at load time.** `CatalogTool.parameters` stays canonical because the executor needs `x-validator` to dispatch (plan v2 §7.1 step 3). The projection builds a filtered deep copy; the catalog is never mutated. |
| D2 | **Each adapter filters through a per-provider keyword allowlist.** A keyword the provider cannot express is dropped *and* listed in that provider's normative drop table (§6.2), so a drop is a recorded decision, not an accident. |
| D3 | **Adapters are free functions in a new `read_tools.projections` package.** `Catalog` gains no new methods beyond the existing compatibility alias (D4): keeping the loader a data class avoids six provider-shaped methods on a validated document type. |
| D4 | **`Catalog.to_openai_tool()` / `to_openai_tools()` remain and delegate** to the chat-completions adapter. Their *only* behavioural change is that `x-*` keys no longer appear. Callers (`examples/load_and_call.py`) are untouched. |
| D5 | **Six providers:** `openai_chat`, `openai_responses`, `anthropic`, `gemini`, `bedrock`, `mcp`. One `PROVIDERS` tuple, one `project_tools(catalog, provider)` dispatcher, plus aliased per-provider helpers (`openai_chat_tools`, `anthropic_tools`, …) for typed call sites. |
| D6 | **The Responses adapter emits `strict` only on request.** Default is no `strict` key. `strict=True` runs a strict-compatibility check and raises `ProjectionError` instead of emitting a payload the API would reject (7 of the 23 shipped tools are already strict-compatible, so the option is usable today for those; see §5.2). |
| D7 | **Gemini is the only adapter with a transform pass** (`type` uppercase, union types → `nullable`). Every other adapter is filter-only, so its output is a subset-copy of the canonical schema and diffable by eye. |
| D8 | **Metadata is surfaced where the format has a home.** MCP carries `title`, `annotations` and `outputSchema`; Bedrock carries the `toolSpec` envelope; OpenAI/Anthropic/Gemini carry `name` + `description` + input schema only because their formats have no field for the rest (§5.1–5.6). |
| D9 | **No transport, no network, no provider SDK, no new dependency.** An MCP *server* is out of scope (§13); this plan stops at the declarations a server would serve. |
| D10 | **Every adapter is pure and deterministic:** no I/O, no catalogue reload, no clock, no environment, insertion-ordered output, fresh deep copies on every call. |
| D11 | **`ProjectionError` is raised, never swallowed.** An invariant a payload cannot express (bad name for the target, unexpressible union, strict-mode mismatch) fails the projection rather than degrading silently. |
| D12 | **Every adapter that maps `read_only` asserts it is `True` before emitting annotations.** MCP's `readOnlyHint: true` is a claim about the tool; if a future catalog ever carries `read_only: false`, the projection must fail loudly rather than mislabel it. |
| D13 | **The shared tables and the error type live in private modules.** `projections/_tables.py` owns `CANONICAL_*_KEYWORDS`, `ALLOWLIST` and `DROPS`; `projections/_errors.py` owns `ProjectionError`; `__init__.py` re-exports both. `_schema.py` can therefore raise the error and read the tables without importing the package that imports it. |
| D14 | **The no-execution-metadata invariant is structural, never substring-based.** Tests walk the parsed payload and assert no forbidden key at any depth, plus that no value equals a validator name. The shipped descriptions already contain `binary`, `cwd` and `env`, so a substring search would be red before an adapter exists. |

---

## 1. Goal and scope

Two deliverables, one contract:

1. **Fix the disclosure defect.** The current projection copies
   `CatalogTool.parameters` verbatim (`src/read_tools/catalog.py:260-270`), so
   all 50 `x-validator` annotations in `tools/tools.json` are serialised into
   the payload sent to the model (§2).
2. **Add six provider projections** behind one canonical contract:
   `openai_chat` (the existing shape, fixed), `openai_responses`,
   `anthropic`, `gemini`, `bedrock`, `mcp` (declarations only).

Both are the adapter layer the source conversation recommended: one canonical
specification, execution metadata kept out of the advertised payload, one
serializer per target. The catalog document is not modified (§1.1).

### 1.1 What stays exactly as it is

| Thing | Why |
| --- | --- |
| `tools/tools.json`, `toolfile.schema.json`, `lint_catalog.py` | The canonical document keeps `x-validator`; it is executor metadata, and the schema/linter enforce it. |
| `CatalogTool.parameters`, `.returns`, `.limits`, `.exec` | The executor validates against `parameters` (`executor.py:1092, 1280-1285, 1441, 1667`). Stripping at load time would break dispatch. |
| `EXPECTED_TOOL_COUNT` (23), `SUPPORTED_SCHEMA_VERSION` (`1.1.0`) | No catalog change, so no version change. |
| Envelope, error codes, validators, handlers | Out of scope. `ProjectionError` is a host-side programming error, not a tool failure, so it never becomes an envelope code. |
| `docs/research/tool.py` | Frozen (v2 R15). |

### 1.2 Why this is a defect and not a preference

`x-` is an **OpenAPI vendor-extension convention**, not JSON Schema. JSON Schema
2020-12 says unknown keywords are annotations and *must* be ignored by
validators — which is why the leak is tolerated today by lenient providers. Two
problems remain:

* **Disclosure.** The payload tells the model that `path` is checked by
  `sandboxed-path` and `limit` by `bounded-int`. That is a map of the executor's
  internal taxonomy, useful to an attacker probing for the gap between what the
  model is told and what the executor enforces (plan v2 P5: "the JSON Schema
  constrains the model while the executor constrains reality"). Nothing in the
  payload needs it: the model cannot call a validator, and the executor applies
  the same validator whether or not the model saw the tag.
* **Strictness.** Any target that validates *incoming tool definitions* against
  its own declared schema (strict mode, an OpenAPI-derived validator, a gateway,
  a linting proxy) may reject or flag an unrecognised keyword. That turns a
  cosmetic leak into an integration failure.

Evidence, `read_file` today (reproduced with the live loader):

```json
"path": {
  "type": "string", "minLength": 1, "maxLength": 4096,
  "x-validator": "sandboxed-path",
  "description": "Absolute or ~-relative path to a regular text file."
}
```

After the fix, the same payload with the private key removed and nothing else
changed. That diff is the entire acceptance test for step 1.

### 1.3 Secondary losses this plan closes

The current projection also discards metadata that some targets can carry
(v1.1 §5.1 planned only a chat-completions payload, so this was correct then):

| Canonical field | Today | After |
| --- | --- | --- |
| `title` (23/23 tools) | dropped | MCP `title`; Bedrock/OpenAI/Anthropic/Gemini have no field, still dropped **and documented** |
| `read_only` (23/23 `true`) | dropped | MCP `annotations.readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint` |
| `returns` (23/23 tools) | dropped | MCP `outputSchema` (sanitised); other targets have no field, documented |
| `category` | dropped | dropped everywhere — it is host taxonomy, not model input (documented) |
| `limits`, `exec` | dropped | dropped everywhere — execution metadata stays out (this plan's central rule) |

---

## 2. Projection model

Three layers, and the boundary between them is the whole plan:

```text
tools/tools.json                 canonical document (executor metadata included)
        │  load_catalog: schema → linter → placeholders → host cross-checks
        ▼
CatalogTool.parameters/.returns  canonical, executor-visible, x-validator intact
        │  projections.<provider>: filter → transform (gemini only) → envelope
        ▼
provider payload                 model-visible, no x-*, no exec, no limits
```

Properties that follow from the layering and are testable:

* **P1 — Model-visible payloads contain no private key.** Recursively, at any
  depth, no key starts with `x-`. Enforced for every provider.
* **P2 — Model-visible payloads contain no execution metadata.** Walking the
  parsed payload, no key at any depth is `handler`, `binary`, `argv`, `slots`,
  `cwd`, `cwd_slot`, `stdin`, `env`, `limits`, `exec`, `category`, `read_only`
  or `returns`, and no value equals a validator name. Keys are asserted
  structurally, never by substring: shipped descriptions already contain
  `binary`, `cwd` and `env` (D14).
* **P3 — Filtering never mutates the catalog.** Mutating a returned payload, at
  any depth, cannot change a later projection or the loaded `Catalog`.
* **P4 — Same catalog, same payload.** Projection is a pure function of
  `(tool, provider)` plus the documented `strict` option: byte-identical across
  calls, and across processes that project the same loaded catalog. (The loader
  expands `{cwd}` in defaults, so two catalogs loaded from different working
  directories are different inputs — a pre-existing property, §13.)
* **P5 — The canonical document is the only source of truth.** Adapters never
  invent keywords, defaults or descriptions; a field the model sees exists
  verbatim in the catalog except for the documented transforms (§5.4).

---

## 3. Public schema contract

Implemented once, in `src/read_tools/projections/_schema.py`, and reused by every
adapter.

### 3.1 Keyword rules

| Rule | Behaviour |
| --- | --- |
| `x-*` at a keyword position (any case-sensitive key starting `x-`) | Removed at every depth, in `properties[*]`, `items` and `additionalProperties` subschemas. The prefix is matched generically so a future `x-anything` cannot reintroduce the leak. |
| `properties` member name | Copied verbatim, never filtered or reported: a parameter name is data, not a keyword. Filtering applies to the subschema, so a name shaped like `x-foo` survives and `required` can never dangle. |
| Allowlisted keyword | Copied verbatim, value deep-copied. |
| Keyword outside the allowlist | Removed, but **only** if it appears in that provider's `DOCUMENTED_DROPS` (§6.2). Otherwise: `ProjectionError`. This is the drift guard's runtime twin. |
| Unknown key that is not `x-*` and not in the canonical vocabulary | `ProjectionError` (§6.1 `CANONICAL_KEYWORDS`). Never silently forwarded to a provider. |
| Ordering | Insertion order preserved from the canonical schema, minus removed keys. No sorting: a stable diff against `tools.json` must stay readable. |
| Deep copy | `copy.deepcopy` of retained values; the returned dict shares no object with the catalog. |

### 3.2 Signature and helpers

```python
PRIVATE_PREFIX: Final = "x-"


def public_schema(
    schema: Mapping[str, Any],
    allowlist: frozenset[str],
    documented_drops: frozenset[str],
) -> dict[str, Any]:
    """Return a filtered, deep-copied, model-visible copy of ``schema``.

    Raises ProjectionError on a canonical-vocabulary violation or on a
    dropped keyword that the provider's table does not record.
    """
```

Recursion covers `properties[*]`, `items` (dict or list of schemas) and
`additionalProperties` when it is a schema. `properties` member names and
`required` entries are names, not keywords: they are copied verbatim and never
filtered or reported. `required`, `enum` and `type` are copied by value.
Nothing else is interpreted here; provider-specific shape work lives in the
provider module (§6).

`public_schema` receives no provider or tool context, so the `ProjectionError`
it raises is context-free; the calling adapter catches it and re-raises with
`provider` and `tool_name` set (§4). The input `schema` is never mutated.

Also exported for tests and for the drift guard:

```python
def iter_keywords(schema: Mapping[str, Any]) -> frozenset[str]:
    """Every keyword appearing at any depth in every subschema."""


def iter_private_keys(schema: Mapping[str, Any]) -> frozenset[str]:
    """Every ``x-*`` key at any depth (empty after projection)."""
```

---

## 4. Adapter contract

One provider, one module, one function shape:

```python
# src/read_tools/projections/openai_chat.py
def to_tool(tool: CatalogTool) -> dict[str, Any]: ...
def tools(catalog: Catalog) -> list[dict[str, Any]]: ...
```

```python
# src/read_tools/projections/__init__.py
PROVIDERS: Final = ("openai_chat", "openai_responses", "anthropic", "gemini", "bedrock", "mcp")


def project_tools(catalog: Catalog, provider: str) -> Any: ...
def project_tool(tool: CatalogTool, provider: str) -> Any: ...
```

The dispatcher takes no options: the only one today is
`openai_responses.to_tool(tool, *, strict=True)`, reached through that module so
the uniform `(tool, provider)` signature stays. `__init__` never re-exports six
functions under one name — every provider module defines `tools()` and
`to_tool()` — so the typed helpers are aliased (`openai_chat_tools`,
`openai_responses_tools`, `anthropic_tools`, `gemini_tools`, `bedrock_tools`,
`mcp_tools`) and `project_tools`/`project_tool` stay the generic entry points.

| Invariant | Enforced by |
| --- | --- |
| Exactly one payload element per tool, in catalog order | `tools()` iterates `catalog.tools`; tested against `EXPECTED_TOOL_COUNT` and `EXPECTED_TOOL_NAMES` (the latter imported from `tests/test_tools_json.py`) |
| Purity — no I/O, no globals mutated | code review + a test that calls each adapter twice and compares, and one that projects from two independently loaded catalogs |
| JSON-serialisability | `json.dumps(payload)` in the shared invariant test |
| No shared state with the catalog | mutation test at every depth for a parameter that exists (P3) |
| Unknown provider | `ProjectionError` listing `PROVIDERS` |
| No provider-specific class hierarchy | plain functions returning plain `dict`/`list`; a provider payload is data a transport sends, not an object graph |

`ProjectionError` is defined in `read_tools.projections._errors` and re-exported
from `read_tools.projections` (not `envelope.py`: it is a host wiring error,
not a tool result). It subclasses `ValueError` and carries
`provider`, `tool_name` and `reason`; its `str()` never echoes schema values
(same discipline as `CatalogError`, v2 R12).

---

## 5. Provider specifications

Every payload below is normative. `S` means
`public_schema(tool.parameters, ALLOWLIST[provider], DROPS[provider])`.

### 5.1 `openai_chat` — Chat Completions (existing shape, fixed)

```json
{"type": "function",
 "function": {"name": ..., "description": ..., "parameters": S}}
```

* Exactly three keys in `function`; the existing tests already pin this and
  stay.
* `parameters` gains the filter: this is the step-1 fix.
* No `strict` key (Chat Completions carries it inside `function`; the current
  integration does not use it, and adding it is a separate decision).

### 5.2 `openai_responses` — Responses API (flat)

```json
{"type": "function",
 "name": ..., "description": ..., "parameters": S}
```

* Flat envelope per the source conversation: `type` is the only sibling marker.
* `strict` is **not emitted** by default. `to_tool(tool, strict=True)` appends
  `"strict": true` only after `_require_strict_compatible(S)` passes. The check
  requires, at every object level: every `properties` key present in `required`,
  and `additionalProperties is False`.
* **Seven of the 23 shipped tools are already strict-compatible** —
  `command_available`, `read_env_var`, `service_status`, `memory_usage`,
  `load_average`, `git_show` and `calculator` list every `properties` key in
  `required` and set `additionalProperties: false` at every object level. The
  other sixteen carry optional parameters with defaults (`offset`, `limit`,
  `count`, `max_pages`, …), which strict mode forbids. Verified against
  `tools/tools.json`; the set is pinned test-side as `EXPECTED_STRICT_COMPATIBLE`
  in step 3. `strict=True` therefore succeeds for those seven and raises
  `ProjectionError` (naming the first offending property) for the other sixteen.

### 5.3 `anthropic` — Tool Use

```json
{"name": ..., "description": ..., "input_schema": S}
```

* `input_schema`, not `parameters` (the naming difference the conversation
  flagged).
* Name must match `^[a-zA-Z0-9_-]{1,64}$`; all 23 names do. A mismatch is
  `ProjectionError`, not a rename: silently mangling a name would break the
  result-mapping contract between tool name and tool-use block.
* `input_schema` keeps `additionalProperties: false` — Anthropic accepts JSON
  Schema, so the "no extra arguments" constraint survives.

### 5.4 `gemini` — Function Declarations

```json
{"functionDeclarations": [{"name": ..., "description": ..., "parameters": S_g}]}
```

Returned as a bare `functionDeclarations` list; the caller wraps it in
`{"tools": [...]}` because that placement is request-shaped, not tool-shaped.
Same reasoning as MCP, which is returned as a tools/list *result* fragment.

`S_g` is `S` after the transform pass, which is the only transform in the plan:

| Canonical | Gemini |
| --- | --- |
| `type: "object"/"string"/"integer"/"number"/"boolean"/"array"` | `"OBJECT"/"STRING"/"INTEGER"/"NUMBER"/"BOOLEAN"/"ARRAY"` |
| `type: ["integer", "null"]` | `type: "INTEGER", nullable: true` |
| `type: [A, B]`, both non-null | `ProjectionError` (Gemini has no union) |
| `type: [A, "null", "null"]` | normalise to the two-member case above |
| `additionalProperties` | **dropped** (documented, §6.2) |
| `pattern`, `minLength`, `maxLength`, `minItems`, `maxItems`, `minimum`, `maximum`, `enum`, `default`, `items`, `properties`, `required` | kept |

No parameter in the catalog currently uses a union type (`type` values inside
`parameters` are all single strings), so for Gemini the union branch is
future-proofing plus a property-based test. Union types *do* exist in `returns`
(24 occurrences of `type: [X, "null"]`), which Gemini never sees: they pass
through the other adapters and MCP's `outputSchema` unchanged.

### 5.5 `bedrock` — Converse `toolSpec`

```json
{"toolSpec": {"name": ..., "description": ...,
              "inputSchema": {"json": S}}}
```

* The `{"json": ...}` wrapper is the shape the conversation quoted; the JSON
  Schema goes inside unchanged.
* Name must match `[a-zA-Z0-9_-]{1,64}` (Bedrock's documented tool-name shape);
  all 23 pass.

### 5.6 `mcp` — tool declarations (the `tools/list` result fragment)

```json
{"name": ..., "title": ..., "description": ...,
 "inputSchema": S,
 "outputSchema": R,
 "annotations": {"title": ..., "readOnlyHint": true, "destructiveHint": false,
                 "idempotentHint": true, "openWorldHint": false}}
```

* `inputSchema` and `outputSchema` are the only two fields that carry schemas;
  `R = public_schema(tool.returns, ALLOWLIST["mcp"], DROPS["mcp"])`.
* All 23 tools declare `returns` with `type: "object"`, `properties` and
  `required`, which is what MCP expects for a structured output schema; a
  non-object `returns` is `ProjectionError` (MCP structured results are objects).
* `annotations` is emitted only because D12 holds: `tool.read_only is True` is
  asserted first. `idempotentHint: true` is a side-effect claim, not a
  determinism claim — `disk_usage` may return different numbers, but repeating
  it has no additional effect. `openWorldHint: false` records that every tool
  reads the local system only.
* `category` stays out: MCP has no extension slot for it, and inventing
  metadata the protocol does not define is worse than omitting it.

---

## 6. Normative keyword tables

These tables are the core of D2/D11. They live in code as frozen constants, in
§6.2 as documentation, and are verified by the drift guard (§6.3).

### 6.1 Canonical vocabulary

The closed set of keywords the catalog may use, taken from
`toolfile.schema.json`'s `parameterSchema` definition and corroborated by the
shipped document (the counts below were measured, not guessed):

**Parameters** (86 `type`, 62 `description`, 50 `x-validator`, 33 `default`,
29 `maxLength`, 28 `minLength`, 23 `additionalProperties`, 23 `properties`,
17 `required`, 16 `minimum`, 15 `maximum`, 9 `enum`, 3 `pattern`, 1 `minItems`,
1 `maxItems`, 1 `items`):

```python
CANONICAL_PARAMETER_KEYWORDS: Final = frozenset(
    {
        "type",
        "description",
        "properties",
        "items",
        "additionalProperties",
        "required",
        "enum",
        "default",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "pattern",
        "const",
    }
) | frozenset({"x-validator"})
```

**Returns** (223 `type`, 70 `description`, 42 `minimum`, 31 `properties`,
31 `additionalProperties`, 29 `required`, 12 `items`, 4 `enum`, 4 `maximum`,
1 `minLength`):

```python
CANONICAL_RETURN_KEYWORDS: Final = CANONICAL_PARAMETER_KEYWORDS - {
    "x-validator",
    "const",
    "default",
}

#: What the drift guard and public_schema both call "canonical".
CANONICAL_KEYWORDS: Final = CANONICAL_PARAMETER_KEYWORDS | CANONICAL_RETURN_KEYWORDS
```

`toolfile.schema.json` admits `const` but no shipped parameter uses it; it is
listed so a future tool that adopts it does not trip the vocabulary check.

One divergence is recorded rather than hidden: `returnsSchema` reuses
`parameterSchema` for nested properties, so `x-validator`, `const` and `default`
remain *schema-legal* inside a return even though `CANONICAL_RETURN_KEYWORDS`
does not list them. They are harmless there — the `x-*` rule strips the first
and the others are ordinary JSON Schema — and no shipped return uses them.
`CANONICAL_RETURN_KEYWORDS` therefore documents today's shipped shape rather
than narrowing what may appear in a return. The set that is actually enforced
is always `ALLOWLIST[provider] | DROPS[provider]` (§6.2), which is total over
`CANONICAL_KEYWORDS`.

Any other keyword is `ProjectionError` until it is added here, in
`projections/_tables.py` (D13), and in the affected provider tables — one edit,
and the drift guard stays red if any table is forgotten.

### 6.2 Allowlists and documented drops

`K` = every canonical parameter/return keyword above.

| Provider | Allowlist | Documented drops | Reason |
| --- | --- | --- | --- |
| `openai_chat` | `K \ {x-validator}` | `x-validator` | Private executor taxonomy; OpenAPI extension convention, not JSON Schema. |
| `openai_responses` | `K \ {x-validator}` | `x-validator` | Same payload, flat envelope. |
| `anthropic` | `K \ {x-validator}` | `x-validator` | `input_schema` is JSON Schema; keeps `additionalProperties`. |
| `bedrock` | `K \ {x-validator}` | `x-validator` | JSON Schema passes through the `{"json": ...}` wrapper. |
| `mcp` | `K \ {x-validator}` | `x-validator` | MCP defines no schema subset beyond "valid JSON Schema"; everything else survives. |
| `gemini` | `K \ {x-validator, additionalProperties}` | `x-validator`, `additionalProperties` | Gemini's schema object has no `additionalProperties` field and rejects unknown keys more readily than the others. |
| **all** | — | `category`, `read_only`, `returns`*, `limits`, `exec` | Host taxonomy and execution metadata; only MCP carries `read_only` and `returns`, and it maps them rather than forwarding them as keywords (*except `returns` → `outputSchema`). |

The six `ALLOWLIST`/`DROPS` pairs live in `projections/_tables.py` as frozen
constants keyed by provider name (D13). A provider module reads its own entry;
it never defines a second copy.

Consequence of the single Gemini drop, stated plainly because it is the one
real semantic loss: a Gemini model is not told "no extra arguments". If it emits
an unexpected key, the executor's `Draft202012Validator` still refuses it with
`E_INVALID_ARGUMENT`. The constraint moves from generation time to dispatch
time; it does not disappear. Recorded in §11 and in README residual risks.

### 6.3 Drift guard (definition)

For every provider, this must hold:

```python
used = iter_keywords(catalog.tool(t).parameters) | iter_keywords(catalog.tool(t).returns)
assert used <= ALLOWLIST[p] | DROPS[p]  # nothing silently omitted
assert ALLOWLIST[p] & DROPS[p] == frozenset()  # a keyword is kept or dropped, not both
assert ALLOWLIST[p] | DROPS[p] == CANONICAL_KEYWORDS  # the tables are total
```

The first assertion is the important one: a new catalog keyword fails the suite
with a message naming the provider and the keyword, and the fix is either
"teach the provider" or "record the drop" — never a silent omission. The test is
parameterised over `PROVIDERS` and over all 23 tools, and it runs in
`scripts/check.sh` like any other unit test, so drift cannot land without a red
gate.

---

## 7. Module layout and compatibility

```text
src/read_tools/projections/
├── __init__.py        # PROVIDERS, project_tools/project_tool, re-exports of
│                      # ProjectionError, ALLOWLIST/DROPS and the aliased helpers
├── _errors.py         # ProjectionError (imports nothing from the package)
├── _tables.py         # CANONICAL_*_KEYWORDS, ALLOWLIST, DROPS
├── _schema.py         # PRIVATE_PREFIX, public_schema, iter_keywords,
│                      # iter_private_keys, deep-copy helpers
├── openai_chat.py     # to_tool(), tools()
├── openai_responses.py# to_tool(tool, *, strict=False), tools(*, strict=False)
├── anthropic.py       # to_tool(), tools()
├── gemini.py          # to_tool(), tools()  (transform pass + allowlist)
├── bedrock.py         # to_tool(), tools()
└── mcp.py             # to_tool(), tools()  (outputSchema + annotations)
```

Compatibility surface in `catalog.py`:

```python
def to_openai_tool(self) -> dict[str, Any]:
    """Compatibility alias for projections.openai_chat.to_tool (plan §6.1 v1)."""
    from read_tools.projections.openai_chat import to_tool  # local import: no cycle

    return to_tool(self)


def to_openai_tools(self) -> list[dict[str, Any]]:
    return [self.to_openai_tool() for tool in self.tools]
```

`projections` imports `catalog` types only under `TYPE_CHECKING`, and `catalog`
imports the adapter inside the method, so there is no module-level cycle and no
import cost for callers that never project. `_errors.py` and `_tables.py`
import nothing from the package, so `_schema.py` can raise `ProjectionError` and
read the tables in either import order (D13).

---

## 8. Implementation steps

Each row is one logical unit: code + tests + `bash scripts/check.sh` green + one
conventional commit, per the project workflow. No step starts while its
predecessor is uncommitted.

| # | Commit message | Logical unit | Key deliverables | Tests |
| --- | --- | --- | --- | --- |
| 1 | `fix: strip x-validator from the OpenAI chat tool projection` | Disclosure defect | `projections/_errors.py` (`ProjectionError`); `projections/_tables.py` (`CANONICAL_*_KEYWORDS` plus the `openai_chat` entries of `ALLOWLIST`/`DROPS`); `projections/_schema.py` (`PRIVATE_PREFIX`, `public_schema` filter-only path, `iter_keywords`, `iter_private_keys`); `projections/openai_chat.py`; `catalog.py` `to_openai_tool` delegates; `projections/__init__.py` minimal (`PROVIDERS = ("openai_chat",)` plus re-exports) | `read_file` payload equals the old payload minus every `x-*` key (§1.2 diff); no `x-` survives at any depth for all 23 tools; no payload value is one of the ten validator names; mutation at depth cannot reach the catalog; `test_catalog.py::test_openai_projection_shape` updated (compares against fixture parameters minus `x-validator`, plus an explicit absence assertion); round-trip test unchanged and green |
| 2 | `feat: add provider projection registry and shared invariants` | Adapter framework | `PROVIDERS` finalised to six; `project_tools`/`project_tool` dispatch; aliased re-exports (`openai_chat_tools`, … — six same-named `tools()` functions cannot be re-exported flat); `ProjectionError` message contract (no schema values echoed); the six table pairs completed in `_tables.py` | unknown provider lists `PROVIDERS`; each adapter callable twice with equal results; JSON-serialisable; one element per tool in catalog order for every provider; structural check: no forbidden key at any depth and no value equal to a validator name (D14) |
| 3 | `feat: add OpenAI Responses tool projection` | Provider | `openai_responses.py` with `strict: bool = False` and `_require_strict_compatible`; `EXPECTED_STRICT_COMPATIBLE` pinned in `tests/test_projections.py` | flat envelope keys exactly `{type, name, description, parameters}`; `strict` absent by default; `strict=True` succeeds for the seven tools in `EXPECTED_STRICT_COMPATIBLE` (`command_available`, `read_env_var`, `service_status`, `memory_usage`, `load_average`, `git_show`, `calculator`) and raises for the other sixteen with a reason naming the first offending property; no `x-` |
| 4 | `feat: add Anthropic tool projection` | Provider | `anthropic.py` | `input_schema` (never `parameters`); name-regex refusal fixture (`read-file!`, 65 chars) is `ProjectionError`; `additionalProperties: false` survives; no `x-` |
| 5 | `feat: add Gemini function-declaration projection` | Provider | `gemini.py`: allowlist + uppercase `type` transform + union→`nullable` + `additionalProperties` drop | envelope `{functionDeclarations: [...]}`; every `type` is an uppercase Gemini enum member; `additionalProperties` absent for all 23 and recorded in `DROPS["gemini"]`; synthetic union fixtures (`["integer","null"]` → `nullable: true`; `["integer","string"]` → `ProjectionError`); property-based: no `x-`, no lowercase type, no `additionalProperties` |
| 6 | `feat: add Bedrock toolSpec projection` | Provider | `bedrock.py` | `toolSpec.inputSchema.json` is a dict, not a string; name regex refusal; `additionalProperties` survives; no `x-` |
| 7 | `feat: add MCP tool declaration projection` | Provider | `mcp.py`: `title`, `inputSchema`, `outputSchema`, `annotations`, D12 assertion | `outputSchema` equals `returns` minus `x-*`; annotations exact (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`); `read_only: false` fixture (built by mutating a fixture document in memory, not by shipping a writable catalog) raises `ProjectionError`; non-object `returns` fixture raises; no `x-` |
| 8 | `test: add projection drift guard and golden payloads` | Verification | `tests/test_projections.py` drift guard over `PROVIDERS × EXPECTED_TOOL_NAMES`; `tests/fixtures/projections/<provider>/read_file.json` goldens; removal of any duplicated per-provider assertions | drift guard three assertions (§6.3); golden equality for `read_file` in all six providers (goldens are one tool, not 23, to keep churn reviewable); `EXPECTED_TOOL_COUNT` equality per provider |
| 9 | `docs: document model projections and provider keyword coverage` | Documentation | README "Model projections" section (six providers, one table, the Gemini drop, no-transport disclaimer) replacing the chat-only snippet; module docstrings with plan § references; `read_tools/__init__.py` and `catalog.py` module docstrings updated from "the OpenAI projection" to "the model projections"; `tools/lint_catalog.py` untouched | README snippet runs from the one-line preamble it documents (`catalog = load_catalog("tools/tools.json")`) in a doctest-style shell test; docstring presence test consistent with the v1.1 step-17 precedent |

Ordering rationale: the fix (1) is independent and ships first so the defect
closes even if the adapters stall; the framework (2) precedes any provider so
every provider commit is a pure filter plus envelope; provider steps 3–7 are
independent of each other and may be reordered; the drift guard (8) lands last
so it covers the final tables; docs (9) last so it describes shipped behaviour.

---

## 9. Testing strategy

### 9.1 Shared invariant matrix

One parameterised test over `PROVIDERS × catalog.tools`, asserting P1–P5
(§2) per provider so a new adapter cannot pass by omission:

| Assertion | How |
| --- | --- |
| no `x-*` at any depth | `iter_private_keys(json.loads(json.dumps(payload))) == frozenset()` |
| no execution metadata | walking the parsed payload, no key at any depth is `handler`, `binary`, `argv`, `slots`, `cwd`, `cwd_slot`, `stdin`, `env`, `limits`, `exec`, `category`, `read_only` or `returns`, and no value equals a validator name (structural, not substring — D14) |
| determinism | two calls are `==`; two independently loaded catalogs project `==` |
| deep copy | mutate a nested retained value (e.g. `properties.path.maxLength = 1`), re-project, assert unchanged |
| JSON-serialisable | `json.dumps` succeeds with `sort_keys=True` and round-trips equal |
| one per tool, in order | names match `EXPECTED_TOOL_NAMES` |

### 9.2 Per-provider shape tests

Exact key sets are asserted, not `<=`, so an accidental extra field (a future
`input_schema` plus `parameters` pair, say) fails:

| Provider | Exact key assertion |
| --- | --- |
| `openai_chat` | entry `{type, function}`; `function` `{name, description, parameters}` |
| `openai_responses` | entry `{type, name, description, parameters}` (`{+ strict}` when requested) |
| `anthropic` | `{name, description, input_schema}` |
| `gemini` | `{functionDeclarations: [{name, description, parameters}]}` |
| `bedrock` | `{toolSpec: {name, description, inputSchema: {json}}}` |
| `mcp` | `{name, title, description, inputSchema, outputSchema, annotations}` |

### 9.3 Property-based tests (hypothesis, already a dev dependency)

Generate random canonical parameter schemas from the vocabulary (bounded depth
≤ 3, random subsets of `keywords`, random unions) and assert:

1. `public_schema` output keywords ⊆ allowlist, at every depth;
2. for allowlist-full providers, output equals the input minus `x-*` (a pure
   filter — this is what makes "filter-only" claims checkable);
3. Gemini output has no lowercase `type` and no `additionalProperties`;
4. `json.loads(json.dumps(x)) == x` for every provider's payload fragment;
5. `public_schema` never raises on a canonical-vocabulary input, and always
   raises on an input containing a non-canonical, non-`x-` keyword.

Union generation is meaningful for `parameters` only: `returns` already contains
24 `type: [X, "null"]` occurrences, and those are never projected through the
Gemini transform. The union branch tests the adapter, not today's shipped shape
(§5.4).

### 9.4 Golden payloads

One committed golden per provider for `read_file`
(`tests/fixtures/projections/<provider>/read_file.json`). Chosen deliberately:
`read_file` has a required string parameter, optional bounded integers with
defaults, `minLength`/`maxLength`/`minimum`/`maximum`, and `additionalProperties:
false` — it exercises every branch except `enum`, `pattern` and `items`, which
the drift guard covers by construction. Goldens are regenerated only by a
deliberate catalog change; the test compares parsed JSON, not bytes, so
formatting is not a gate.

### 9.5 Coverage

`scripts/check.sh` keeps `--cov-fail-under=95`. The new package is small and
branch-light, so the property-based and per-provider tests bring it above the
gate without `# pragma: no cover` anywhere; a branch left uncovered is a branch
whose failure mode is untested (D11 forbids blanket suppression).

---

## 10. README changes

Replace the two-line chat-only snippet (currently `README.md:148-153`) with a
short section:

* the two-layer sentence — canonical `parameters` keeps `x-validator` for the
  executor; projections strip every `x-*` and everything the model does not need;
* one table: provider → function → payload shape → notable drop;
* the Gemini `additionalProperties` note **and** the sentence that the executor
  still enforces it, so a reader does not conclude the constraint is gone;
* an explicit statement that no transport ships: `PROVIDERS` returns
  declaration payloads, and an MCP server or an HTTP client is the host's job;
* the compatibility note: `Catalog.to_openai_tools()` is retained, now
  `x-`-clean.

---

## 11. Acceptance criteria

1. `bash scripts/check.sh` green with `--cov-fail-under=95`; no new dependency;
   `uv.lock` unchanged.
2. `grep -c '"x-validator"'` over the serialised payload of all six providers is
   `0`, and `iter_private_keys` returns empty for every provider × tool.
3. `Catalog.to_openai_tools()` output differs from `edda81b` output only by
   removed `x-*` keys — no rename, no reorder, no value change. Verified once by
   hand at step 1 and pinned by the updated `test_openai_projection_shape`.
4. `tools/tools.json`, `toolfile.schema.json`, `lint_catalog.py`,
   `EXPECTED_TOOL_COUNT` and `schema_version` are byte-identical to `edda81b`.
5. Each of the six providers returns exactly 23 payload elements whose names
   equal `EXPECTED_TOOL_NAMES` in catalog order.
6. `project_tools(catalog, "nonexistent")` raises `ProjectionError` naming
   `PROVIDERS`; no provider guesses or falls back.
7. The §6.3 drift guard passes for the shipped document, and fails (in a
   scratch test) when one canonical keyword is removed from `ALLOWLIST` and
   `DROPS`.
8. The Responses `strict=True` path succeeds for the seven shipped tools in
   `EXPECTED_STRICT_COMPATIBLE`, raises for the other sixteen with a reason that
   names a property, and succeeds on a synthetic strict-compatible fixture.
9. README's snippet is executable as written from the preamble it documents
   (`catalog = load_catalog("tools/tools.json")`).

## 12. Non-goals and deferred items

| Deferred | Why |
| --- | --- |
| MCP server (JSON-RPC stdio transport, `tools/list`, `tools/call`, framing) | A server is a different trust boundary: it accepts remote input and needs its own authentication, framing and error mapping. This plan ships the declarations a server would serve. |
| OpenAPI 3.1 document projection | One operation per tool plus `components.schemas` is a document generator, not a tool-list adapter; separate plan if the HTTP-facing use case appears. |
| Any network call, provider SDK, or live conformance run | The repo's gate is offline (`scripts/check.sh`), and a provider SDK would add a dependency to a library whose only third-party deps are `jsonschema` and `pypdf`. |
| Emitting `strict: true` by default | Not adopted: strict mode forbids optional properties, sixteen tools rely on them, and a default that flipped per tool would make the payload shape catalogue-dependent. The `strict="auto"` idea in §14 is the smaller way in. |
| A writable-capability variant of the adapters | The catalog is `read_only: const true`; D12 asserts it rather than anticipating it. |
| Richer MCP annotations (`openWorldHint` per tool, `_meta`) | Every tool is local and read-only; a constant is honest, per-tool variation would be invented data. |
| OpenAI Chat Completions `strict` inside `function` | The shipped integration does not use it; adding it is the same optional-property blocker as §5.2. |

## 13. Residual risks

| Risk | Assessment |
| --- | --- |
| **Gemini loses the "no extra arguments" constraint** on the model-facing side | Accepted and documented. The executor's `Draft202012Validator` still refuses extra keys with `E_INVALID_ARGUMENT`; the loss is a rejected generation, not an unvalidated call. |
| **Provider schema subsets drift** | The allowlists are static. A provider adding or removing a keyword silently makes a table wrong. Mitigation: §6.3 turns *catalog* drift into a red gate; provider drift stays a manual review. Each provider module's docstring records the provider-doc revision observed when its table was written (steps 3–7); no network check is possible offline (D9), so re-verification is an integration-time task. |
| **Host absolute path in the payload via an expanded default** | Pre-existing and unchanged: `load_catalog` expands `{cwd}`, so `disk_usage.path.default` carries the loader's working directory into the model payload. Fixing it would change a value, not just remove a key (acceptance 3 forbids that), so it is out of scope here. Recorded so it is a known disclosure, not an oversight. |
| **Description text is the only semantic channel left** | With `x-validator` gone, the model learns `path` is sandboxed only from the prose. That is already true for the executor's other rules (deny globs, root refusal). Descriptions are reviewed as part of the catalog, not the projection. |
| **Payload size for six providers** | Not a concern at 23 tools; a host typically projects one provider. No caching is introduced — caching would be state, and D10 keeps projection pure. |
| **`title` duplicated into `annotations.title`** | MCP defines both; emitting both is spec-conformant and some clients read only one. No deduplication heuristic. |
| **A future canonical keyword** | Fails the drift guard and `public_schema` until `_tables.py` and every affected provider table are updated. This is the intended friction. |

## 14. Traceability and open items

Source conversation (external note `2026-12-10_llm_tool.md`, not shipped in
this repository) contributions folded in:

| Conversation point | Where it lands |
| --- | --- |
| "one canonical internal tool specification + serialization adapters" | D1/D3/§2: canonical stays in `tools.json`; adapters are the only place provider shapes exist |
| "keep execution metadata separate from the advertised specification" | §2 P2, §1.3 (`limits`, `exec`, `category` never projected) |
| Two OpenAI envelopes (nested vs flat) | §5.1 vs §5.2 |
| Anthropic `input_schema`, Gemini `functionDeclarations`, Bedrock `toolSpec` | §5.3, §5.4, §5.5 |
| MCP `inputSchema`/`outputSchema`/annotations | §5.6, D8 |
| "no universal standard for safety semantics" — model them explicitly | D12, §5.6 annotations; `read_only` promoted from a document flag to a payload claim |
| "providers support only subsets of JSON Schema" | §6.2 allowlists, §6.3 drift guard, §13 |

Open items resolved by this plan: none. Open items for the next plan (not
blocking): (a) MCP server transport, (b) OpenAPI document projection, (c)
per-tool `openWorldHint` if a network-backed tool is ever admitted, (d) whether
the Responses adapter should offer a
`strict="auto"` mode that emits `strict: true` per tool when compatible.

## 15. Assumptions recorded

| # | Assumption |
| --- | --- |
| A1 | `x-*` keys are executor metadata only; nothing in a provider payload needs them. True today: `executor.py` reads them from `tool.parameters`, never from a projection. |
| A2 | The catalogue keeps `read_only: true` for every tool (`const` in the schema), so D12's assertion never fires in the shipped document. |
| A3 | All 23 tool names satisfy the `[a-zA-Z0-9_-]{1,64}` shape used by Anthropic, Bedrock and MCP. Verified over `tools/tools.json`. |
| A4 | All 23 `returns` schemas are `type: "object"` with non-empty `required` and `properties`, as MCP requires for structured output. Verified; `additionalProperties: false` is also asserted by the existing `test_every_tool_declares_a_valid_returns_contract`. |
| A5 | No provider needs `minLength`/`maxLength`/`pattern` dropped; only `additionalProperties` is unexpressible, and only for Gemini. Verified against the measured keyword inventory in §6.1. |
| A6 | Adding modules under `src/read_tools/projections/` requires no packaging change (`pyproject.toml` has `package = false`; imports resolve through `pythonpath = ["src", "."]`). |
