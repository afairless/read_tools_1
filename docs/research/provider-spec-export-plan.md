# Provider Spec Export — Committed JSON Artifacts and `read-tools export` (v1)

**Status:** Decisions resolved (E1–E16; E6 revised and E13–E16 added by the
2026-12-10 review); ready for implementation.
**Date:** 2026-12-10 (reviewed and revised the same day)
**Extends:** `docs/research/model-projections-plan.md` (v1, decisions D1–D14).
That plan is normative for the canonical/public schema split, the six provider
payload shapes, the keyword tables, the drift guard and `ProjectionError`; it
remains byte-for-byte in force. **This document is normative for everything it
adds**: the artifact layout, the manifest, the byte contract, the exporter
module and the `export` subcommand. It changes no projection, no tool, no
validator, no envelope and no catalog byte.
**Touches:** `src/read_tools/export.py` (new), `src/read_tools/cli.py`
(subparser, dispatch, exit status), `specs/` (new, seven committed files),
`README.md`, `src/read_tools/__init__.py` (docstring only), `tests/`
(new `tests/test_export.py`, additions to `tests/test_cli.py` and
`tests/test_docs.py`).
**Does not touch:** `tools/tools.json`, `tools/toolfile.schema.json`,
`tools/lint_catalog.py`, `src/read_tools/projections/**`, `EXPECTED_TOOL_COUNT`,
`schema_version`, any handler, `docs/research/tool.py`, `pyproject.toml`,
`uv.lock`, `scripts/check.sh`.

---

## Decisions recorded (v1)

| ID | Decision |
| --- | --- |
| E1 | **Emission is a build step, not a runtime dependency.** The six provider payloads exist as committed JSON files in `specs/`. A harness that runs no Python loads `specs/<provider>.json` and needs no import, no export call and no Python on its path. |
| E2 | **`specs/` is committed and not gitignored.** `.gitignore` ignores `build/` and `dist/` as build output; `specs/` is a publishable artifact, so it is reviewed in diffs like the catalog itself. |
| E3 | **One file per provider, whole-catalog, equal to `project_tools(catalog, provider)` once rendered (E9).** No per-tool files, no request wrappers: Gemini's file is the bare `{"functionDeclarations": [...]}` mapping and the host adds `{"tools": [...]}`, exactly as plan v1 §5.4 states. |
| E4 | **The exporter lives in `src/read_tools/export.py`, outside `projections/`.** Plan v1 D10 forbids I/O in the projection package, and the library's "nothing is written" invariant (v2 P1) stays dispatch-scoped. `export` writes only when explicitly invoked with an explicit `--out`. |
| E5 | **`export` is not re-exported from `read_tools/__init__.py`.** A host imports the runtime API from one place and never inherits a filesystem-writing function by accident. The CLI is the only in-repo caller. |
| E6 | **The export load pins `cwd="/"`, with policy roots anchored first.** `load_catalog` expands `{cwd}` in `policy.allowed_roots` and in parameter defaults (v1 §13 residual risk); exporting with the caller's directory would bake a machine-specific string into a committed file, so `disk_usage.path.default` records `/`. A bare `load_catalog(catalog_path, cwd="/")` is refused by the catalog linter (`L_ROOT_UNSAFE` at `$.policy.allowed_roots`: `/` would allow every absolute path), so the exporter parses the document, replaces `{cwd}` in `policy.allowed_roots` with the catalog's own resolved directory **before** the load, and then loads the anchored document with `cwd="/"`. Policy is never projected, so the anchor cannot reach an artifact; it exists only so the linter validates an honest policy. This is safe for behaviour because JSON Schema `default` is annotation-only at dispatch (`executor.py` stage order, item 4): the executor re-derives defaults from the catalog it loads, so runtime behaviour is unchanged. |
| E7 | **The manifest records no filesystem path and no timestamp.** A path is machine-specific and a timestamp is non-deterministic; identity is the two digests (`catalog.sha256`, `payloads_sha256`, E13) and freshness is `--check`. Two runs on two machines produce byte-identical artifacts. |
| E8 | **All-or-nothing writes.** Every payload and the manifest text are built and serialised in memory before the first byte is written. A `ProjectionError` or `CatalogError` leaves the output directory exactly as it was — no partial artifact, no half-updated manifest. |
| E9 | **Formatting is part of the contract.** Payloads: `json.dumps(..., indent=2, ensure_ascii=False)` plus one trailing `\n`; adapter insertion order preserved. Manifest: same, with `sort_keys=True`. Newlines are LF. `--check` and the pytest gate compare **bytes**, not parsed JSON: a semantically neutral hand edit is still drift. |
| E10 | **`--check` is a comparison mode, not a repair mode.** It writes nothing, creates no directory, and reports drift as reasons on stderr with exit status `3`. |
| E11 | **Refusals stay refusals.** An unknown `--provider` is an argparse usage error (exit `2`); a `CatalogError` or `ProjectionError` prints one `export: ...` line on stderr and exits `2`. No envelope, no traceback, no fallback provider. |
| E12 | **Scope stops at files.** No MCP server, no transport, no per-tool files, no `strict` variant, no Bedrock string form, no signing, no network. Plan v1 §12's deferred MCP server stays deferred. |
| E13 | **The artifacts carry two digests.** `catalog.sha256` identifies the input document; `payloads_sha256` identifies the six rendered payloads in `PROVIDERS` order. Together they let a host detect a stale single file, a half-copied set or an adapter-drifted set without importing Python. `catalog.sha256` alone would still match after a projection-code change, so it is not the whole identity. |
| E14 | **`--check` uses one global expected set.** `unexpected` means any entry in the output directory outside `{<p>.json for p in PROVIDERS}` plus `manifest.json`, measured against the full set whatever `--provider` says. A partial `--check` reports `missing`/`content differs` for the requested file only, so a normal full tree never produces false `unexpected` findings. Any full `--check` also compares the manifest. |
| E15 | **A `--provider` write is a debugging convenience, not a release step.** It writes one payload and never touches the manifest, because a one-entry manifest would misrepresent the set. The manifest is written by a full export only, and the freshness proof is a full `--check` (E14) — a partial write is documented as leaving the manifest stale. |
| E16 | **Any byte-affecting rendering change bumps `format_version`.** Indent, key order, newline policy or a filename rule change is a format change even when each file's *shape* is unchanged, because E9 makes those bytes part of the contract. |

---

## 1. Goal and scope

Plan v1 delivered the transformation and stopped at the declarations:

```text
tools/tools.json → CatalogTool.parameters → projections.<provider> → payload (in memory)
```

That payload is JSON-serialisable and provider-shaped, but it only exists inside
a Python process. A harness that speaks HTTP to a provider — or that reads tool
declarations from disk at boot — cannot consume a Python module. v1 D9/§13
deliberately excluded transport *and* emission, so the chain had one link
missing: a JSON file.

This plan adds that link:

```text
projections.<provider> → specs/<provider>.json (+ manifest.json) → any harness
```

Two deliverables:

1. **`specs/`** — six committed provider payloads plus `specs/manifest.json`,
   regenerable and verified by a byte-level drift test that runs in
   `scripts/check.sh` through pytest.
2. **`read-tools export`** — the single command that regenerates them,
   with `--check` for CI and for a host that wants to verify its checkout.

### 1.1 What stays exactly as it is

* `tools/tools.json`, its schema, the linter, `EXPECTED_TOOL_COUNT` (23),
  `schema_version` (1.1.0) and every tool name, argument, limit and validator.
* `src/read_tools/projections/**` — no adapter changes, no table changes. The
  exporter calls `project_tools` and writes what it returns.
* The dispatch pipeline, the envelope, the exit statuses `0`/`1`/`2` of `call`,
  the audit trail, the no-write proof, and every existing test.
* `tests/fixtures/projections/<provider>/read_file.json` — the per-tool goldens
  stay. `specs/` is a whole-catalog artifact, not a replacement.

### 1.2 The gap this closes, stated as a check

Before this plan, a non-Python harness had exactly one JSON file,
`tools/tools.json`, and it is unusable as-is: provider-neutral shape, execution
metadata (`handler`, `exec`, `limits`, `category`, `returns`) and all 50
`x-validator` annotations included. After this plan the same harness reads
`specs/anthropic.json` and gets 23 clean declarations with no `x-` key at any
depth.

---

## 2. Artifact contract

```text
specs/
├── manifest.json          # format_version, generator, export_cwd, catalog
│                          # and payloads identity, provider → file table
├── openai_chat.json       # [{type: "function", function: {...}}]
├── openai_responses.json  # [{type: "function", name, description, parameters}]
├── anthropic.json         # [{name, description, input_schema}]
├── gemini.json            # {functionDeclarations: [{name, description, parameters}]}
├── bedrock.json           # [{toolSpec: {name, description, inputSchema: {json}}}]
└── mcp.json               # [{name, title, description, inputSchema,
                           #   outputSchema, annotations}]
```

* Filenames are `<provider>.json` for every name in
  `projections.PROVIDERS`; the set of provider files is therefore derivable and
  is asserted to equal `PROVIDERS` exactly (a new provider cannot ship without a
  file, and an orphan file fails the suite).
* File content is `render_payload(build_spec(catalog, provider))`: the payload
  is exactly `project_tools(catalog, provider)` — same element order (catalog
  order), same key order (adapter insertion order), same values — serialised per
  §4. The exporter never renames, sorts, filters, wraps or re-keys.
* `gemini.json` is an object, not a list — the only provider whose whole
  catalogue payload is a mapping (v1 §5.4). A harness wraps it in
  `{"tools": [declaration]}`; that placement is request-shaped and v1 leaves it
  to the caller.
* No file contains a `x-` key at any depth, and no value equals one of the ten
  validator names (v1 D14, re-asserted at the artifact level because these files
  are what actually leaves the repository).
* All 23 declarations appear in every provider file; `declaration_count` in the
  manifest is 23 for all six.

---

## 3. Manifest contract

`specs/manifest.json`:

```json
{
  "catalog": {
    "schema_version": "1.1.0",
    "sha256": "67c8a6a76bc16335aabd795b7272da646182e95c9fc2eab75b9a5c294a97c418",
    "tool_count": 23
  },
  "export_cwd": "/",
  "format_version": 1,
  "generator": "read_tools.export",
  "payloads_sha256": "<64 hex over the six rendered payloads, PROVIDERS order>",
  "providers": {
    "anthropic": {"declaration_count": 23, "file": "anthropic.json"},
    "bedrock": {"declaration_count": 23, "file": "bedrock.json"},
    "gemini": {"declaration_count": 23, "file": "gemini.json"},
    "mcp": {"declaration_count": 23, "file": "mcp.json"},
    "openai_chat": {"declaration_count": 23, "file": "openai_chat.json"},
    "openai_responses": {"declaration_count": 23, "file": "openai_responses.json"}
  }
}
```

(The `sha256` above is `tools/tools.json` as of writing; it changes with the
catalog, and both digests are elided in this illustration because
`payloads_sha256` also moves whenever an adapter changes. The manifest is
regenerated by the same command that writes the payloads, so a full export can
never be half-fresh; a `--provider` write is the documented exception and never
touches the manifest, E15.)

`payloads_sha256` is
`sha256("".join(render_payload(build_spec(catalog, p)) for p in PROVIDERS).encode("utf-8"))`,
where each render already carries its trailing newline; a host reproduces it by
hashing its six files in `PROVIDERS` order with no separator.

| Field | Meaning | Why it is there |
| --- | --- | --- |
| `format_version` | `1` for this layout | Bump when a file's shape, a filename rule, or any byte-affecting rendering rule changes (E16), so a host can refuse an artifact it does not understand. |
| `generator` | `"read_tools.export"` | Naming the emitter, not a version: the repo is not installed as a distribution (`pyproject.toml` `package = false`), so there is no meaningful package version to record. |
| `export_cwd` | `"/"` | Makes E6 visible in the artifact instead of implicit. A host that needs its own `{cwd}` default projects at runtime instead. |
| `catalog.sha256` | SHA-256 of the raw bytes of the catalog file | Lets a host prove the artifacts were generated from its checkout's catalog bytes without importing Python or re-reading the parsed document. It does not cover the projection code — that is what `payloads_sha256` is for (E13). |
| `payloads_sha256` | SHA-256 over the six rendered payloads in `PROVIDERS` order | Detects a half-copied set, a stale single file, or adapter drift when the catalog bytes match. |
| `catalog.schema_version` | The catalog's declared version | A host can refuse an artifact set generated from an incompatible catalog major. |
| `catalog.tool_count` | `EXPECTED_TOOL_COUNT` (23) | A truncated or partial artifact is detectable by comparing to `len(payload)`. |
| `providers.<p>.file` | `<p>.json` | Explicit mapping rather than a naming convention the host must know. |
| `providers.<p>.declaration_count` | 23 | Detects an adapter that silently drops a declaration. |

Deliberately absent: an absolute or relative catalog path (machine- and
invocation-specific), a timestamp (non-deterministic), a git commit id (the
`sha256` is stronger), and any payload content (the provider files are the
payloads; `payloads_sha256` is a digest, not a copy).

For `gemini`, `declaration_count` is `len(payload["functionDeclarations"])`; for
the other five it is `len(payload)`. One private helper computes both.

---

## 4. Byte and determinism contract

| Rule | Value |
| --- | --- |
| Payload serialisation | `json.dumps(payload, indent=2, ensure_ascii=False)` + `"\n"` |
| Key order (payloads) | Adapter insertion order, preserved (`sort_keys=False`) |
| Manifest serialisation | `json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True)` + `"\n"` |
| Encoding / newline | UTF-8, `newline="\n"` (`Path.write_text`) |
| Trailing newline | Exactly one per file |
| Repeatability | Two runs, two machines, two checkouts: byte-identical |
| Idempotence | Rewriting an already-correct directory changes no byte (mtimes move; `git status` does not) |

`format_version` bumps for any change that moves a byte under this table —
indent, key order, newline policy or filename rule — not only for a shape change
(E16).

`sort_keys=True` for the manifest only: it is a small, human-read file whose
structure should not depend on the order of a dict literal in the exporter. The
payloads keep insertion order because that order is the adapter's contract
(v1 D10) and is what the goldens already pin.

---

## 5. Exporter module

### 5.1 Placement

`src/read_tools/export.py`, sibling of `catalog.py` and `cli.py` — not
`projections/export.py`:

* `projections` is documented as pure, deterministic and I/O-free (v1 D10).
  Adding `Path.write_text` there would falsify that docstring and that test
  surface.
* The library's headline guarantee is "nothing is written" (v2 P1). That
  guarantee is scoped to dispatch, and this module is never on a dispatch path:
  no handler imports it, `read_tools/__init__.py` does not re-export it (E5),
  and the audit-hook probe (`tests/no_write_probe.py`) does not import it.
  Import-time side effects: none.

### 5.2 Public surface

```python
SPEC_FORMAT_VERSION: Final[int] = 1
EXPORT_CWD: Final[str] = "/"
MANIFEST_FILENAME: Final[str] = "manifest.json"
GENERATOR: Final[str] = "read_tools.export"
ALL_PROVIDERS: Final[str] = "all"          # CLI sentinel, never a provider name

def spec_filename(provider: str) -> str: ...
def build_spec(catalog: Catalog, provider: str) -> Any: ...
def build_specs(catalog: Catalog) -> dict[str, Any]: ...
def build_manifest(catalog: Catalog, *, catalog_sha256: str,
                   payloads_sha256: str) -> dict[str, Any]: ...
def payloads_digest(payloads: Mapping[str, Any]) -> str: ...
def render_payload(payload: Any) -> str: ...
def render_manifest(manifest: Mapping[str, Any]) -> str: ...
def anchor_policy_roots(document: Mapping[str, Any], *, anchor: Path) -> dict[str, Any]: ...
def load_for_export(catalog_path: Path, *,
                    loader: Callable[..., Catalog] = load_catalog) -> tuple[Catalog, bytes]: ...
def write_specs(out: Path, *, catalog_path: Path, provider: str = ALL_PROVIDERS,
                loader: Callable[..., Catalog] = load_catalog) -> tuple[Path, ...]: ...
def check_specs(out: Path, *, catalog_path: Path, provider: str = ALL_PROVIDERS,
                loader: Callable[..., Catalog] = load_catalog) -> tuple[str, ...]: ...
```

* `build_spec` is a thin call to `projections.project_tools`; it exists so tests
  and the manifest share one definition of "what goes in a file". Unknown
  providers raise `ProjectionError` from the dispatcher, not from here.
* `build_specs` returns `{provider: payload}` in `PROVIDERS` order.
* `payloads_digest` returns the `payloads_sha256` value from §3 over
  `{provider: render_payload(payload)}` in `PROVIDERS` order. It is fed by the
  same in-memory renders that are written, so the digest cannot describe a set
  different from the files (E13).
* `anchor_policy_roots` returns a deep copy of the catalog document with every
  `{cwd}` in `policy.allowed_roots` replaced by `anchor`; it touches nothing
  else, so parameters, defaults and descriptions are untouched. It exists only
  because the linter refuses `/` as an allowed root (E6). A document without a
  `policy.allowed_roots` list passes through unchanged.
* `load_for_export` is the one load path: read bytes, parse, anchor, call
  `loader(anchored_document, cwd=EXPORT_CWD)`, and return the `Catalog` with the
  raw bytes it was built from. `OSError` becomes
  `CatalogError(REASON_READ, ...)` and `JSONDecodeError` becomes
  `CatalogError(REASON_PARSE, ...)`, using the loader's own reasons, so a missing
  or malformed catalog is a refusal (exit `2`) rather than an escaping
  `FileNotFoundError`. The loader seam receives the anchored **mapping**, not a
  path, so a test can supply a prepared `Catalog`.
* `write_specs` returns the paths written, in write order (providers, then the
  manifest when `provider == ALL_PROVIDERS`). It creates `out` if absent and
  refuses an unsafe target: `out.is_symlink()`, `out.exists() and not
  out.is_dir()`, a target that `is_symlink()` (tested before `exists()`, so a
  dangling link is caught), or a target that exists and is not a regular file
  (FIFO, directory). The refusal raises `NotADirectoryError`; the CLI maps that
  `OSError` to one `export: ...` line and exit `2` (E11, §7).
* `check_specs` returns drift findings as short strings naming the file and the
  reason — `"anthropic.json: missing"`, `"gemini.json: content differs"`,
  `"manifest.json: content differs"`, `"notes.txt: unexpected"`. `missing` and
  `content differs` cover only the files selected by `provider`; `unexpected`
  always uses the global expected set `{<p>.json for p in PROVIDERS}` plus
  `manifest.json` (E14). Findings are ordered by filename so stderr is stable.
  An empty tuple means fresh. It never writes and never creates `out`.
* The cwd pin lives in `load_for_export`, so no caller can forget it (E6).
* `Catalog` is imported under `TYPE_CHECKING` only; `load_catalog`,
  `CatalogError`, `REASON_READ` and `REASON_PARSE` are imported at runtime. The
  package graph stays acyclic: `export` → `catalog` → `projections`, and nothing
  in `projections`, `native/`, `argv/` or `__init__.py` imports `export`.

### 5.3 Load-and-hash order

1. `raw = catalog_path.read_bytes()`; an `OSError` is wrapped as
   `CatalogError(REASON_READ, path=..., detail=<exception type>)`;
2. `sha256(raw).hexdigest()`;
3. `document = json.loads(raw)`; a `JSONDecodeError` is wrapped as
   `CatalogError(REASON_PARSE, path=..., detail=exc.msg)`;
4. `catalog = loader(anchor_policy_roots(document, anchor=catalog_path.resolve().parent), cwd=EXPORT_CWD)`;
5. build every requested payload, render every document, and compute
   `payloads_sha256` (full export);
6. build and render the manifest (full export) from step 2's hash and step 5's
   digest;
7. only then write: providers, then manifest.

Steps 1–2 run before the load so a missing catalog is a `CatalogError` (exit
`2`), never an escaping `FileNotFoundError`. Steps 5–6 are where a
`ProjectionError` can fire; because step 7 has not run, the output directory is
untouched (E8). The hash is taken over exactly the bytes the parse consumed, and
the only transformation between them is the policy-root anchor (E6), which is
never projected — so no artifact byte can depend on a document other than the
one hashed. The digest and the files come from the same rendered strings for the
same reason (E13).

---

## 6. CLI surface

```text
read-tools export [--provider {all|openai_chat|openai_responses|anthropic|gemini|bedrock|mcp}]
                  [--out DIR] [--check] [--catalog PATH] [--explain]
```

| Option | Default | Behaviour |
| --- | --- | --- |
| `--provider` | `all` | `all` writes the six files plus the manifest; a single name writes only that file and **no** manifest (a one-entry manifest would misrepresent the set, E15). A partial write is a debugging convenience: run a full export before committing. |
| `--out` | `specs` | Output directory; relative paths resolve against the process directory. Created when absent for a write, never for `--check`. |
| `--check` | off | Compare instead of write (E10). |
| `--catalog` | unchanged precedence | Same order as `call`: flag, `READ_TOOLS_CATALOG`, `READ_TOOLS_CATALOG_PATH`, `tools/tools.json` next to the package. |
| `--explain` | off | A short summary on stderr: resolved catalog path, its sha256, the output directory, and either the files written or one line per drift finding. Never changes stdout. |

`build_parser` gains a second subparser built with the same
`_add_common_options(..., suppress=True)` pattern, so `--catalog`/`--explain`
remain accepted before or after the subcommand and the existing precedence test
keeps passing. `main` dispatches on `args.command` to `_run_call` or
`_run_export`. `_run_export` resolves the catalog path, calls
`export.write_specs` or `export.check_specs`, maps exceptions and writes the
`--explain` summary. The exception map is explicit and total:

* `CatalogError` → `export: <reason> at <path>`, exit `2` (its `violations` are
  printed the way `_explain_catalog_error` already prints them when `--explain`
  is set);
* `ProjectionError` → `export: <provider>/<tool>: <reason>`, composed from
  `exc.provider`, `exc.tool_name` and `exc.reason` — never from `str(exc)`, which
  says `projection refused (...)`; when `provider` is `None` (a context-free
  refusal) the line degrades to `export: projection: <reason>`;
* `OSError` → `export: <reason> at <path>` (from the failing path and
  `exc.strerror`), exit `2`; a traceback is a bug, not a contract.

It deliberately does **not** take the `catalog_loader` seam the `call` path
uses: that seam's signature is fixed at `Callable[[Path], Catalog]`, and the
export must pin `cwd` and anchor policy roots (E6), so the load lives inside
`export` where the pin cannot be bypassed.

### 6.1 Exit statuses

| Status | Constant | Meaning |
| --- | --- | --- |
| `0` | `EXIT_OK` | Files written, or `--check` found no drift |
| `1` | `EXIT_TOOL_ERROR` | Not used by `export` (it is a dispatch status) |
| `2` | `EXIT_CATALOG_ERROR` | Catalog load/validation failure, projection refusal, or an argparse usage error (including an unknown provider) |
| `3` | `EXIT_SPEC_DRIFT` (new) | `--check` found a missing or differing file |

`3` is new and export-only; `0`/`1`/`2` keep the meanings the README already
documents for `call`. Stdout for `export` carries nothing (a build command's
report belongs on stderr, and nothing should accidentally parse it).

---

## 7. Failure and drift semantics

| Situation | Result |
| --- | --- |
| Unknown `--provider` | argparse usage error, exit `2`, choices listed |
| Catalog missing or unreadable | `export: read at <path>` on stderr, exit `2`, no write (never an escaping `FileNotFoundError`, §5.3 step 1) |
| Catalog unparseable or invalid | `export: <reason> at <path>` on stderr, exit `2`, no write |
| `--out` or a target is a symlink, `--out` exists and is not a directory, or a target is not a regular file (FIFO, directory) | `export: <reason> at <path>` on stderr, exit `2`, no write |
| A provider refuses a tool (name shape, union, non-object `returns`, `read_only` not true) | `export: <provider>/<tool>: <reason>` on stderr, exit `2`, **no file touched** (E8) |
| `--check`, one file missing | finding `"<file>: missing"`, exit `3` |
| `--check`, one file differs (including a cosmetic edit) | finding `"<file>: content differs"`, exit `3` |
| `--check`, any entry outside the global set (a stray provider file, `notes.txt`, a subdirectory) | finding `"<entry>: unexpected"`, exit `3` |
| `--check`, `--provider gemini` and only Gemini is stale | one finding, exit `3`; the other provider files and the manifest are not compared, and none of them can be `unexpected` (E14) |
| Write succeeds | exit `0`, nothing on stdout |

Findings are global and order-stable: `missing`/`content differs` cover only the
files selected by `--provider`, while `unexpected` is measured against
`{<p>.json for p in PROVIDERS}` plus `manifest.json` whatever `--provider` says
(E14). A full `--check` therefore also fails when `manifest.json` disagrees with
the payloads, including after a partial write left it stale.

The write is not atomic at the filesystem level (no temp-and-rename dance): the
all-or-nothing guarantee is about refusal, not about a crash mid-write. A
developer tree that is half-written by a kill is fixed by re-running the command,
and the drift test reports it as drift. This is recorded rather than solved
because a rename dance would add a temp-file lifecycle to a repo whose tests
prove nothing gets written on a dispatch path.

---

## 8. Implementation steps

Each row is one logical unit: code + tests + `bash scripts/check.sh` green + one
conventional commit, per the project workflow. No step starts while its
predecessor is uncommitted.

| # | Commit message | Logical unit | Key deliverables | Tests |
| --- | --- | --- | --- | --- |
| 1 | `feat: add provider spec exporter` | Exporter module | `src/read_tools/export.py` with §5.2 surface; `SPEC_FORMAT_VERSION`, `EXPORT_CWD`, `MANIFEST_FILENAME`, `GENERATOR`, `ALL_PROVIDERS`; `build_spec`/`build_specs`/`build_manifest`/`payloads_digest`/`render_payload`/`render_manifest`/`anchor_policy_roots`/`load_for_export`/`write_specs`/`check_specs`; the anchored-root load of E6; module docstring naming plan v1 §2 and this plan §2–§5 | new `tests/test_export.py`: one file per provider in `PROVIDERS` order; file content equals `build_spec`/`project_tools`; manifest fields (`payloads_sha256` reproducible from the files) and `declaration_count` for all six; `export_cwd == "/"`; the shipped catalog loads through `load_for_export` and no payload contains the checkout path; missing and unparseable catalog raise `CatalogError`; idempotent re-write (bytes and content stable); `--check` finds no drift on a fresh directory; `--check` reports `missing`/`content differs`/`unexpected`; the catalog is not mutated |
| 2 | `feat: add read-tools export subcommand` | CLI wiring | `cli.py`: `export` subparser, `_add_export_options`, `_run_export`, `EXIT_SPEC_DRIFT = 3`, dispatch in `main`, `__all__` addition; `--explain` summary; OSError mapping; no change to `_run_call` or the `call` parser | `tests/test_cli.py`: options accepted before and after `export`; defaults (`all`, `specs`); write then `--check` exits `0`; tampered file exits `3` with the finding on stderr and nothing on stdout; missing catalog exits `2` (not a traceback); unreadable/non-directory `--out` exits `2`; unknown provider is a usage error (`SystemExit` code `2`); `--out` created when absent; refusal path exits `2` and leaves the directory unchanged; partial `--check` reports only the requested file; `--explain` prints its summary and does not affect stdout |
| 3 | `feat: commit generated provider specs and manifest` | Committed artifacts | `specs/manifest.json` and `specs/<provider>.json` for all six providers, generated by the step-2 command from the shipped catalog; `tests/test_export.py` gains the artifact gate | provider file set == `{f"{p}.json" for p in PROVIDERS}` and directory set == that plus `manifest.json`; byte equality with a fresh render (`catalog_path` = `tools/tools.json`, `cwd="/"`); 23 declarations in catalog order == `EXPECTED_TOOL_NAMES` imported from `tests/test_tools_json.py`; no `x-` key at any depth and no validator-name value; manifest `sha256` == `sha256(tools/tools.json bytes)`, `payloads_sha256` == the digest of the committed files, `tool_count` == `EXPECTED_TOOL_COUNT`, `schema_version` == `SUPPORTED_SCHEMA_VERSION`; `declaration_count` == 23 for each entry; no handler, projection or `__init__` module imports `read_tools.export` (AC 11) |
| 4 | `docs: document spec export and artifact layout` | Documentation | README `## Layout` gains `specs/`; new `### Generated provider specs` subsection after `### Model projections` (command, seven files, manifest fields, the `cwd="/"` note, the Gemini wrapper note, `--check` for CI, the explicit "no MCP server ships" sentence); `read_tools/__init__.py` docstring names the exporter as a build tool that is intentionally not re-exported; `tests/test_docs.py` module docstring and assertions extended | README documents every provider file by name, `manifest.json`, both digests, `read-tools export`, `--check` and exit status `3`; the README's read-only `--check` snippet runs as written from its documented preamble and leaves the tree unchanged; every source module still has a docstring (`tests/test_docs.py::test_every_source_module_has_a_docstring` covers `export.py` automatically) |

Ordering rationale: the module lands first so its surface is testable without
the CLI; the CLI lands second so the artifact commit is a command run, not a
hand edit; the artifacts land third with the gate that keeps them honest; docs
land last so they describe shipped behaviour. Provider order inside a run is
`PROVIDERS` order (v1 D5, §2), not alphabetical, so a written-directory listing
matches the registry; the manifest sorts its own keys (E9).

`scripts/check.sh` is unchanged: the artifact gate is a pytest test, and pytest
already runs there with `--cov-fail-under=95`. The new module is small and
branch-light; no `# pragma: no cover` is needed or permitted.

---

## 9. Testing strategy

### 9.1 Exporter unit tests

| Assertion | Method |
| --- | --- |
| Content is the adapter's, not a re-derivation | `json.loads(path.read_text()) == project_tools(load_for_export(tools/tools.json).catalog, provider)` for all six; the loader under test is the export loader, not `load_catalog(path, cwd="/")`, which the linter refuses |
| Order is preserved | entry names == `EXPECTED_TOOL_NAMES` for five providers; `[d["name"] for d in payload["functionDeclarations"]]` for Gemini |
| Deterministic bytes | export twice into two directories; `bytes_a == bytes_b` for all seven files |
| Idempotent | export into a populated directory; every file's bytes unchanged |
| Manifest is total | keys exactly `{catalog, export_cwd, format_version, generator, payloads_sha256, providers}`; `providers` keys == set(`PROVIDERS`); two manifest entries per provider, exactly `{file, declaration_count}`; `payloads_sha256` equals a hash of the six rendered payloads in `PROVIDERS` order |
| `--check` matrix | fresh → `()`; missing file → one `missing` finding; one-byte edit → one `content differs` finding; extra provider file, stray `notes.txt` or a subdirectory → one `unexpected` finding each; `--provider gemini` on a full fresh tree → `()` and no `unexpected` findings; no writes in any case (directory mtimes/contents unchanged) |
| All-or-nothing | a temp catalog whose `read_file` tool name is replaced by `read-file!` (valid to the schema and the linter, which checks only duplicate and forbidden *parameter* names) makes `write_specs` raise `ProjectionError`; the output directory is absent/unchanged and no partial file exists |
| Purity | exporting does not mutate `catalog` (`project_tools` twice before and after, equality) |
| Anchored policy roots | the anchored document differs from the source only at `policy.allowed_roots`; no payload contains the anchor or the home directory; loading the unanchored document with `cwd="/"` raises `CatalogError` (`L_ROOT_UNSAFE`), which is the regression this guards |
| Load refusals | a missing catalog raises `CatalogError(REASON_READ)`; invalid JSON raises `CatalogError(REASON_PARSE)` |
| Failure to create | `--out` pointing at an existing regular file raises `NotADirectoryError` from the explicit check; a target that exists as a symlink (dangling or not) is refused, not followed |

### 9.2 Artifact gate (the part that cannot rot)

One test owns the committed files and runs on every `scripts/check.sh`:

1. the directory holds exactly the six provider files plus `manifest.json`, with
   no subdirectory, no stray file, and every expected entry a regular file (a
   symlinked artifact fails the gate);
2. every file's bytes equal `render_*(build_*(load_for_export(tools/tools.json)))`;
3. the manifest agrees with the files (`declaration_count`, `file`, `catalog.sha256`, `payloads_sha256`);
4. no `x-` key at any depth in any file, and no value equal to a validator name;
5. `openai_responses.json` carries no `strict` key (the artifact is the default
   payload; the option stays call-time only, v1 D6);
6. `specs/` is not matched by `.gitignore` (parse the file; no `git` child
   process needed), so E2 cannot rot into an untracked artifact set.

### 9.3 CLI tests

The `export` tests reuse the existing `tmp_path` + `monkeypatch` style of
`tests/test_cli.py`, invoking `main(["export", ...])` in-process (no child
process) and asserting exit codes, stderr text and the directory state. One test
pins `EXIT_SPEC_DRIFT == 3` and that `call` still returns `0`/`1`/`2` only. The
`unexpected` cases cover a stray provider file, an unrelated `notes.txt` and a
subdirectory, and a `--provider gemini --check` on a full fresh tree asserts the
empty tuple (E14).

### 9.4 Documentation tests

Extend `tests/test_docs.py`:

* README contains `specs/manifest.json` and each of the seven filenames;
* README contains `read-tools export`, `--check` and exit status `3`;
* README's documented export command is the read-only `--check` form, and that
  exact command executes from the preamble it documents (the existing shell
  pattern in `tests/test_docs.py` is `runpy` over a ```` ```python ```` block; there
  is no shell runner, so the snippet must be a command the suite can run without
  writing into the repository — the writing form is shown with `--out` against a
  temporary directory);
* the `## Layout` block names `specs/`.

---

## 10. README changes

1. `## Layout` gains one line:
   `specs/   # generated provider spec artifacts (see "Model projections")`.
2. New `### Generated provider specs` section directly after
   `### Model projections`, containing:
   * the one-paragraph reason (a harness that speaks JSON or runs no Python);
   * the command (`PYTHONPATH=src uv run --frozen python -m read_tools.cli export`)
     and the `--provider`/`--out`/`--check` table, with the CI form
     (`... export --check`) called out as the read-only command the doc test
     runs, and a note that `--out` accepts a directory and writes the seven
     fixed filenames into it;
   * the file list (seven files) and a one-line shape reminder per provider,
     linking back to the projection table rather than duplicating it;
   * the manifest field table (condensed), including both digests: what
     `catalog.sha256` proves and what `payloads_sha256` proves (E13);
   * the `cwd="/"` note **and** the sentence that JSON Schema `default` is
     annotation-only, so dispatch behaviour is unchanged;
   * the Gemini wrapper note (`{"tools": [<file content>]}`);
   * the `--check` contract and exit status `3`;
   * an explicit "no MCP server and no transport ship; these are declarations a
     server could serve" sentence, consistent with v1 §12.

No README claim about the tool count, validators or error codes changes.

---

## 11. Acceptance criteria

1. `bash scripts/check.sh` green with `--cov-fail-under=95`; no new dependency;
   `uv.lock` and `pyproject.toml` unchanged.
2. `specs/` contains exactly `manifest.json` plus one file per name in
   `PROVIDERS`; no other entry.
3. Re-running `export` on a fresh clone changes no byte (`git status` clean);
   running it twice into two directories produces identical bytes.
4. `--check` exits `0` on the committed tree, exits `3` after a one-byte edit to
   any artifact, and writes nothing in either case.
5. A `ProjectionError` during a full export writes no file and exits `2`; the
   output directory is byte-identical to before the attempt.
6. Every artifact contains zero `x-` keys at any depth and zero values equal to
   a validator name.
7. Every artifact carries 23 declarations in `EXPECTED_TOOL_NAMES` order
   (Gemini's inside `functionDeclarations`), and `manifest.json` reports
   `tool_count: 23` and `declaration_count: 23` for all six.
8. `manifest.json`'s `sha256` equals the SHA-256 of `tools/tools.json` bytes,
   its `payloads_sha256` equals the digest of the six committed payload files in
   `PROVIDERS` order, its `schema_version` equals `SUPPORTED_SCHEMA_VERSION`, and
   it records `export_cwd: "/"`, `format_version: 1`.
   8a. No artifact contains the checkout directory, the exporter's home
   directory, or any path derived from the process working directory: the only
   `{cwd}`-derived value in the set is `disk_usage.path.default == "/"`.
9. `read-tools export --help` and `read-tools --help` both exit `0` and list the
   subcommand; `export --provider bogus` exits `2` as a usage error; a missing
   `--catalog` and an unreadable `--out` each exit `2` with one `export:` line on
   stderr and no traceback.
10. `call` is untouched: its exit statuses remain `0`/`1`/`2` and
    `tests/test_cli.py` passes unmodified except for the new export cases.
11. `src/read_tools/__init__.py` exports nothing from `read_tools.export`; no
    handler and no projection module imports it.
12. README documents all seven files, the command, `--check`, exit status `3`
    and the `cwd="/"` caveat; its read-only `--check` snippet runs as written
    and leaves the tree unchanged.

---

## 12. Non-goals and deferred items

| Deferred | Why |
| --- | --- |
| MCP server (JSON-RPC stdio, `tools/list`, `tools/call`, framing, auth) | Unchanged from v1 §12: a server is a different trust boundary that accepts remote input. This plan makes `mcp.json` loadable; serving it is a separate plan. |
| Per-tool artifact files (`specs/<provider>/<tool>.json`) | Nothing in this repo consumes them today; a host that needs lazy loading can slice the committed array. Adds 138 files and a second drift surface. |
| `strict: true` Responses variant | v1 D6 keeps `strict` a call-time option; emitting a second artifact would fork the manifest and double the payloads for seven of 23 tools. |
| Bedrock `inputSchema.json` as a string | v1 §5.5 emits the parsed document because that is what the Converse API takes. A string form would be a second, lossy file. |
| OpenAPI document projection | Generator, not an adapter; still out of scope (v1 §12). |
| `[project.scripts]` console entry point | `package = false` and module invocation are the documented norm (README `### From the command line`); adding packaging is a separate decision. |
| Signing / checksum verification of artifacts | The manifest hash detects accidental drift, not tampering; a host verifying against a signature is a supply-chain feature with its own key management. |
| Running the exporter on every dispatch | The library must stay side-effect-free (v2 P1). Export is a build step a human or CI invokes. |
| Network conformance check against a live provider | The gate is offline (v1 D9); re-verification stays an integration-time task. |
| `specs/manifest.schema.json` | The manifest key set and value types are pinned by `tests/test_export.py`, not by a shipped JSON Schema. A third-party host parsing `manifest.json` has prose plus `format_version`; a schema is a follow-on if a host asks for machine-readable validation. |

---

## 13. Residual risks

| Risk | Assessment |
| --- | --- |
| **Committed generated files churn** on any catalog or formatting change | Accepted. The churn is the review signal: a catalog edit that changes model-visible payloads shows up as a diff of exactly what the model would see. Regeneration is one command, and the byte gate makes an uncommitted regeneration a red test. |
| **Merge conflicts in seven JSON files** when two branches change the catalog | Resolution is mechanical: take either side, re-run `export`, commit the result. Recorded rather than engineered away (a binary artifact would be worse for review). |
| **A host loads `specs/` without `--check`** and serves stale declarations | Documented: `--check` (or the manifest's two digests) is how a deployment verifies freshness. This plan cannot enforce what a third-party host does at boot. |
| **A partial `--provider` write leaves the manifest and the other five files stale** | Documented as a debugging mode (E15): the single file is fresh, the manifest is not, and a full `--check` reports `content differs` on `manifest.json` and the untouched providers. The release path is a full export. |
| **`cwd="/"` is a different default from a runtime projection** | Model-facing only: JSON Schema `default` is annotation-only at dispatch, and the executor applies defaults from its own catalog (E6). A host that wants its own cwd projects at runtime instead of reading the artifact. A host that *applies* the literal default inspects `/`, which is a legal read-only `disk_usage` target. |
| **The anchored policy roots are a second input to the load** | Accepted and contained: the anchor is computed from the catalog path, never projected, and the artifact gate re-derives every payload from the same anchor. A regression here fails as `L_ROOT_UNSAFE` (tested), not as a silent artifact change. |
| **The exporter's formatting changes later** (`indent`, key order, newline) | The byte gate turns that into a deliberate, reviewable artifact diff; under E16 the same change also bumps `format_version`, so an old host can refuse rather than misread. |
| **Manifest and payloads could be written by different code paths** | Structurally prevented: one command, one in-memory build, one parse and one render pass feed both the files and `payloads_sha256`, providers are written before the manifest (E8), and the artifact gate re-derives both from the catalog. |
| **Artifact size / duplication** | Six copies of the schema set, 164,168 bytes of payloads at 23 tools (measured 2026-12-10); the alternative (one file, host-side slicing) pushes provider knowledge back onto the host. Not a concern at 23 tools. |
| **An output directory or target is a symlink** | Refused by the explicit regular-file check (§5.2, §7); `--out` is still trusted input, so pointing it at an unrelated directory writes the seven fixed names there. Recorded, not sandboxed. |
| **Provider schema subsets drift** | Unchanged from v1 §13: static tables, no offline check. The artifacts inherit the same risk and the same integration-time re-verification duty. |
| **A future `format_version` change with an old host** | The field exists so a host can refuse rather than misread; this plan defines version 1 only. |
| **`--check` in CI needs a checkout, not a wheel** | True by construction: the test lives in `tests/` and runs from the repo. A distributed-artifact consumer would need the shipped files, which is exactly what `specs/` is. |

---

## 14. Traceability and assumptions

| Source | Where it lands |
| --- | --- |
| v1 D9 / §12 "no transport" | Preserved: E12 and §12 keep the MCP server deferred; this plan adds files, not a wire protocol. |
| v1 D10 "projections are pure" | §5.1: the exporter is outside `projections/`; adapters untouched. |
| v1 §5.4 Gemini request placement | E3/§2: file holds the bare `functionDeclarations` mapping, the host wraps. |
| v1 §13 "`{cwd}` in the payload" residual risk | E6/§4: pinned to `/` for artifacts, made visible in the manifest; policy roots anchored for the load so the linter still validates an honest policy. |
| 2026-12-10 review: `L_ROOT_UNSAFE` on a bare `cwd="/"` load | E6 and §5.2/§5.3: `anchor_policy_roots` + `load_for_export`, tested against the shipped catalog. |
| 2026-12-10 review: manifest identity stopped at the catalog | E13 and §3: `payloads_sha256`; §9.2 gate re-derives it. |
| 2026-12-10 review: `--check`/`--provider` scope ambiguity | E14/E15 and §7: one global expected set; partial checks stay partial; partial writes never touch the manifest. |
| v1 §9.4 golden payloads | Kept unchanged; §1.1 and §9.2 draw the line between per-tool goldens (tests) and whole-catalog artifacts (published). |
| v2 P1 "nothing is written" | §5.1: dispatch-scoped; the exporter is opt-in, not re-exported, never in a handler import path. |
| v1.1 §11 step-17 documentation tests | §9.4 extends the same file and the same style. |
| The "harness needs a JSON file" gap that motivated this plan | §1, E1, §2. |

### 14.1 Assumptions recorded

| # | Assumption |
| --- | --- |
| A1 | A consumer of `specs/` is a host that reads files at build/boot time, not a running Python process; the Python path (`project_tools`) remains available and unchanged for in-process hosts. |
| A2 | `tools/tools.json` remains the only catalog input, and its bytes are the catalog identity the manifest records; `payloads_sha256` records what was generated from them. A host adding its own catalog would run `export --catalog` and get its own artifacts. |
| A3 | All 23 tool names pass the Anthropic/Bedrock/MCP name rule (v1 A3, still true) so a full export never refuses on the shipped catalog; the refusal path is exercised only by crafted documents in tests. |
| A4 | JSON Schema `default` is annotation-only in this executor (`executor.py` item 4), so `cwd="/"` in an artifact has no dispatch effect. |
| A5 | `specs/` needs no packaging or lint change: it holds only JSON, `pyproject.toml` excludes `dist/` from pyright and ruff does not lint JSON. |
| A6 | Exit status `3` is free: `call` uses `0`/`1`/`2`, and argparse reserves `2` for usage errors. |
| A7 | `policy.allowed_roots` is the only place the catalog linter requires an expanded `{cwd}` to be a safe absolute non-root directory, and no policy field reaches a model-visible payload, so anchoring it changes no artifact byte. Verified against the shipped catalog: the anchored document loads, `disk_usage.path.default` is `/`, and no payload contains the checkout or home directory. |
| A8 | `load_catalog` accepts an already-parsed `Mapping`, so the exporter can anchor the document and still use the loader for schema, linter, version and host checks rather than reimplementing them. |
