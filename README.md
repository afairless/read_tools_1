# read_tools

Read-only inspection tools for a local Linux system: a language-neutral tool
catalog (`tools/tools.json`) plus a reference Python executor. No tool may
modify state, and no tool input may reach a shell.

The catalog is a single versioned JSON document. Every host resolves its
logical handler ids through its own registry; the Python executor in
`src/read_tools/` is the reference implementation. The frozen prototype
[`docs/research/tool.py`](docs/research/tool.py) is kept byte-identical as
historical reference and is never imported or executed.

## What ships

The catalog contains exactly 23 tools, all `read_only: true`:

| Family | Tools | Kind |
| --- | --- | --- |
| File and directory reads | `read_file`, `list_directory`, `stat_path`, `read_structured_config`, `hash_file` | native |
| Search and discovery | `find_paths`, `search_text`, `command_available` | native |
| Config and state inspection | `list_env_names`, `read_env_var`, `service_status`, `list_installed_packages` | native / argv |
| System and process metrics | `disk_usage`, `memory_usage`, `load_average`, `list_processes` | native |
| Version control (v1.1) | `git_log`, `git_diff`, `git_show` | argv |
| Database (v1.1) | `sqlite_schema`, `sqlite_table` | native |
| Documents (v1.1) | `read_document` | native |
| Compute (v1.1) | `calculator` | native |

"Native" means the handler runs in-process. "argv" means the executor runs one
fixed, allowlisted binary from a catalog template; there is no shell and no
caller-supplied command.

The seven v1.1 tools are additive under `schema_version` `1.1.0` (plan v1.1
§4). The git family renders `base + closed_append_set`, opens the repository
through `exec.cwd_slot`, and closes the pager, external-diff, textconv,
fsmonitor, config-chain and prompt doors with fixed argv tokens and a fixed
child environment. The SQLite family opens `file:…?mode=ro&immutable=1`, so no
`-wal`/`-shm`/journal sidecar and no lock is created. `read_document` extracts
DOCX, Markdown and PDF text with inflation caps and a 16 MiB file cap. The
calculator walks a closed AST over 34-digit decimals; no name outside its fixed
table resolves.

The checked-in document declares `schema_version` `1.1.0`. The loader implements
that minor version: a `1.0.x` catalog still loads but logs a minor-version
warning, a `1.1.x` catalog loads silently, and any other major version is
refused with `E_INVALID_CATALOG`.

## Requirements

- Linux (v1 is Linux-only; unsupported platforms return `E_UNSUPPORTED_PLATFORM`)
- Python 3.12
- [`uv`](https://docs.astral.sh/uv/) for the pinned environment and `uv.lock`

### Dependencies

- [`jsonschema`](https://pypi.org/project/jsonschema/) — validates the catalog
  document against `tools/toolfile.schema.json`.
- [`pypdf`](https://pypi.org/project/pypdf/) `7.2.0` (BSD-3-Clause,
  <https://github.com/py-pdf/pypdf>) — the only PDF parser, used solely by
  `read_document`. It is pinned to an exact version in `pyproject.toml`, resolved
  once in `uv.lock`, and treated as an untrusted-input parser (plan §7.4):
  encrypted documents are refused, pages are capped, and the deadline is checked
  between pages. `pip-audit` covers it under `bash scripts/check.sh --network`.

DOCX, Markdown, SQLite, git and `decimal` are stdlib- or binary-backed; no other
third-party package is added.

The package is intentionally not installed as a distribution
(`package = false` in `pyproject.toml`). For a module invocation, put `src/` on
the import path; the example script bootstraps its own path.

## Load and call the catalog

### From the command line

The CLI's logical program name is `read-tools`; in this checkout run it as a
module:

```bash
PYTHONPATH=src uv run --frozen python -m read_tools.cli \
  call read_file '{"path": "/etc/hostname"}'
```

The CLI prints one JSON envelope on stdout. `--explain` adds a human-readable
audit explanation on stderr and never changes the envelope:

```bash
PYTHONPATH=src uv run --frozen python -m read_tools.cli --explain \
  call read_file '{"path": "/etc/shadow"}'
```

The catalog path is selected in this order:

1. `--catalog PATH`
2. `READ_TOOLS_CATALOG`
3. `READ_TOOLS_CATALOG_PATH` (compatibility alias)
4. `tools/tools.json` next to the package

Exit status is `0` for a successful envelope, `1` for a tool or argument
failure, and `2` for a catalog load failure or an argparse usage error.

### Error codes

A failed envelope carries one code from the closed enum in
`src/read_tools/envelope.py`. Messages are fixed literals with no
interpolation; per-call specifics travel in `details`.

| Code | Meaning |
| --- | --- |
| `E_PRIVILEGED` | Refusing to run with elevated privileges. |
| `E_UNKNOWN_TOOL` | No such tool in the catalog. |
| `E_INVALID_ARGUMENT` | One or more arguments are invalid. |
| `E_PATH_REFUSED` | Path is not permitted by policy. |
| `E_NOT_FOUND` | Path does not exist. |
| `E_PERMISSION_DENIED` | Permission denied. |
| `E_NOT_REGULAR_FILE` | Path is not a regular file. |
| `E_NOT_A_DIRECTORY` | Path is not a directory. |
| `E_BINARY_FILE` | File content is binary, not text. |
| `E_TOO_LARGE` | Input exceeds the configured size cap. |
| `E_TOO_MANY_ENTRIES` | Result exceeds the configured entry cap. |
| `E_DEADLINE_EXCEEDED` | The operation exceeded its deadline. |
| `E_TIMEOUT` | The child process exceeded its timeout. |
| `E_BINARY_MISSING` | The required program is not available. |
| `E_PARSE_FAILED` | Content could not be parsed in the requested format. |
| `E_UNSUPPORTED_FORMAT` | Document format is not supported (v1.1 plan §3.3); used by `read_document`. |
| `E_UPSTREAM_FAILED` | The child process exited with a failure status. |
| `E_UNSUPPORTED_PLATFORM` | The operation is unsupported on this platform. |
| `E_INVALID_CATALOG` | The catalog document is invalid. |
| `E_INTERNAL` | An internal error occurred. |

### From Python

```python
from read_tools.catalog import load_catalog
from read_tools.cli import build_executor

catalog = load_catalog("tools/tools.json")  # schema + linter validation
executor = build_executor(catalog)

envelope = executor.call("read_file", {"path": "/etc/hostname"})
print(envelope.to_dict())
```

`load_catalog` expands `~` and `{cwd}` in the document, so the checked-in file
stays machine-independent. A refusal raises `CatalogError` carrying
`E_INVALID_CATALOG`; the precise reason and violations are available for the
audit record and `--explain`.

The executor validates handler output against each tool's declared `returns`
when `READ_TOOLS_STRICT_RETURNS=1`. The test suite and `scripts/check.sh` set
that switch; production dispatch does not pay for it.

### Model projections

Canonical `parameters` keeps `x-validator`, because the executor dispatches on
it. Everything a model sees is built in `src/read_tools/projections/` instead:
one shared filter strips every `x-*` keyword at every depth and applies the
provider's allowlist, and each provider module adds only the envelope its API
documents (plan §2, §7). No projection carries a private keyword.

```python
from read_tools.catalog import load_catalog
from read_tools.projections import PROVIDERS, project_tools

catalog = load_catalog("tools/tools.json")
payload = project_tools(catalog, "anthropic")  # PROVIDERS names all six
```

| Provider | Entry point | Payload shape | Notable drops |
| --- | --- | --- | --- |
| `openai_chat` | `project_tools(catalog, "openai_chat")` | `[{type: "function", function: {name, description, parameters}}]` | every `x-*`, including `x-validator` |
| `openai_responses` | `project_tools(catalog, "openai_responses")` | `[{type: "function", name, description, parameters}]` (flat) | every `x-*`; no `strict` unless requested |
| `anthropic` | `project_tools(catalog, "anthropic")` | `[{name, description, input_schema}]` | every `x-*`; names must match `[a-zA-Z0-9_-]{1,64}` |
| `gemini` | `project_tools(catalog, "gemini")` | `{functionDeclarations: [{name, description, parameters}]}` | every `x-*` and `additionalProperties` |
| `bedrock` | `project_tools(catalog, "bedrock")` | `[{toolSpec: {name, description, inputSchema: {json: parameters}}}]` | every `x-*` |
| `mcp` | `project_tools(catalog, "mcp")` | `[{name, title, description, inputSchema, outputSchema, annotations}]` | every `x-*`; `returns` becomes `outputSchema`, `read_only` becomes `readOnlyHint` |

Only Gemini loses a constraint on the model-facing side: its schema object has
no `additionalProperties` field, so the declaration cannot say "no extra
arguments". The constraint has not disappeared — the executor's
`Draft202012Validator` still refuses an unexpected key with `E_INVALID_ARGUMENT`,
so enforcement moves from generation time to dispatch time (plan §6.2, §13).

`PROVIDERS` is the closed list of six names. `project_tools` and `project_tool`
refuse an unknown provider with `ProjectionError` and never guess or fall back.
Gemini's helper returns the bare `functionDeclarations` mapping rather than a
list, because the outer `{"tools": [...]}` is request-shaped. No transport ships
with any adapter: these are declaration payloads only, and serving an MCP
`tools/list` result, speaking JSON-RPC, or calling an HTTP endpoint is the
host's job (plan §12).

Compatibility: `Catalog.to_openai_tools()` and `Catalog.to_openai_tool()` remain
as aliases for the chat-completions adapter. Their output is now `x-`-clean, so
it differs from the pre-fix payload only by removed private keys (plan §5.1,
§7).

### Generated provider specs

The projections above exist only inside a Python process. A harness that speaks
JSON, or that loads tool declarations at boot without Python on its path, reads
the committed artifacts in [`specs/`](specs/) instead. They are produced by a
build command and never on a dispatch path: the exporter
(`src/read_tools/export.py`) is deliberately not re-exported from
`read_tools/__init__.py`, so no host import can write a file by accident (export
plan E4, E5). `specs/` is committed, not gitignored: a payload change is a
reviewable diff of exactly what a model would see (E2).

The command is `read-tools export`; in this checkout run it as a module. Write a
scratch copy first (drop `--out` to regenerate the committed `specs/` tree):

```bash
PYTHONPATH=src uv run --frozen python -m read_tools.cli export --out /tmp/read-tools-specs
```

| Option | Default | Behaviour |
| --- | --- | --- |
| `--provider` | `all` | `all` writes the six payloads plus `manifest.json`. A single name writes only that file and never touches the manifest: a one-entry manifest would misrepresent the set, so a partial write is a debugging convenience and a full export is the release step (E15). |
| `--out` | `specs` | Output directory; the seven fixed filenames are written into it. Created when absent for a write, never for `--check`. Relative paths resolve against the process directory. |
| `--check` | off | Compare instead of write. Writes nothing and creates no directory. |

CI runs the read-only form. This is the exact snippet the documentation test
executes:

```bash
PYTHONPATH=src uv run --frozen python -m read_tools.cli export --check
```

`--check` exits `0` when the tree is fresh and uses exit status `3` for drift,
reporting one `export: <file>: missing`, `export: <file>: content differs` or
`export: <entry>: unexpected` line on stderr. Comparison is byte-level, so even
a whitespace-only hand edit is drift. `missing` and `content differs` cover only
the file selected by `--provider`, while `unexpected` always uses the full
expected set, so a partial check of a complete tree never reports a false
finding (E14). A `--provider` write leaves the manifest stale by design and a
full `--check` reports it. A catalog load failure, a projection refusal or an
unsafe output target exits `2`, prints one `export:` line and leaves the
directory exactly as it was (E8, E11).

| File | Shape |
| --- | --- |
| [`specs/openai_chat.json`](specs/openai_chat.json) | `[{type: "function", function: {name, description, parameters}}]` |
| [`specs/openai_responses.json`](specs/openai_responses.json) | `[{type: "function", name, description, parameters}]` (flat) |
| [`specs/anthropic.json`](specs/anthropic.json) | `[{name, description, input_schema}]` |
| [`specs/gemini.json`](specs/gemini.json) | `{functionDeclarations: [{name, description, parameters}]}` |
| [`specs/bedrock.json`](specs/bedrock.json) | `[{toolSpec: {name, description, inputSchema: {json: parameters}}}]` |
| [`specs/mcp.json`](specs/mcp.json) | `[{name, title, description, inputSchema, outputSchema, annotations}]` |
| [`specs/manifest.json`](specs/manifest.json) | Identity and inventory: two digests plus a provider-to-file table (below) |

Each file is one whole-catalog payload in `PROVIDERS` order, equal to the
projection output serialised with `indent=2`, adapter key order and exactly one
trailing newline; there are no per-tool files. `gemini.json` is the one mapping
rather than a list, so a host wraps it as `{"tools": [<file content>]}` — the
outer `{"tools": [...]}` request shape stays the caller's, exactly as the
projection section notes (plan v1 §5.4).

`specs/manifest.json` carries no filesystem path, timestamp or commit id: its
identity is the two digests and freshness is `--check` (E7, E13).

| Field | What it records |
| --- | --- |
| `format_version` | `1` for this layout. Bumps on a filename-rule change or any byte-affecting rendering change, so a host can refuse an artifact it does not understand (E16). |
| `generator` | `"read_tools.export"`, the emitter — not a version, because the package is not installed as a distribution. |
| `export_cwd` | `"/"`, making the pinned cwd below visible in the artifact. |
| `catalog.sha256` | SHA-256 of the raw `tools/tools.json` bytes: proves the set was generated from your checkout's catalog bytes without importing Python. It does **not** cover the projection code, so it alone would still match after an adapter change. |
| `payloads_sha256` | SHA-256 over the six rendered payloads in `PROVIDERS` order: proves the set itself is complete and adapter-current, catching a stale single file, a half-copied tree or adapter drift that `catalog.sha256` would miss. |
| `catalog.schema_version` | `"1.1.0"`, so a host can refuse a set generated from an incompatible catalog major. |
| `catalog.tool_count` | `23`, so a truncated set is detectable. |
| `providers.<name>.file`, `providers.<name>.declaration_count` | `"<name>.json"` and `23`: an explicit file mapping instead of a naming convention, and detection of an adapter that silently drops a declaration. |

The exporter pins `cwd="/"`, so `disk_usage.path.default` in the artifacts is `/`
rather than the directory the export ran from, and `export_cwd` records the
choice. This changes no behaviour: a JSON Schema `default` is annotation-only in
this executor, which re-derives defaults from the catalog it loads at dispatch
time. A host that wants its own `{cwd}` should project at runtime
(`project_tools`) instead of reading `specs/`.

No MCP server and no transport ship: these are declaration payloads only, so
serving an MCP `tools/list` result, speaking JSON-RPC, or calling a provider
endpoint is the host's job (plan v1 §12).

### Offline example

[`examples/load_and_call.py`](examples/load_and_call.py) reproduces the
`tool.py` prompt end to end without a network, a model server, or a shell:

```bash
uv run --frozen python examples/load_and_call.py
```

It loads the catalog, projects the tool payload, replays a recorded
`disk_usage` tool call through a stub transport, dispatches it through the real
executor, and prints the envelope. An optional `--live` flag talks to a local
OpenAI-compatible endpoint when one is running.

## Verification

```bash
uv sync                    # create .venv from uv.lock
bash scripts/check.sh      # offline gate
bash scripts/check.sh --network   # also runs pip-audit
```

`scripts/check.sh` runs, in order, `ruff check`, `ruff format --check`,
`pyright`, `pytest` (with the `--cov-fail-under=95` gate), the catalog linter,
and the child-process read-only proof. The `bwrap` proof is **mandatory** since
v1.1: the git family is the largest child surface a Python audit hook cannot
observe, so a missing `bwrap` is a hard failure for that stage (plan v1.1
§12.4 item 4). Stages whose deliverables are not present are skipped with a
printed notice.

The default gate is network-free. `pip-audit` needs the advisory database, so
it is opt-in via `--network`; a clean checkout can still be verified offline.

## Adding a tool safely

The catalog is pinned to exactly 23 tools. Adding a 24th tool to the shipped
catalog is a versioned catalog change, not a casual edit: update
`EXPECTED_TOOL_COUNT`, the expected tool list in `tests/test_tools_json.py`,
and the plan-derived expectations as well as the steps below. A host that
maintains its own catalog can pass `expected_tool_count=` to `load_catalog`.

Checklist for a new tool:

1. **Choose native first.** Prefer an in-process handler. Use argv only when no
   safe native interface exists, and only with an allowlisted binary.
2. **Add the catalog object.** Extend `tools/tools.json` with the closed set of
   keys: `name`, `title`, `category`, `read_only: true`, `description`, `exec`,
   `parameters`, `returns`, and optional `limits`. Limits may only *lower* the
   defaults in `limits_defaults`; a native tool may not declare
   `timeout_seconds`, and an argv tool may not declare `deadline_seconds`.
   The closed limit key set is v2 plan §5.4 extended by v1.1 plan §2.4 with
   `max_document_bytes` (default 33 554 432 bytes / 32 MiB), a file-byte cap
   that only `read_document` declares.
3. **Use a declared validator.** Every parameter must use one of the closed
   `x-validator` names in `src/read_tools/validate.py`, or be constrained by
   ordinary JSON Schema. Do not add a `command` parameter, a write verb, or a
   free-form argv slot.
4. **Implement the handler.** Add it to the appropriate module under
   `src/read_tools/native/` or `src/read_tools/argv/`, publish it through that
   module's `HANDLERS` map (native) or the matching argv runner, and give the
   module and public handler a docstring. Use the `Deadline` object, respect
   `max_*` limits, never write, never call `realpath`, and never use a shell.
   Collecting tools must populate `meta.skipped` and `meta.errors`.
5. **Keep argv templates fixed.** For an argv tool, put the binary in
   `policy.binary_allowlist`, place `--` before the only substituted slot, use
   `cwd: "/"` (or a reviewed `cwd_slot`), `stdin: "devnull"`, and an explicit
   `env` that is exactly `child_env` plus reviewed extras. The runner re-checks
   the template before spawning.
6. **Add tests.** Cover the handler directly, exercise the `returns` contract
   under strict mode, add a representative call to
   `tests/test_integration.py` and `tests/test_no_write.py`, and update the
   poisoned-catalog tests if the new tool changes the attack surface. Then run
   `bash scripts/check.sh`.
7. **Re-check the policy.** A new allowed root, binary, deny pattern, or
   validator is a security change. Deny patterns must satisfy the glob spec
   below; an invalid pattern makes the loader refuse the whole catalog.

The catalog is checked directly with:

```bash
uv run --frozen python tools/lint_catalog.py tools/tools.json
```

## Validators and `exec.cwd_slot`

Every parameter's `x-validator` resolves to one implementation in
`src/read_tools/validate.py`. An unknown name makes the loader refuse the
catalog, so a host cannot silently skip a rule. The closed set:

| Validator | Used for | Rule (summary) |
| --- | --- | --- |
| `sandboxed-path` | files and directories | path-policy walk; no symlink component, no denial match |
| `glob-pattern` | glob/search parameters | the plan §7.2 glob grammar; no `..` escape |
| `systemd-unit-name` | `service_status.unit` | restricted character set and length |
| `env-name` | environment names | `[A-Za-z_][A-Za-z0-9_]*`, length-capped |
| `bounded-int` | counts, limits, offsets | integer within the schema's inclusive bounds; booleans refused |
| `query-string` | search text, calculator input | length-capped text; no control characters |
| `enum-token` | closed enumerations | must be a member of the schema's `enum` |
| `git-revision` (v1.1) | `git_log`/`git_show.revision` | 1–128 chars from `[A-Za-z0-9._~^@/-]`, must start with `[A-Za-z0-9_]`, no `..`, `//`, `:` or `.lock`; a leading `-` is impossible |
| `repo-relative-path` (v1.1) | `git_diff.path` | relative, no empty/`.`/`..` segment, no `\`, control character, whitespace or pathspec glob (`* ? [ ]`), no segment starting with `-` |
| `table-identifier` (v1.1) | SQLite table and column names | `^[A-Za-z_][A-Za-z0-9_]{0,63}$`; validated, existence-checked, then quote-doubled |

**`exec.cwd_slot`.** An argv tool normally runs with `cwd="/"`. A tool that
must run *inside* a validated directory declares `exec.cwd_slot: "<param>"`
instead of a literal `cwd`. The named parameter must be a **required**
`sandboxed-path` parameter of the same tool; `cwd` and `cwd_slot` are mutually
exclusive; the loader, the linter (`L_CWD_SLOT_INVALID`) and the runner all
enforce the shape. `BoundedCommandRunner` re-validates the value and `lstat`s it
as a directory before spawning. No caller value becomes an argv slot, so the
"`--` before every substituted slot" rule keeps its full force.

## Dropped capabilities (plan §6.1)

Four v1 tools were dropped rather than exempted from the symlink rule. Each
one's data source is a symlink on the target machine, so the uniform
`deny-any-component` policy refuses it.

| Dropped tool | Broken by | What callers can do in v1 |
| --- | --- | --- |
| `read_os_release` | `/etc/os-release → ../usr/lib/os-release` | `read_file` on `/usr/lib/os-release`, then split `KEY=value` yourself. |
| `list_mounts` | `/proc/mounts → self/mounts` | No replacement in v1. |
| `network_interfaces` | `/sys/class/net/<if> → ../../devices/…` | No replacement in v1. |
| `listening_ports` | `/proc/net → self/net` | No replacement in v1. |

This is a deliberate capability-for-guarantee trade: an agent cannot see mount
points, network interfaces, or listening sockets in v1. Plan §17 records what
would restore them (Landlock or `openat2`), and that work is a separate plan.

## Residual risks (plan v1 §16, plan v1.1 §15)

| ID | Risk |
| --- | --- |
| R-H1 | **Hardlinks.** Denial is path-based; a hardlink inside an allowed root to a denied inode is not detected. Kernel-enforced Landlock is deferred. |
| R-B1 | **Blocking syscalls.** A single blocking syscall cannot be interrupted by `deadline_seconds` (`statvfs` on a hung mount, NSS lookups, some sysfs reads). Mitigations: `O_NONBLOCK`, `resolve_names: false`, no `/sys` root. |
| R-C0 | **Child-process behaviour.** A Python audit hook cannot observe writes made by a child. The `bwrap` read-only proof is now mandatory (v1.1 §12.4), but it proves behaviour on *this* host, not an arbitrary one. |
| R-DN | **Denylist completeness.** Pattern-based secret denial is best-effort; `read_env_var` additionally refuses `_FILE`-suffixed names and readable paths under a deny pattern. |
| R-LC | **Lost capability.** No mount, interface, or listening-socket visibility, as described above. |
| R-NP | **No behavioural portability.** A non-Python consumer must reimplement the path validator, the glob matcher, the three v1.1 validators and the git append rules; this project's tests do not cover that consumer. |
| R-G1 | **The git child is not path-sandboxed.** It can read any file the invoking user can, including outside `allowed_roots`. The controls bound *which program* runs, not which files it opens. |
| R-G2 | **Repo-local configuration is still parsed.** `include.path` chains and future config knobs could acquire side effects; §7.1 closes the known execution doors and removes `HOME`, but it is a denylist, not a sandbox. |
| R-G3 | **Upward repository discovery.** If `repo_path` is a subdirectory of a checkout, git finds the enclosing `.git` even though that directory was not validated. The `.git` presence check mitigates the common case. |
| R-G4 | **`GIT_CONFIG_GLOBAL` needs git >= 2.32.** An older git ignores it and falls back to the passwd-derived home's `.gitconfig`; `GIT_CONFIG_NOSYSTEM=1` and the §7.1 argv tokens still bound the result. |
| R-G5 | **`git diff` rewrites a stat-stale index.** `--no-optional-locks` and `GIT_OPTIONAL_LOCKS=0` keep the index untouched while its cached stat data matches the worktree. A repository copied, restored or touched outside git forces a refresh on the next `git diff`, and no fixed argv token prevents it. **This is why the read-only proof builds its repository instead of copying one.** |
| R-S1 | **Stale reads.** `immutable=1` ignores unmerged WAL content; `stale: true` reports it, but a caller that ignores the flag can act on an outdated snapshot. |
| R-S2 | **Validation/open race (TOCTOU).** The path validated by policy and the path SQLite opens are separate operations; a concurrent writer with directory permissions could substitute the file. No fd-passing API exists. |
| R-S3 | **`sqlite_master` is hidden, not protected.** Names beginning `sqlite_` are filtered from the listing; such a table is still physically present, which is a property of the format. |
| R-D1 | **PDF parsing is a large attack surface.** `pypdf` exceptions are contained (`E_PARSE_FAILED`), but a parser bug runs in the caller's process with the caller's privileges. |
| R-D2 | **The deadline cannot interrupt a single page.** It is checked between pages; one pathological page can overrun it. |
| R-D3 | **DOCX text is partial by design.** Headers, footers, footnotes, comments, tracked changes and images are not extracted. |
| R-D4 | **Markdown frontmatter is a subset.** Nested YAML, multi-line values, anchors and type coercion are unsupported; a document using them yields string values or `null`. |
| R-C1 | **`calculator` cost is bounded, not constant.** `Decimal` with `prec=34` and an exponent cap of 1000 bounds work, but a chain of near-limit exponentiations is measurably slow. |
| R-C2 | **`calculator` is not a CAS.** It performs 34-digit decimal arithmetic; it does not simplify, factor or solve. |
| R-N1 | **No behavioural portability (v1.1).** A non-Python host must reimplement `git-revision`, `repo-relative-path`, `table-identifier` and the git append rules from plan §3.2 and §6. |

## Denied-path glob semantics

The normative specification is
[`docs/research/denied-path-glob-semantics.md`](docs/research/denied-path-glob-semantics.md);
plan §15 is its summary. `policy.py` implements the matcher by hand and does
not import `fnmatch`, `glob`, `pathlib`, or `subprocess`.

In brief: `*` matches zero or more characters except `/`; `**` is a whole
segment matching zero or more whole path segments; `?` matches one character
except `/`; character classes support ranges and leading `!` negation. Patterns
are anchored at the filesystem root (a leading `/` is optional), and there is
no implicit `**/` prefix. Braces, backslash escapes, case folding, unicode
normalization, and hidden-file exceptions are not supported. Matching is
applied to the requested absolute path and to its `normpath` form; it is never
applied to a `realpath`.

Cross-check status: the 20-row decision table in the spec is copied verbatim
into `tests/test_policy.py`; the path-policy tests also assert the matcher
imports no glob library and calls no `realpath`. Every `denied_paths` entry in
`tools/tools.json` is validated against the spec's §3.2 rules when the catalog
is loaded. When changing a deny pattern, update the spec and its decision table
first, then re-run the path-policy tests.

## Design guarantees

- **No writes.** The executor writes nothing: no logs, caches, temp files, or
  pid files. Audit records live in a bounded in-memory ring buffer.
- **No shell.** Child processes receive argv arrays built from fixed templates;
  `shell=True` is never used.
- **No root.** Dispatch refuses privileged execution when
  `deny_when_running_as_root` is set.
- **Symlinks are refused.** An acceptable path has no symlink component. This
  also means the final open uses `O_NOFOLLOW`.
- **NSS is off by default.** `list_processes` does not resolve user/group names
  unless `resolve_names: true`; a blocking NSS lookup cannot be interrupted.
- **Dependencies are pinned.** All tooling is pinned in `uv.lock`; vulnerability
  auditing requires network access as described above.

## Layout

```text
src/read_tools/      # reference executor: catalog, policy, validators, handlers
tools/               # catalog document, JSON Schema, catalog linter
specs/               # generated provider spec artifacts (see "Generated provider specs")
examples/            # offline load-and-call example
scripts/check.sh     # verification gate
tests/               # pytest suite and fixtures
docs/research/       # plan, glob spec, frozen historical prototype
```
