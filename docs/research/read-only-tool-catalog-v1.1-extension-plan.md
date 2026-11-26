# Read-Only Local System Tool Catalog — v1.1 Extension Plan (v3)

**Status:** Decisions resolved; review findings F1–F18 folded in (§18), F19–F23
recorded as deliberate polish. Ready for implementation.
**Date:** 2026-11-26
**Revised:** 2026-11-26 (critical review pass — see §18)
**Extends:** `docs/research/read-only-tool-catalog-plan.md` (v2). That document
remains the normative source for the sixteen v1 tools, the dispatch pipeline,
the envelope, the glob grammar and the path policy. **This document is
normative for everything it adds** and never restates v2 semantics.
**Frozen:** `docs/research/tool.py` stays byte-identical (v2 R15).
**Provenance:** the four capability families were selected after a read-only
review of `~/.openjarvis` (OpenJarvis 1.0.5.dev257+g556ddf3, Apache-2.0). §9
records exactly what was taken, what was replaced, and what was rejected.

## Decisions recorded (v3)

| ID | Decision |
| --- | --- |
| D1 | **Catalog grows from 16 to 23 tools.** v1's sixteen are unchanged in name, shape and semantics. |
| D2 | **`schema_version` becomes `1.1.0`** (minor: additive tool and key changes). The loader's `SUPPORTED_MINOR` becomes `1`; a `1.0.x` catalog still loads with the existing warning, a `2.x` catalog is still refused. |
| D3 | **Git family = `git_log`, `git_diff`, `git_show`.** `git_status` is *excluded* because it refreshes `.git/index` on disk; §8 T-G4 records the reasoning. |
| D4 | **A new `exec.cwd_slot` field** lets an argv tool take its child working directory from one validated `sandboxed-path` parameter. The runner stops hardcoding `cwd="/"` for such tools and re-validates the directory itself. |
| D5 | **Git argv templates carry no caller slots at all.** Each git tool declares a fixed base `argv`; a tool-specific runner appends only from a closed set of fixed tokens plus one already-validated value, and re-checks the base template before spawning. This reuses the `ServiceStatusRunner` precedent instead of relaxing the `--` terminator rule. |
| D6 | **The SQLite family exposes no free-form SQL.** `sqlite_schema` and `sqlite_table` issue fixed statement templates with bound parameters; table and column names are validated identifiers, verified against the live schema, and quote-doubled. No `query` parameter exists in the catalog. |
| D7 | **Document extraction covers PDF, DOCX and Markdown.** PDF via `pypdf` (one new pinned pure-Python dependency); DOCX via `zipfile` + `xml.etree` with explicit inflation caps; Markdown with frontmatter parsed by a dependency-free subset parser. |
| D8 | **`calculator` is added** as a native compute tool: `ast`-walked arithmetic over `decimal.Decimal`, no names, no attribute access, no calls outside a fixed function table, bounded exponent. |
| D9 | **One new error code:** `E_UNSUPPORTED_FORMAT`. No other envelope change. |
| D10 | **One new limit key:** `max_document_bytes` (default 33 554 432). `limits_defaults.max_input_bytes` is *not* raised, because that would loosen `read_file`, `read_structured_config` and `read_env_var`. |
| D11 | **Three new validators:** `git-revision`, `repo-relative-path`, `table-identifier`. `calculator` reuses the existing `query-string` validator; PDF page selection is a bounded integer (`max_pages`), not a range string, so no `page-range` validator is introduced. |
| D12 | **The git binary joins `policy.binary_allowlist`.** Child environment stays `child_env` + the per-tool `env` map; `core.fsmonitor`, external diff drivers, textconv and the pager are disabled by fixed argv and environment, not by trust. |
| D13 | **No tool writes, and the v1 read-only proof now covers argv children whose writes we cannot audit** (§12.4). The `bwrap` job becomes load-bearing for the git family rather than optional evidence. |
| D14 | **`think` is not ported.** An echo tool reads no local state and belongs to an agent loop's scaffolding, not to this catalog (see §9). |
| D15 | **The tool's `exec.env` is the whole child environment.** The shipped runner merges no policy-level base environment, so every argv tool repeats `PATH`/`LC_ALL` explicitly; git adds its own variables to the same map (§3.4, §7.1). |
| D16 | **`max_pages` is ignored for non-PDF documents.** The pipeline applies schema defaults before semantic validation, so no parameter can be distinguished as "supplied"; `read_document` reports `pages_total`/`pages_extracted` as `null` for DOCX and Markdown and raises nothing (§4.6). |
| D17 | **`calculator` resolves `Name` through one closed table.** The table holds the constants `pi`/`e` and the fixed function names; `Call.func` is a `Name` looked up in the same table, and every other node type stays unimplemented (§7.5). |
| D18 | **`SUPPORTED_SCHEMA_VERSION` becomes `1.1.0`.** It is the constant the loader logs and the value `tests/test_catalog.py` compares against, so it moves with `SUPPORTED_MINOR` (§2.1). |

---

## 1. Goal and scope

Add four capability families to the catalog — version-control inspection,
SQLite inspection, document text extraction, arithmetic — under the same two
hard requirements as v2:

1. **No modification.** Neither a tool nor the executor writes anything,
   including caches, temp files, `-wal`/`-shm` sidecars, index refreshes and
   logs.
2. **No injection.** No input reaches a shell, no input is reinterpreted as a
   command or flag, and no caller string selects a program.

Three of the four families stress those requirements in ways v1 never did:

* **git** is a child process with its own config-driven extension points. It is
  the first argv tool that can be made to run *another* program from
  repository-controlled configuration. §7.1 closes each such door explicitly.
* **SQLite** is a file format with a file-locking protocol. A naive read-only
  open of a WAL-mode database creates `-shm`/`-wal` files — a write. §7.2
  removes the protocol instead of trusting it.
* **PDF/DOCX** are untrusted binary parsers. v2 R8 refused binary reads
  outright; this plan accepts *three specific* formats in *one* tool with
  explicit caps, and records the reversal as a decision rather than a drift.

`calculator` is the only addition with no I/O at all; it is included for
usefulness and is bounded for cost, not for state.

**Out of scope (unchanged):** any write verb, any network call, any persistent
index, any cache, any root/sudo path.

---

## 2. Catalog document changes

### 2.1 Version and count

| Field | v1 | v1.1 |
| --- | --- | --- |
| `schema_version` | `1.0.0` | `1.1.0` |
| `catalog.py::SUPPORTED_SCHEMA_VERSION` | `"1.0.0"` | `"1.1.0"` |
| `src/read_tools/catalog.py::SUPPORTED_MINOR` | `0` | `1` |
| `catalog.py::EXPECTED_TOOL_COUNT` | `16` | `23` |
| `tools/lint_catalog.py` default `--expected-tools` | `16` | `23` |
| `tests/test_tools_json.py` expected list | 16 names | 23 names |

`SUPPORTED_MINOR` alone is not enough: the loader's warning message and
`tests/test_catalog.py` both read `SUPPORTED_SCHEMA_VERSION`, so the two
constants move together (§18 F1, D18).

Step 1 carries the rest of the fallout, which is larger than a count bump:

| File | What moves |
| --- | --- |
| `tests/test_catalog.py` | the `schema_version == SUPPORTED_SCHEMA_VERSION` assertion; the minor-mismatch test needs a version that still mismatches (`1.2.0`), the patch-silence test one that does not (`1.1.7`) |
| `tests/test_lint_catalog.py` | `EXPECTED_TOOL_COUNT == 23` and the `"expected 16"` message assertion |
| `tests/test_tools_json.py` | the two `"1.0.0"` literals, `EXPECTED_TOOL_NAMES`, `EXPECTED_ARGV_TOOLS`, `EXPECTED_BINARY_ALLOWLIST`, `EXPECTED_LIMIT_DEFAULTS`, `len(native_handlers) == 18`, and the name of `test_only_the_two_argv_tools_are_argv` |
| `tests/fixtures/catalog/*.json` (31 files) | bumped to `1.1.0`, so no fixture load starts emitting the minor-mismatch warning |

`load_catalog(expected_tool_count=…)` keeps its meaning: a host with its own
catalog is unaffected.

### 2.2 New tools at a glance

| Tool | Family | Kind | Handler id | Category |
| --- | --- | --- | --- | --- |
| `git_log` | version control | argv | n/a (`exec.binary: git`) | `vcs` |
| `git_diff` | version control | argv | n/a | `vcs` |
| `git_show` | version control | argv | n/a | `vcs` |
| `sqlite_schema` | database | native | `database.sqlite_schema` | `database` |
| `sqlite_table` | database | native | `database.sqlite_table` | `database` |
| `read_document` | documents | native | `documents.read_document` | `document` |
| `calculator` | compute | native | `compute.calculator` | `compute` |

### 2.3 Policy delta

```json
"binary_allowlist": ["systemctl", "dpkg-query", "rpm", "pacman", "git"]
```

No `allowed_roots` change: a repository inside `~`, `{cwd}` or `/opt` is already
reachable, and a database under `~` likewise. No `denied_paths` change:
`**/.git-credentials` already denies the credential file, and this plan does not
add a path that could reach it. `/dev/**` stays denied, so `GIT_CONFIG_GLOBAL=/dev/null`
in §7.1 is a child-environment value, never a validated path parameter.

### 2.4 Limits delta

`limits_defaults` gains one key:

```json
"max_document_bytes": 33554432
```

`read_document` declares `{"max_document_bytes": 16777216}` (16 MiB), which
*lower* the default, satisfying the v2 rule that a tool may only lower a cap.
The schema's three limit key sets (`limits`, `nativeLimits`, `argvLimits`) and
the linter's closed key list all gain the same name.

---

## 3. Schema, validator and envelope changes

### 3.1 `exec.cwd_slot` (argv only)

```json
"exec": {
  "kind": "argv",
  "binary": "git",
  "argv": ["git", "--no-pager", "--no-optional-locks", "-c", "core.fsmonitor=false",
           "log", "--no-decorate", "--no-color"],
  "cwd_slot": "repo_path",
  "env": { "...": "..." },
  "stdin": "devnull"
}
```

Rules, enforced in four places:

| Layer | Rule |
| --- | --- |
| Schema (`argvExec`) | `cwd_slot` is a string; `additionalProperties: false` is preserved. |
| Loader (`catalog.py`) | `cwd_slot` must name a **required** parameter of the same tool whose `x-validator` is `sandboxed-path`; otherwise `E_INVALID_CATALOG`. |
| Linter | New code `L_CWD_SLOT_INVALID` for the same condition, so a hand-edited document fails before load. |
| Runner | Before spawning, the value is re-validated with `context.policy.validate_path(value)` and additionally must `lstat` to a directory — `E_NOT_A_DIRECTORY` otherwise. `cwd` stays `"/"` for every tool without `cwd_slot`. |

The audit record gains **no** new field. `AuditRecord.paths` already retains the
validated value of every `sandboxed-path` parameter (v2 §7.1 step 9), so
`repo_path` — the parameter the child's working directory was derived from — is
already audited under its own name. v2 R6 is the no-writes rule and says nothing
about paths in the record, so there is nothing to amend; a separate `cwd` field
would only duplicate `paths["repo_path"]` (§14 A8, §18 F10).

**Why a slot and not `-C {repo_path}`:** the v2 `L_SLOT_WITHOUT_TERMINATOR` rule
exists so no caller value is ever parsed as an option. `-C` would have required
an exemption; `cwd_slot` removes the caller value from argv entirely, so the
rule keeps its full force.

### 3.2 New validators (v2 §7.2 extension — normative here)

All three reject control characters, NUL, whitespace and any value whose first
character is `-`, `.` or `~`, so none can be parsed as an option or expanded.

**`git-revision`** — 1…128 characters from `[A-Za-z0-9._~^@/-]`, must match
`^[A-Za-z0-9_]`, and must not contain `..`, `//`, `:`, a trailing `/`, or a
`.lock` suffix. Deliberately excludes `:` so `git show HEAD:/etc/passwd`-style
path syntax cannot be expressed, and `..` so revision *ranges* are not
expressible. Accepts `HEAD`, `HEAD~3`, `HEAD^2`, `@`, branch and tag names, and
hex object names.

**`repo-relative-path`** — 1…4096 characters, must not start with `/`, must not
contain `..` or `.` segments, `\`, control characters, or any of `* ? [ ]`
(pathspec globs are not expressible), and no segment may start with `-`.

**`table-identifier`** — `^[A-Za-z_][A-Za-z0-9_]{0,63}$`. Used for SQLite table
names and order-by column names only; existence is checked separately against
the live schema, and any use is quote-doubled (`"` → `""`).

### 3.3 New error code

| Code | Message (fixed, no interpolation) | Used by |
| --- | --- | --- |
| `E_UNSUPPORTED_FORMAT` | `"Document format is not supported."` | `read_document` (unknown extension, magic mismatch, encrypted PDF, ZIP entry with an unsupported compression method or encryption flag). A `.txt` caller sees the same fixed message; the pointer to `read_file` travels as `details.reason: "use_read_file"`, never inside the message |

`ERROR_MESSAGES` gains the entry in the same commit; `tests/test_envelope.py`
asserts the enum/message mappings stay in sync.

### 3.4 Environment: the tool's `exec.env` is the whole child environment

`policy.child_env` is unchanged (`{"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}`),
but it does **not** flow into an argv child's environment. The shipped
`BoundedCommandRunner` builds `env = {**base_env, **tool.env}` and
`build_command_runner()` passes no `base_env`, so the tool's `exec.env` *is* the
child environment — exactly as `service_status` already repeats `PATH` and
`LC_ALL` instead of inheriting them (D15).

Consequences for this plan:

* every git entry repeats `PATH` and `LC_ALL` in its own `exec.env`, so
  `LC_ALL=C` really is present and `shutil.which` does not fall back to the
  host's `PATH`;
* the full set of git variables is enumerated in §7.1 and is normative;
* no executor change is made, so a future `base_env` merge would be its own
  plan (§18 F3).

---

## 4. Tool specifications

The JSON below is the *shape* to add to `tools/tools.json`; the implementation
step for each tool carries the final document with `$schema`-clean ordering.

### 4.1 `git_log`

| | |
| --- | --- |
| `exec` | `argv`, binary `git`, `cwd_slot: "repo_path"`, `stdin: "devnull"` |
| `limits` | `{"max_output_bytes": 262144, "timeout_seconds": 10}` |
| `returns` | `{repo_path, revision, count, commits: [{sha, author, email, date, subject}], truncated}` |

Parameters: `repo_path` (required, `sandboxed-path`), `revision` (`git-revision`,
default `HEAD`), `count` (`bounded-int`, 1…200, default 25).

Base argv (fixed, no slots):

```text
--no-pager --no-optional-locks -c core.fsmonitor=false
    log --no-decorate --no-color --format=%H%x00%an%x00%ae%x00%aI%x00%s
```

`argv` lists **arguments only**, never `argv[0]`: `exec.binary: "git"` supplies
the program through `Popen(executable=…)`, the same convention `service_status`
uses for `systemctl` (§18 F2).

Runner appends, unconditionally, `--max-count=<count>` (rendered from the
validated integer by our code) and then the validated `revision` as a single
positional element. Both appends are fixed-shape; see §6.

Parsing is on the NUL-separated fixed format. A record whose field count is not
exactly five increments `meta.errors` and is dropped rather than guessed at.

### 4.2 `git_diff`

| | |
| --- | --- |
| `exec` | as `git_log` |
| `returns` | `{repo_path, staged, path, text, bytes, lines, truncated}` |

Parameters: `repo_path` (required), `staged` (boolean, default `false`), `path`
(`repo-relative-path`, optional; absence means whole worktree).

Base argv:

```text
--no-pager --no-optional-locks -c core.fsmonitor=false
    diff --no-ext-diff --no-textconv --no-color --no-renames
```

Runner appends from a closed set: `["--staged"]` when `staged` is true, and
`["--", <validated path>]` when `path` was supplied. `--` precedes the only
caller-derived element in the whole git family.

### 4.3 `git_show`

| | |
| --- | --- |
| `exec` | as `git_log` |
| `returns` | `{repo_path, revision, text, bytes, lines, truncated}` |

Parameters: `repo_path` (required), `revision` (`git-revision`, required).

Base argv:

```text
--no-pager --no-optional-locks -c core.fsmonitor=false
    show --no-ext-diff --no-textconv --no-color --no-notes --no-renames
```

Runner appends the validated revision as a single positional element and
refuses any revision that begins with `-` (already impossible after the
validator; the check is defence in depth).

### 4.4 `sqlite_schema`

| | |
| --- | --- |
| `exec` | native, `database.sqlite_schema` |
| `limits` | `{"max_output_bytes": 262144, "deadline_seconds": 5}` |
| `returns` | `{db_path, tables: [{name, type, columns}], count, truncated, wal, stale}` |

Parameters: `db_path` (required, `sandboxed-path`), `max_tables` (`bounded-int`,
1…500, default 100).

Statement (fixed, no caller text):

```sql
SELECT name, type FROM sqlite_master
 WHERE type IN ('table','view') AND name NOT LIKE 'sqlite\_%' ESCAPE '\'
 ORDER BY name
```

Column counts come from `PRAGMA table_info("…")` per returned table, bounded by
the same `max_tables` budget and the cooperative deadline.

### 4.5 `sqlite_table`

| | |
| --- | --- |
| `exec` | native, `database.sqlite_table` |
| `returns` | `{db_path, table, columns, rows, row_count, cells_skipped, truncated, wal, stale}` |

Parameters: `db_path` (required), `table` (required, `table-identifier`),
`limit` (`bounded-int`, 1…500, default 100), `offset` (`bounded-int`, 0…1000000,
default 0), `order_by` (`table-identifier`, optional), `descending` (boolean,
default `false`).

Statement: `SELECT * FROM "<table>" [ORDER BY "<col>" ASC|DESC] LIMIT ? OFFSET ?`
with the row caps bound as parameters. `order_by` must appear in the table's
`PRAGMA table_info` result, else `E_INVALID_ARGUMENT` (`reason:
unknown_column`) — never silently ignored.

Cell conversion is type-driven and lossless-or-labelled: TEXT → `str`, INTEGER →
`int`, REAL → `float`, NULL → `null`, BLOB → the string `"<blob:N bytes>"`.
Rows are objects keyed by column name.

Per-cell contract: a TEXT value longer than 4096 characters is emitted as its
first 4096 characters and increments `cells_skipped`; `cells_skipped` therefore
counts *truncated cells*, never dropped rows. A row is only omitted by
`limit`/`offset`; `truncated` is `true` when the statement returned more rows
than `limit`, or when `max_output_bytes` cut the payload. The three counters are
independent and are reported independently.

### 4.6 `read_document`

| | |
| --- | --- |
| `exec` | native, `documents.read_document` |
| `limits` | `{"max_document_bytes": 16777216, "deadline_seconds": 5}` |
| `returns` | `{path, format, chars, truncated, pages_total, pages_extracted, frontmatter, text}` |

Parameters: `path` (required, `sandboxed-path`), `max_chars` (`bounded-int`,
1…262144, default 100000), `max_pages` (`bounded-int`, 1…200, default 50).
`max_pages` is **ignored** for DOCX and Markdown rather than refused: the
pipeline applies schema defaults before semantic validation, so no parameter can
be distinguished as "supplied", and a rule that rejected it would reject every
non-PDF call (D16, §18 F4).

Format detection is **magic bytes first, extension second**, and disagreement is
`E_UNSUPPORTED_FORMAT`:

| Extension | Required magic | Extraction |
| --- | --- | --- |
| `.pdf` | `%PDF-` at offset 0 | `pypdf.PdfReader`, per-page `extract_text()` |
| `.docx` | ZIP local header + `[Content_Types].xml` entry | `word/document.xml`, `w:p`/`w:t` walk |
| `.md`, `.markdown` | UTF-8, no NUL in the first 8 KiB | frontmatter + body |
| anything else | — | `E_UNSUPPORTED_FORMAT` |

`pages_total`/`pages_extracted` are `null` for non-PDF formats; `frontmatter` is
`null` for non-Markdown formats (never `{}`).

Truncation has one order and one flag: text is cut first at `max_chars`
(characters, cap 262144) and then at the catalog's `max_output_bytes` default
(262144 UTF-8 bytes), which `read_document` does not raise. `truncated` is `true`
if **either** bound bit, and `chars` always counts the characters actually
returned. Both bounds are the same order of magnitude so neither is dead
(§18 F11).

### 4.7 `calculator`

| | |
| --- | --- |
| `exec` | native, `compute.calculator` |
| `limits` | `{"deadline_seconds": 2}` |
| `returns` | `{expression, value, approximate}` |

Parameters: `expression` (required, `query-string`, 1…256 characters).

Names resolve through exactly one frozen table (D17): the constants `pi` and
`e`, and a fixed 32-name function set whose members include `sqrt`, `log`,
`exp`, `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `log10`, `fabs`, `gamma`,
`lgamma`, `erf`, `erfc` and `round` — the exact 32 are one module-level
constant, and that constant is the whole namespace. `Name` is implemented
**only** as a lookup in that table, which is what makes
`sqrt(2)` (a `Call` whose `func` is a `Name`) and `pi` expressible while
`__import__`, `__class__` and every other identifier stay unreachable. Every
other missing node type (`Attribute`, `Subscript`, `Lambda`, `Compare`,
`BoolOp`, `IfExp`, `JoinedStr`, `NamedExpr`) remains unimplemented, so those
syntaxes are unreachable rather than filtered (§18 F5).

`value` is a **decimal string** (`"1.414213562373095048801688724209698"`), never
a JSON number, so a 34-digit result cannot be silently rounded by a consumer's
float parser. `approximate` is `true` when the result came from a transcendental
function under the decimal context and `false` for exact arithmetic.

---

## 5. Linter and schema delta

| Item | Change |
| --- | --- |
| `tools/toolfile.schema.json` | `argvExec.properties.cwd_slot`; `validatorName` enum += 3; three limit sets += `max_document_bytes`; `limits_defaults` unchanged in shape |
| `tools/lint_catalog.py` | closed limit key set += `max_document_bytes`; new `L_CWD_SLOT_INVALID`; default `--expected-tools 23` |
| `src/read_tools/validate.py` | `VALIDATOR_NAMES` += 3, plus the three validators and their `_reason` vocabulary |
| `src/read_tools/catalog.py` | `SUPPORTED_SCHEMA_VERSION = "1.1.0"`, `SUPPORTED_MINOR = 1`, `EXPECTED_TOOL_COUNT = 23`, `cwd_slot` cross-check in the host-checks stage |
| `src/read_tools/executor.py` | `cwd_slot` resolution and re-validation in `BoundedCommandRunner.run` |
| `src/read_tools/cli.py` | `build_registry()` gains the new `HANDLERS` maps; `CatalogCommandRunner.run` gains the git branch (otherwise every new tool is `E_INTERNAL`, `reason: handler_not_registered`) |
| `src/read_tools/envelope.py` | `E_UNSUPPORTED_FORMAT` + message |
| `src/read_tools/registry.py` | no change (ids are lexical); the *host* wiring in `cli.py` is what changes |

**No change** to `build_argv`, `_slot_values`, the deadline model, the argv
reader, the audit ring buffer or the `--` terminator rule.

---

## 6. Executor: one new seam, no new escape hatch

The git family needs argv variation that a static template cannot express
(optional flag, optional path, integer cap, revision). v2 already solved the
same shape for `service_status` with a tool-specific runner that re-checks its
template before spawning. This plan reuses that seam and makes the invariant
explicit:

```text
BASE = the catalog's exec.argv, byte-identical
RENDERED = BASE + append_set(validated arguments)
```

where `append_set` can only emit:

* fixed string tokens from a module-level constant (`"--staged"`
  `"--max-count="`, `"--"`), and
* one value produced by **our** formatting of a validated argument
  (`str(int)` for a `bounded-int`, the validated string for `git-revision` and
  `repo-relative-path`).

`BASE` is the catalog's `exec.argv`, which lists arguments only: `exec.binary`
supplies `argv[0]` through `Popen(executable=…)`, exactly as `service_status`
does (§18 F2).

Before spawning, the runner asserts `tool.argv == BASE`; a mismatch is
`E_INTERNAL` (`reason: argv_template_mismatch`) and the child never starts. A
renderer that could emit an option token derived from a caller string is not
expressible: no git parameter maps to a slot.

`cwd_slot` is resolved in `BoundedCommandRunner.run` (not in the tool runner) so
every future argv tool inherits the same re-validation:

```python
cwd = "/"
if tool.cwd_slot:
    value = context.arguments.get(tool.cwd_slot)
    cwd = context.policy.validate_path(value)        # re-walk, symlink-free
    if not stat.S_ISDIR(os.lstat(cwd).st_mode):
        raise ExecutionError(ErrorCode.E_NOT_A_DIRECTORY, reason="cwd_not_directory")
```

---

## 7. Per-family design notes

### 7.1 git: closing every config-driven door

Git is safe to *read* with, but a repository can be made to run programs through
configuration. Each door is closed by a fixed argv token or environment value:

| Door | What it does | Closed by |
| --- | --- | --- |
| `pager` / `GIT_PAGER` | differs, may exec `$PAGER` | `--no-pager`, `GIT_PAGER=cat` |
| `diff.external` / `GIT_EXTERNAL_DIFF` | runs an arbitrary program for diffs | `--no-ext-diff`, and `GIT_EXTERNAL_DIFF` is absent from the child env |
| `diff.<driver>.textconv`, `.gitattributes` | runs a converter program | `--no-textconv`, `GIT_ATTR_NOSYSTEM=1` |
| `core.fsmonitor` | runs a hook program on status-like operations | `-c core.fsmonitor=false` |
| global/system config | `include.path` chains, drivers | `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1` |
| credential prompts | reads a terminal or a helper | `GIT_TERMINAL_PROMPT=0` (no terminal exists: `stdin=devnull`) |
| index refresh | writes `.git/index` | `git_status` excluded; `--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0` |
| pager/color variance | non-deterministic output | `--no-color`, `LC_ALL=C`, `TERM=dumb` |

Child environment (exactly — `exec.env` **is** the child environment, §3.4/D15;
there is no policy-level `child_env` merge to rely on):

```text
PATH=/usr/bin:/usr/sbin
LC_ALL=C
GIT_CONFIG_GLOBAL=/dev/null
GIT_CONFIG_NOSYSTEM=1
GIT_ATTR_NOSYSTEM=1
GIT_OPTIONAL_LOCKS=0
GIT_TERMINAL_PROMPT=0
GIT_PAGER=cat
TERM=dumb
```

The list is exhaustive and is repeated verbatim in each git catalog entry: the
child environment is not additive, so a variable omitted here is genuinely
absent from the child (§18 F3).

`HOME` is deliberately absent, so no user configuration is consulted even if
`GIT_CONFIG_GLOBAL` is ignored by an older git. The handler verifies
`lstat(repo_path + "/.git")` exists (directory or worktree file) and returns
`E_NOT_FOUND` (`reason: not_a_repository`) otherwise, which also stops git from
discovering an enclosing repository above the validated path in the common case.
Upward discovery remains possible for a subdirectory in a subdirectory of a
repository; §15 R-G3 records it as a residual risk.

`git_log`/`git_diff`/`git_show` run no hooks, so `core.hooksPath` is not
neutralised: there is nothing to neutralise.

### 7.2 SQLite: remove the locking protocol instead of trusting it

A read-only open of a WAL-mode database can create `-shm` (and, on some paths,
`-wal`) files. That is a write, and v2 R6 forbids it. Therefore:

* the database is opened with URI `mode=ro&immutable=1`, where `immutable=1`
  disables all locking and sidecar handling — no `-shm`, no `-wal`, no journal
  file, no byte-range locks;
* the file is first opened by us with
  `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, `fstat`-checked for
  regularity and `max_document_bytes`, and the 100-byte header is read to verify
  `SQLite format 3\0` — a `.db` that is not a database is `E_PARSE_FAILED`
  (`reason: not_a_database`) before any parser sees it;
* header bytes 18/19 (`1` = rollback journal, `2` = WAL) set the returned `wal`
  flag, and a pre-existing `<db>-wal` **or** `<db>-journal` sets `stale: true`:
  with `immutable=1` the reader ignores unmerged content from either source, so
  a hot rollback journal is exactly as stale as a WAL. Callers get a correct
  answer *about the snapshot*, never a write (§18 F12);
* `sqlite3.Connection.enable_load_extension` is never called (`load_extension()`
  therefore fails), and no statement text is ever built from caller input:
  identifiers are validated, existence-checked, quote-doubled, and the only
  caller-derived scalars are bound parameters.

### 7.3 DOCX and Markdown: caps before parsers

DOCX is a ZIP, so the inflation caps are the control, not the file size:

| Cap | Value | Failure |
| --- | --- | --- |
| entries | 2048 | `E_TOO_MANY_ENTRIES` |
| per-entry uncompressed size | 4 MiB | `E_TOO_LARGE` |
| total uncompressed size | 16 MiB | `E_TOO_LARGE` |
| compression method | `ZIP_STORED`, `ZIP_DEFLATED` | `E_UNSUPPORTED_FORMAT` |
| encryption flag | must be clear | `E_UNSUPPORTED_FORMAT` |
| entry names | no absolute path, no `..` segment | `E_PARSE_FAILED` |

Only `word/document.xml` is parsed (`w:p` → paragraph break, `w:t` → text,
`w:tab` → `\t`, `w:br` → `\n`). Headers, footers, footnotes, comments and
embedded images are out of scope and named as such in the docstring.

Markdown frontmatter uses the dependency-free subset parser: a leading `---`
block of `key: value` and `key: [a, b]` lines only; anything else is body. Values
stay strings; no type coercion, no YAML aliases, no nesting (v2 R10 deferred YAML
and this is not YAML).

### 7.4 PDF: one parser, one format, explicit caps

`pypdf` is pinned and treated as an untrusted-input parser:

* encrypted documents are refused (`is_encrypted`) rather than attempted;
* `max_pages` caps extraction and the deadline is checked **between** pages;
* extracted text is control-character stripped (tab/newline kept) and truncated
  at `max_chars` *and* `max_output_bytes`;
* a parser exception is `E_PARSE_FAILED` (`reason: pdf_extract_failed`) — never a
  traceback, never partial garbage;
* no annotations, no attachments, no images, no OCR, no metadata fields.

### 7.5 calculator: bounded cost, no namespace

Expressions are parsed with `ast.parse(mode="eval")` and walked with an
interpreter that implements only: `Constant` (int/float), `BinOp`
(`+ - * / // % **`), `UnaryOp` (`+ -`), parentheses, `Call` whose `func` is a
`Name`, and `Name` itself — resolved solely through one frozen table holding the
constants `pi`/`e` and the 32 function names (D17). An identifier that is not in
the table is `E_INVALID_ARGUMENT` (`reason: unknown_name`); an attribute,
subscript, lambda, comprehension, comparison, boolean operator, conditional or
f-string is still unimplemented, so those syntaxes remain unreachable rather
than filtered (§18 F5).

The expression is stripped once before parsing (`mode="eval"` treats a leading
space as an `IndentationError`), and any `SyntaxError`/`ValueError` raised by the
parser is `E_INVALID_ARGUMENT` (`reason: invalid_syntax`) — never a traceback
(§18 F14).

Cost is bounded three ways: the 256-character input cap, `Decimal` context
`prec=34`, and an explicit rule that a `**` exponent must be an integer with
`|exponent| <= 1000` (`E_INVALID_ARGUMENT`, `reason: exponent_out_of_range`).
`NaN`, `sNaN` and `Inf` results are refused (`reason: non_finite_result`);
division by zero is a trapped `E_INVALID_ARGUMENT` (`reason: division_by_zero`).

`pi` and `e` are 34-digit `Decimal` constants; trigonometric and logarithmic
results are marked `approximate: true`.

---

## 8. Threat model additions

| ID | Threat | Control |
| --- | --- | --- |
| T-G1 | Caller value parsed as a git option (`--output=…`, `--upload-pack=…`) | No git parameter is a slot; revisions and paths are validated to reject a leading `-`; the only caller element follows `--` |
| T-G2 | Repository configuration executes a program (diff driver, textconv, fsmonitor, pager, include chain) | §7.1's argv tokens + environment; no `HOME`; `GIT_CONFIG_GLOBAL=/dev/null` |
| T-G3 | git discovers and reads an enclosing repository above the validated directory | `.git` presence check at the validated path; residual risk R-G3 |
| T-G4 | `git status` refreshes `.git/index` (a write) | Tool excluded (D3); the index-mtime assertion in §12.4 guards regressions |
| T-G5 | The git child is not path-sandboxed: it can read anything the user can | Pre-existing argv-model risk (README residual 3); `bwrap` job now mandatory for this family |
| T-S1 | SQL text injection | No SQL parameter exists (D6) |
| T-S2 | Identifier injection through a table/column name | `table-identifier` + existence check + quote-doubling + bound parameters |
| T-S3 | A "read-only" SQLite open creates `-wal`/`-shm` | `mode=ro&immutable=1`; §12.4 asserts the directory listing is unchanged |
| T-S4 | The file validated by policy is replaced before sqlite3 opens it | No fd passing exists in the API; residual risk R-S2 |
| T-S5 | Adversarial database triggers pathological schema/values | `max_tables`, `limit`, `max_output_bytes`, deadline between rows |
| T-D1 | ZIP bomb / decompression bomb in DOCX | §7.3 caps; prefetched `ZipInfo.file_size`, not trust |
| T-D2 | PDF parser memory/CPU exhaustion | `max_pages`, `max_document_bytes`, deadline between pages; residual risk R-D2 |
| T-D3 | A non-document disguised by extension | Magic-byte-first detection (§4.6) |
| T-D4 | `.txt`/unknown format routed here to bypass `read_file`'s binary refusal | `E_UNSUPPORTED_FORMAT`; only three formats exist |
| T-C1 | `9**9**9**9` exponent blow-up | Exponent magnitude cap + `Decimal` context |
| T-C2 | Non-finite result shaping a consumer's arithmetic | `non_finite_result` refusal, decimal-string output |
| T-C3 | AST escape to arbitrary code (`__class__`, `__import__`) | `Name` resolves only in the frozen constants/functions table (§7.5); no `Attribute`, `Subscript` or `Lambda` implementation exists |

---

## 9. Source adaptations from OpenJarvis (traceability)

| OpenJarvis source | What we take | What we replace or reject |
| --- | --- | --- |
| `tools/git_tool.py` (`git_status/diff/log`), `rust/…/builtin/git_tools.rs` | Tool set, parameter names, `--`-before-path habit, output truncation | Its `subprocess.run(cwd=user_path)` with an inherited environment; unvalidated `count`; reachable `diff.external`/textconv path; `git_status` (writes the index); `git_commit` (write verb) |
| `tools/db_query.py` (SQLite branch) | `mode=ro` URI idea, row cap, table formatting intent | The `SELECT`-prefix + keyword **regex** as a security boundary (not one); the PostgreSQL `db_url` branch (network); free-form SQL entirely (D6) |
| `tools/knowledge_sql.py` | The demonstration that a read-only schema/aggregate surface is useful | Its `sqlite3` handle to a foreign private schema; its string-literal-stripping keyword regex |
| `tools/pdf_tool.py` | Format scope, page cap, `max_chars`, "sensitive file" pre-check spelling | `pdfplumber` (heavier transitive tree) → `pypdf`; `path.resolve()`; unbounded page loop |
| `tools/storage/ingest.py` (`_read_docx`, detection, inflate caps) | The stdlib DOCX reader, the inflation-cap discipline, binary sniffing | Directory walking and `_SKIP_DIRS` (we already have `find_paths`); its "detect type then guess" ordering → magic-first |
| `connectors/obsidian.py` `_parse_frontmatter` | The dependency-free `key: value` / `[a, b]` subset parser | Its vault/sync machinery and YAML pretensions |
| `tools/calculator.py` | AST-walk discipline and the fixed function table | `float`/`complex` arithmetic (NaN/Inf and silent rounding) → `Decimal`; unguarded `ast.Pow` |
| `tools/think.py`, `templates/builtin/*` | Nothing | Echo tool (no local state read, D14); template loader's `shell` action and stubs that return `str(input)` |
| `security/file_policy.py` | Pattern vocabulary cross-check against our `denied_paths` | Its `resolve()`-based matching and `fnmatch` semantics |
| `tools/file_read.py`, `web_search.py`, `browser*`, `http_request.py`, `shell_exec.py`, `repl.py`, `apply_patch.py`, `file_write.py`, `memory_*`, `skill_manage.py`, `apple_calendar.py`, `agent_tools.py`, `proactive_tools.py` | Nothing | Network, shell, write, admin, macOS-only or state-mutating by construction |

Every adapted module carries a docstring line naming the OpenJarvis source path
and Apache-2.0 provenance; nothing is copied verbatim, and the two reimplemented
parsers (DOCX, frontmatter) are rewritten against the same caps with our own
tests.

---

## 10. Dependencies

| Change | Detail |
| --- | --- |
| Add | `pypdf` pinned to an exact version in `pyproject.toml`, resolved once and committed in `uv.lock` |
| Keep | `jsonschema` and all existing pins unchanged |
| Gate | `scripts/check.sh` changes in exactly one place: a missing `bwrap` becomes a hard failure for the `read_only_proof` stage instead of a skip (§12.4 item 4, acceptance 2). Everything else is unchanged, and `uv sync --frozen` stays offline once `uv.lock` carries `pypdf` and its (small, pure-Python) tree |
| Audit | `scripts/check.sh --network` (pip-audit) now also covers `pypdf` |
| Version record | The resolved version is written into this plan's step 12 line and into README's dependency list |

No other dependency is added: DOCX, Markdown, SQLite, git and `decimal` are
stdlib- or binary-backed.

---

## 11. Implementation steps

Each step is one logical unit: code + tests + `bash scripts/check.sh` green +
one conventional commit (the workflow in `TODO.md`'s header). No step starts
while its predecessor is uncommitted.

| # | Commit message | Logical unit | Key deliverables | Tests |
| --- | --- | --- | --- | --- |
| 1 | `chore: bump catalog schema version to 1.1.0 and expected tool count to 23` | Versioning mechanism | `catalog.py` (`SUPPORTED_SCHEMA_VERSION`, `SUPPORTED_MINOR`, `EXPECTED_TOOL_COUNT`), linter default, README note, and the full fallout list in §2.1 (`test_catalog.py` version tests, `test_lint_catalog.py` count assertions, `test_tools_json.py` expectations, 31 fixture catalogs bumped to `1.1.0`) | loader version policy (major refused, `1.0.x` warns, `1.1.x` silent), linter count, fixture-version silence |
| 2 | `feat: add max_document_bytes catalog limit` | Limit key | schema three limit sets, `limits_defaults`, linter key set, docs in the new plan | linter unknown-key and exceeds-default cases |
| 3 | `feat: add E_UNSUPPORTED_FORMAT error code` | Envelope | `envelope.py` enum + message, README error table | enum/message sync, closed-set test |
| 4 | `feat: add git-revision and repo-relative-path validators` | Validators | `validate.py`, schema `validatorName`, `tests/fixtures/injection/must_reject.json` + `must_be_inert.json` extended (see §12.3) | MUST_REJECT (leading `-`, `..`, `:`, `//`, globs, control chars, 4097-byte path), MUST_BE_INERT (normal refs, paths with dots) |
| 5 | `feat: add table-identifier validator` | Validator | `validate.py`, schema enum, injection matrices | corpus incl. `select`, `"; DROP TABLE x; --`, 64/65 chars, non-ASCII; quoting helper is deferred to step 10 |
| 6 | `feat: add exec.cwd_slot for argv tools` | Executor seam | schema, loader cross-check, `L_CWD_SLOT_INVALID`, runner resolution + directory check; **no** audit change (`paths` already covers it) | slot naming a non-`sandboxed-path` param refused; declaring both `cwd` and `cwd_slot` refused; non-directory → `E_NOT_A_DIRECTORY`; symlinked dir refused; `cwd_slot` absent → `cwd="/"`; audit `paths` unchanged |
| 7 | `feat: add git_log tool` | Tool | `src/read_tools/argv/git.py` (base-template checker + append renderer), `cli.py` wiring (`CatalogCommandRunner` git branch + registry), catalog entry with the full §7.1 `exec.env`, `binary_allowlist` += `git` | exact rendered argv (no `argv[0]`); child env is exactly §7.1; generated repo fixture; NUL-format parsing; truncation; `count` bounds 0/201; invalid revision; `.git`-missing |
| 8 | `feat: add git_diff tool` | Tool | renderer append sets, catalog entry | staged/unstaged/path matrix, byte-identical argv, `path` after `--`, repo-relative path rejection, index-mtime unchanged |
| 9 | `feat: add git_show tool` | Tool | catalog entry | revision forms (`HEAD`, `HEAD~2`, sha, tag), option-shaped revision refused, missing object → `E_UPSTREAM_FAILED` |
| 10 | `feat: add sqlite_schema tool` | Tool | `native/db.py` (header verify, immutable URI, identifier quoting helper), `cli.py` handler map, catalog entry | real DB, non-DB `.db`, WAL DB (`wal:true`, `stale`), hot `-journal` DB (`stale:true`), 500-table cap, directory listing unchanged |
| 11 | `feat: add sqlite_table tool` | Tool | catalog entry, `cli.py` handler map | identifier injection refused, unknown column, `order_by` accepted + `descending`, BLOB → `"<blob:N bytes>"`, NULL, per-cell 4096 cap (`cells_skipped`), 500-row cap, `limit`+`offset` combined, deadline partials |
| 12 | `chore: pin pypdf dependency` | Dependency | `pyproject.toml` (`pypdf==<resolved>`), `uv.lock`, README dependency list | `uv sync --frozen` offline; import smoke test |
| 13 | `feat: add read_document for docx and markdown` | Tool | `native/documents.py`, frontmatter parser, zip caps, `cli.py` handler map, catalog entry | in-fixture DOCX, zip bomb, encrypted flag, `..` entry name, frontmatter happy/edge, `.txt` → `E_UNSUPPORTED_FORMAT`, magic mismatch, `max_chars` boundary, `truncated` by chars *and* by bytes |
| 14 | `feat: add read_document pdf support` | Tool | pypdf path, page cap, deadline checks, `pages_*` fields | minimal valid PDF, encrypted PDF, truncated PDF, `%PDF-` on an ELF, 200-page cap, `max_pages` ignored for non-PDF (`pages_*` stay `null`) |
| 15 | `feat: add calculator tool` | Tool | `native/compute.py`, `Decimal` context, one frozen name table (constants + functions), `cli.py` handler map, catalog entry | property-based round-trip on integer arithmetic; `Decimal` precision; `pi`/`e` and `sqrt(2)`; `unknown_name`; leading whitespace and `invalid_syntax`; `9**9**9**9`, `0**-1`, `1/0`, `sqrt(-1)`, `nan`; AST-escape corpus; 256-char cap |
| 16 | `test: extend read-only proof and integration suite to 23 tools` | Verification | `tests/test_no_write.py` (metadata + audit hook + `bwrap`, representative calls parameterised with the generated repo/db paths), `tests/test_integration.py`, poisoned-catalog cases | §12.4 list; poisoned `cwd_slot`, un-allowlisted git, injected identifier, injected revision |
| 17 | `docs: document v1.1 tools, validators and residual risks` | Docs | README (23-tool table, three new validators, dependency, residual risks), module/handler docstrings, OpenJarvis provenance lines | docstring presence test; README tool-count assertion |

Ordering rationale: versioning (1–3) first so every later step's fixtures are
already `1.1.0`; validators (4–5) before their first use; the executor seam (6)
before any git tool; the dependency (12) before the PDF step (14) so no commit
has an unresolvable import.

---

## 12. Testing strategy

### 12.1 Fixtures

| Fixture | How it is produced | Why |
| --- | --- | --- |
| `tests/fixtures/git/repo/` | generated in `tmp_path` by a fixture that runs `git init/add/commit` with `HOME=tmp_path`, `GIT_CONFIG_NOSYSTEM=1`, and an explicit identity (`-c user.name=read-tools -c user.email=read-tools@example.invalid`, or `GIT_AUTHOR_*`/`GIT_COMMITTER_*` — `HOME` alone supplies none, so `git commit` would refuse); skipped when `git` is absent | argv tools must be exercised against a real repository; a checked-in `.git` would be binary fixture noise |
| `tests/fixtures/sqlite/` | generated in `tmp_path` with `sqlite3`: rollback-journal DB, WAL DB, **hot-journal DB** (journal left in place), weird-identifier DB, BLOB/NULL DB, 10 000-row DB | identity/type/cap coverage without shipping binaries |
| `tests/fixtures/documents/` | hand-written minimal PDF (one page, `BT/Tj`), DOCX built with `zipfile`, `.pdf` whose content is ELF magic, PDF with `/Encrypt`, DOCX with a 100 MB declared entry | parser caps must be exercised by *hostile* fixtures |
| `tests/fixtures/sandbox/` | existing v1 tree, extended with a symlinked repo dir and a symlinked `.db` | proves `cwd_slot` and `db_path` inherit the v1 path policy |

### 12.2 Per-tool matrices

Each new tool gets a direct handler test, a catalog-level dispatch test under
`READ_TOOLS_STRICT_RETURNS=1` (so `returns` is enforced), and a
`None-One-Many` pass over its collection-valued fields. The git family adds an
**exact argv** assertion per rendered variant; the SQLite family adds an
**exact statement** assertion via an injectable connection factory.

### 12.3 Injection corpora

The corpus is the existing JSON matrix, not a new file format:
`tests/fixtures/injection/must_reject.json` and `must_be_inert.json` each hold a
`validator_classes` list plus payloads carrying `reject_in`/`accept_in`. The
plan extends both matrices in place (§18 F8):

* `validator_classes` grows from five string validators to eight —
  `git-revision`, `repo-relative-path` and `table-identifier` join
  `sandboxed-path`, `glob-pattern`, `systemd-unit-name`, `env-name` and
  `query-string`, and every existing payload's two lists are extended over the
  new classes (a payload is inert for the three new classes unless a test names
  it otherwise);
* `must_reject.json` gains the git payloads — `--output=/tmp/x`,
  `-c core.pager=touch /tmp/x`, `HEAD:../../etc/passwd`, `HEAD\n--all`,
  `refs/heads/$(id)`, `a..b`, `--upload-pack=touch`;
* `must_reject.json` gains the SQL payloads — `x"; DROP TABLE t; --`,
  `t" OR 1=1 --`, `sqlite_master`, `main.t`, `t; SELECT 1`, `"/**/` variants;
* `must_be_inert.json` gains the positive counterparts (`HEAD`, `HEAD~2`, a
  hex sha, `src/main.py`, `t`, `order_total`) so each new validator has an
  accepted case in the same matrix.

Every entry must be either **rejected by a validator** or **inert** (rendered as
data — a positional argument after `--`, a quoted identifier, or a bound
parameter). The test names which, per entry, as v1 does.

### 12.4 Read-only proof (extension)

The v1 harness (`tests/test_no_write.py` + `tests/no_write_probe.py`) is
extended, not replaced:

1. **Metadata snapshot** now includes a generated git repository and a WAL-mode
   SQLite database. Both are generated under `tmp_path`, which is **not** in
   `allowed_roots`, so the proof builds its executor against
   `Policy(allowed_roots=(str(tmp_path),))` (the pattern `tests/test_executor.py`
   already uses) and passes the generated paths into `representative_calls()`.
   After dispatching all 23 tools, the assertion is that no entry appeared or
   changed **and specifically** that `.git/index`'s `mtime_ns` is unchanged and
   no `-wal`/`-shm`/`-journal` file exists (§18 F9).
2. **Audit hook** dispatches the 23 tools; the report must be empty. A new
   falsifiability case proves the hook still sees a deliberate write.
3. **Forbidden APIs** scans are extended to: no `os.system`, no
   `enable_load_extension`, no `zipfile.extract*`, no `PdfWriter`, no
   `os.chdir`. The conditional rule "no `sqlite3.connect` unless the same module
   contains the literal `"mode=ro"`" is a new check shape (a per-module marker
   test), not another entry in the existing substring list, and it is implemented
   and tested as such (§18 F16).
4. **`bwrap` job becomes mandatory for the git family.** A child process's
   writes are invisible to a Python audit hook (v1 residual 3); since git is now
   the largest child surface in the catalog, `scripts/check.sh` treats a missing
   `bwrap` as a hard failure for the `read_only_proof` stage rather than a loud
   skip. Closing the run under `--ro-bind / /` is the only end-to-end proof that
   `git log|diff|show` write nothing.
5. **Determinism** (`f(x) == f(f(x))`) now covers all 23 tools; the git family
   is asserted stable across two calls with the same repository state, the
   SQLite family across two calls with `immutable=1`.

### 12.5 Idempotency caveat

`read_document` and `sqlite_*` read files that a *third party* may change
between calls; the determinism test therefore compares two calls inside one
test body with no writer running, and documents that it does not assert
stability across an external mutation.

---

## 13. Acceptance criteria

1. `tools/tools.json` validates against `tools/toolfile.schema.json` **and**
   passes `tools/lint_catalog.py` with zero violations, and contains exactly the
   23 tools of v1 + §4, all `read_only: true`.
2. `bash scripts/check.sh` passes from a clean checkout with no network:
   `ruff`, `ruff format --check`, `pyright`, `pytest` (coverage gate still 95),
   the catalog linter, and the mandatory `bwrap` read-only proof.
3. `schema_version` is `1.1.0`, `SUPPORTED_SCHEMA_VERSION` is `"1.1.0"`,
   `SUPPORTED_MINOR` is `1`, and a `1.0.0` catalog still loads with the
   documented warning while a `1.1.x` catalog loads silently (regression tests,
   §18 F1).
4. No `shell=True`, `os.system`, `os.popen`, `capture_output=`, `eval(`,
   `os.path.realpath(`, `shutil.rmtree`, `os.chdir`, `enable_load_extension`,
   `zipfile.extract`, or `PdfWriter` appears in `src/` — the same seven v1
   fragments plus the four new ones.
5. Every git variant renders an argv list that is byte-identical to
   `base + closed_append_set`; every git parameter is provably absent from argv.
6. No git tool changes `.git/index`; no SQLite tool creates `-wal`, `-shm` or
   `-journal`; no tool writes anywhere.
7. Every new tool's output validates against its declared `returns` under strict
   mode, including the `null` cases (`pages_total`, `frontmatter`).
8. Every new validator has a MUST_REJECT/MUST_BE_INERT corpus entry for every
   syntax it is supposed to exclude, and a positive case for every syntax it
   accepts.
9. `calculator` never returns a JSON number, a `NaN`, an `Inf`, or a
   caller-influenced code path; `9**9**9**9` is refused, not computed.
10. Every new module and handler has a docstring naming the plan section and,
    where adapted, the OpenJarvis source path.
11. README documents 23 tools, the three new validators, the new error code, the
    `cwd_slot` mechanism, the `pypdf` dependency and the new residual risks.

---

## 14. Assumptions and resolved decisions

| # | Resolution |
| --- | --- |
| A1 | Adding tools is a versioned catalog change (README "Adding a tool safely"); this plan is that version. |
| A2 | Free-form SQL is *not* needed for the stated goal; fixed schema/table operations cover "what is in this database?" without a SQL parser, an authorizer, or a keyword denylist (D6). |
| A3 | `git status` is excluded rather than exempted, following v2 R5's "dropped, not exempted" precedent (D3). |
| A4 | A tool may take its child cwd from a validated parameter (D4); the value is re-validated in the runner so a tool runner bug cannot widen it. |
| A5 | git's own child process is outside our path sandbox; §15 R-G3/R-G5 record this instead of claiming otherwise. |
| A6 | `pypdf` is acceptable where `pdfplumber` was not: pure Python, one small transitive tree, and a text-extraction-only usage of its API. |
| A7 | `immutable=1` trades snapshot freshness for the no-write guarantee. A caller who needs a fresh WAL snapshot must run the writer's own tooling; we report `stale` rather than guess. |
| A8 | No audit-record change is needed. `paths` already carries every validated `sandboxed-path` value, and the child `cwd` is derived from `repo_path`, so it is audited once under its own name. The earlier "no path in the record" phrasing was wrong — v2 R6 is the no-writes rule (§18 F10). |
| A9 | `calculator` belongs in this catalog because a read-only inspection agent needs exact arithmetic on numbers it already read; it is bounded for cost only. |

---

## 15. Residual risks (to be added to README)

| ID | Risk |
| --- | --- |
| R-G1 | **The git child is not path-sandboxed.** It can read any file the invoking user can read, including files outside `allowed_roots`. Our controls bound which *program* runs, not which files it opens. |
| R-G2 | **Repo-local configuration is still parsed.** `include.path` chains and unknown future config knobs could acquire side effects; we disable the known execution doors (§7.1) and no `HOME`, but this is a denylist, not a sandbox. |
| R-G3 | **Upward repository discovery.** If `repo_path` is a subdirectory of a checkout, git finds the enclosing `.git` even though that directory was not validated. Mitigated by the `.git` presence check at `repo_path` for the common case; not eliminated. |
| R-G4 | **`GIT_CONFIG_GLOBAL` needs git >= 2.32.** An older git ignores the variable and falls back to the resolved home directory's `.gitconfig`. `HOME` is absent from the child env, so that resolution goes through the OS passwd entry. We do not probe the git version (that would be a second child process); the fallback is bounded by `GIT_CONFIG_NOSYSTEM=1` plus the §7.1 argv tokens. |
| R-S1 | **Stale reads.** `immutable=1` ignores unmerged WAL content; `stale: true` reports it but a caller that ignores the flag can act on an outdated snapshot. |
| R-S2 | **Validation/open race (TOCTOU).** The path validated by policy and the path sqlite3 opens are separate operations; a concurrent writer with directory permissions could substitute the file. No fd-passing API exists. |
| R-S3 | **`sqlite_master` is hidden, not protected.** Names beginning `sqlite_` are filtered from the listing; a table with such a name is still physically present in the file, which is a property of the format, not a leak we can prevent. |
| R-D1 | **PDF parsing is a large attack surface.** `pypdf` exceptions are contained (`E_PARSE_FAILED`), but a parser bug is a parser bug; it runs in the caller's process with the caller's privileges. |
| R-D2 | **The deadline cannot interrupt a single page.** As with v1's blocking-syscall note, the cooperative deadline is checked between pages; one pathological page can overrun it. |
| R-D3 | **DOCX text is partial by design.** Headers, footers, footnotes, comments, tracked changes and images are not extracted; a caller that needs them sees only `word/document.xml` body text. |
| R-D4 | **Markdown frontmatter is a subset.** Nested YAML, multi-line values, anchors and type coercion are unsupported; a document using them yields a string-valued subset or `null`. |
| R-C1 | **`calculator` cost is bounded, not constant.** `Decimal` with `prec=34` and an exponent magnitude cap of 1000 bounds work, but a chain of near-limit exponentiations is measurably slow. |
| R-C2 | **`calculator` is not a CAS.** It performs 34-digit decimal arithmetic; it does not simplify, factor, or solve. Exactness claims are limited to `+ - * / // %` over representable rationals. |
| R-N1 | **No behavioural portability (unchanged).** A non-Python host must reimplement the three new validators and the git append rules from §3.2 and §6. |

---

## 16. Non-goals and deferred items

| Deferred | Reason | What would restore it |
| --- | --- | --- |
| Free-form SQL / expression queries | Needs an authorizer-based boundary and a parser decision; D6 chose fixed operations | A `sqlite_query` plan with `set_authorizer` + `mode=ro` + corpus |
| `git_status` | Writes the index; suppressing it depends on two switches agreeing | A plan that proves index immutability under `--no-optional-locks` |
| `git_blame`, `git_reflog`, `git_remote` | Larger argv surface, revision/range grammars, no demonstrated need | A follow-up catalog version |
| PDF page ranges, annotations, images, OCR, metadata | Parser surface for little inspection value | A dedicated document plan |
| YAML, TOML 1.1, `.env` formats | v2 R10 still stands | A YAML-subset spec (the frontmatter parser is a candidate seed) |
| Network-backed document fetchers, `weather`, `web_search` | Out of scope by requirement | Never, in this catalog |
| Landlock/`openat2`, hardlink-proof denylisting | v2 §17 unchanged; still the right home for the git/sqlite TOCTOU risks | The deferred sandbox plan |

---

## 17. Review traceability

| Review finding | Resolution in v1.1 |
| --- | --- |
| "The SQL tool's read-only filter is a regex, not a boundary" | Removed free-form SQL entirely (D6, §7.2) |
| "`git_diff` can execute repository-configured programs" | §7.1 closes pager, ext-diff, textconv, fsmonitor, global config, prompts |
| "`git status` writes the index" | Excluded (D3, T-G4), with an mtime assertion to keep it excluded |
| "`git log -{count}` takes an unvalidated value from openjarvis" | `bounded-int` + rendering by our code (§6) |
| "A read-only SQLite open can create `-shm`" | `immutable=1` (D6, §7.2, T-S3) with a directory-listing assertion |
| "DOCX is a zip, so size limits are meaningless" | Inflation caps on entries and total (§7.3, T-D1) |
| "`.pdf` is a binary read, which v1 refused" | Accepted for exactly three formats, magic-first, with §15 R-D1 recording the reversal |
| "`calculator` can be made to hang" | Exponent cap + decimal context (§7.5, T-C1) |
| "`cwd_slot` widens what a tool runner can do" | Re-validation in the generic runner, not the tool runner (§3.1, §6) |

---

## 18. Review findings folded into v3.1

Findings F1–F18 were raised in a critical review of v3 against the v2 plan and
the shipped code, and are resolved above. F19–F23 are recorded here as
deliberate polish, not blockers.

| ID | Finding | Resolution |
| --- | --- | --- |
| F1 | Step 1 left `SUPPORTED_SCHEMA_VERSION`, two version-policy tests, two linter-count assertions, five `test_tools_json.py` expectations and 31 fixture catalogs red | §2.1 now lists the full fallout and step 1 owns it (D18) |
| F2 | The git base argv included `"git"`, which is `argv[0]` and supplied by `exec.binary` | §4.1–4.3, §6: `argv` lists arguments only |
| F3 | "git vars ride on top of `child_env`" is false: the runner merges no base env | §3.4 rewritten, §7.1 env list is now exhaustive and includes `PATH`/`LC_ALL` (D15) |
| F4 | `max_pages` "supplied" cannot be distinguished after default resolution | Rule dropped; the parameter is ignored for non-PDF (D16, §4.6) |
| F5 | "no `Name` implementation" contradicted `pi`/`e` and the function table | One frozen lookup table implements `Name` (D17, §7.5) |
| F6 | The four new native handlers and the git runner were never wired | `cli.py` added to §5 and steps 7/10/11/13/15, with a registry-parity test |
| F7 | §10 said `scripts/check.sh` is unchanged while §12.4 makes `bwrap` mandatory | §10 states the single change |
| F8 | `git.txt`/`sql.txt` do not match the existing injection corpus format | §12.3 extends the JSON matrices to eight validator classes |
| F9 | `tmp_path` fixtures sit outside `allowed_roots`, and the snapshot story assumed they did not | §12.1 and §12.4 spell out the temp-rooted `Policy` and path injection |
| F10 | The audit `cwd` field duplicated `paths["repo_path"]`, and "v2 R6: no path in the record" is not R6 | Field dropped, citation corrected (§3.1, §14 A8) |
| F11 | `max_chars` upper bound (1 000 000) was dead against the 256 KiB output cap, and truncation precedence was unstated | `max_chars` max is 262144; §4.6 states cut order and `truncated` semantics |
| F12 | `immutable=1` also ignores a hot rollback journal, but only `-wal` set `stale` | §7.2 and step 10 report `<db>-journal` too |
| F13 | Fixed `E_UNSUPPORTED_FORMAT` message cannot "point at `read_file`" | §3.3 moves the hint to `details.reason: "use_read_file"` |
| F14 | `ast.parse(mode="eval")` rejects leading whitespace; no reason tag for syntax errors | §7.5 strips once and maps parser errors to `invalid_syntax` |
| F15 | Per-cell cap, `cells_skipped` semantics and `git_diff.path` null case were unspecified | §4.5 and §4.2 state them; §4.6 states the truncation contract |
| F16 | No `count` boundary, no `order_by`/`descending`, no `max_chars` boundary, no `cwd`+`cwd_slot` case, no stated coverage policy for parser branches | Steps 6/7/11/13 extended; §12.4 item 3 calls out the new check shape; the 95 % gate is kept and hostile branches are covered by fixtures, not exclusions |
| F17 | The git fixture could not commit: `HOME=tmp_path` supplies no `user.name`/`user.email` | §12.1 adds an explicit identity |
| F18 | No rule for a tool declaring both `cwd` and `cwd_slot` | Step 6 adds the mutual-exclusion rule and test |
| F19 | `max_document_bytes` is reused for SQLite `.db` files, so the key name lies | Deferred polish: keep the name in v1.1 (it is the document/file byte cap); a `max_file_bytes` alias is a v1.2 schema decision |
| F20 | The `.git` presence check refuses bare repositories | Deferred polish: add to README's residual risks as a known limitation; a bare-repo mode needs its own decision |
| F21 | "Keep all existing pins unchanged" — `pyproject.toml` has no exact pins; `pypdf==<exact>` introduces a new convention | Deferred polish: the lockfile is the reproducibility guarantee; the exact pin is accepted for one new parser dependency and noted in README |
| F22 | §5 said `limits_defaults` is "unchanged in shape" while §2.4 adds a key | Deferred polish: `limits_defaults` `$ref`s `#/$defs/limits`, so it inherits the key with no separate edit |
| F23 | Step 5 created a `native/db.py` stub that step 10 creates again; step 12 carries a `<resolved>` placeholder | Steps 5/10 disambiguated (step 10 owns the module); the placeholder is resolved in step 12's commit |
