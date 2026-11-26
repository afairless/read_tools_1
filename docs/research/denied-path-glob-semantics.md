# Denied-path glob semantics

**Status:** normative, version 1 — written **before** `policy.py` (plan §9 Step 1,
TODO row 2). Changes to this document require updating the decision table in the
same commit and re-running the path-policy tests.
**Applies to:** `policy.denied_paths` matching (plan §5.3, §7.2 `sandboxed-path`,
§15) and the segment matcher reused by `find_paths` / `search_text` (plan §6).
**Plan source:** `docs/research/read-only-tool-catalog-plan.md` (v2, reviewed
2025-11-25). Where this document and plan §15 differ in detail, this document is
normative for the matcher; plan §15 is its summary.

Normative keywords: **MUST**, **MUST NOT**, **SHOULD**. A "match" means the
deny pattern matches the path string and the path is therefore refused with
`E_PATH_REFUSED` (plan R12). Matching is a pure lexical operation: it performs
no filesystem access, no resolution, and no subprocess call.

---

## 1. Scope

This document specifies, for the deny list only:

1. the pattern language (`*`, `**`, `?`, character classes) and its validation;
2. anchoring and the two path strings that are matched;
3. the matching algorithm and its cost bound;
4. explicit non-goals, including common glob libraries that MUST NOT be used;
5. a 20-row decision table that is copied verbatim into
   `tests/test_policy.py` in the path-policy step (TODO row 6).

Out of scope (owned by other steps):

- `allowed_roots` containment, the component-wise `lstat` walk, and the
  symlink policy (TODO row 6, plan §7.2);
- `denied_env_patterns` (env names, not paths; TODO row 19);
- `find_paths`/`search_text` parameter semantics — their `name_pattern` matches
  one basename and their `path_pattern` is matched relative to `root`
  (TODO row 15). They reuse the segment matcher defined here, but not the
  absolute-path anchoring rules.

---

## 2. Terms and character model

| Term | Definition |
| --- | --- |
| **Path** | An absolute POSIX path expressed as a Python `str`. Filesystem-derived entries come from `os.fsdecode`, where a non-UTF-8 byte becomes one surrogate code point (`surrogateescape`). |
| **Segment** | One `/`-delimited component of a path or pattern. |
| **Pattern** | One entry of `policy.denied_paths`, matched as written; patterns are never resolved, expanded, or normalized (except that a leading `/` is optional, §4). |
| **Deny list** | The ordered list `policy.denied_paths`; semantically an unordered union. |
| **Match** | The pattern accepts the whole path string. Any match denies the path. |
| **`S_raw`** | The requested path reconstructed without normalization: `expanduser(path)`; if relative, joined to the resolved `{cwd}`; absolute input used as written. Captured **before** `normpath`. |
| **`S_norm`** | `os.path.normpath(S_raw)`. |

Character model:

- Matching is on Python `str` **code points**, not bytes. A valid multi-byte
  UTF-8 character is one unit for `?` and for a character class. A surrogate
  produced by `fsdecode` is also one unit.
- Patterns are ASCII-only (§3.2), so classes and ranges can only mention ASCII.
  Paths may contain arbitrary Unicode.
- Comparison is exact code-point equality. No case folding, no Unicode
  normalization, no locale collation, no `os.path.normcase`. `É` and `é` are
  different characters; an NFD path does not match an NFC pattern.

---

## 3. Pattern language

### 3.1 Grammar

```text
pattern    := "/"? segment ( "/" segment )*
segment    := token+
token      := "*" | "?" | class | literal
class      := "[" ( "!" )? member+ "]"
member     := class-char | class-char "-" class-char
class-char := any character permitted by §3.2 except "/", "]", "-", "!"
literal    := any character permitted by §3.2 except "*", "?", "[", "/", "!"
```

- `/` is the segment separator and MUST be matched by a `/` in the path.
- `]` outside a class is a literal `]`.
- `-` outside a class is a literal `-`.
- `[` always opens a class; it cannot appear as a literal token. Inside a class
  `[` is an ordinary member.
- `!` is only a class-negation marker (first character after `[`); it has no
  literal spelling.
- There is no escape mechanism (§6). Literal `*`, `?`, and `[` are written as
  one-member classes (`[*]`, `[?]`, `[[]`); `]` and `-` are literal outside a
  class; `!` has no literal spelling at all.
- `**` is **not a token**. It is recognized only when an entire segment is
  exactly the two characters `**` (§5.1). In every other position each `*` is an
  ordinary single-segment wildcard, so `***`, `**foo`, and `a**b` behave as
  `*`, `*foo`, and `a*b` respectively.

### 3.2 Validation (performed at catalog load, not at match time)

A pattern is valid iff all of the following hold:

1. It is non-empty and at most **256 characters**.
2. Every character is in the ASCII allowlist
   `A-Z a-z 0-9 . _ * / ? [ ] - ,` plus `!` in class-negation position only.
   Anything else — whitespace, NUL, newline, other control characters, `;`, `$`,
   backtick, `|`, `&`, `>`, `<`, `(`, `)`, `\`, `{`, `}`, `~`, `^`, `:`, `=`,
   non-ASCII — is invalid.
3. It does not start with `-`.
4. No segment is `..`. A segment `.` is allowed and is matched literally; the
   pattern is never normalized.
5. There is no empty segment other than the optional leading empty segment
   produced by a leading `/`. Therefore a trailing `/`, `//`, or a leading `//`
   is invalid. The grammar requires at least one segment, so the pattern `/`
   (zero segments) is invalid too.
6. Every `[` that is not itself inside a class opens a well-formed class: it is
   closed by the next `]`; it has at least one member; it contains no `/`; and
   scanning left to right, each member is either one class character or a range
   `x-y` with `x` and `y` class characters and `x ≤ y` by code point. A `[`
   inside a class is a literal member and does not nest. A `-` that is not the
   middle of a valid range makes the class invalid, so `[-a]`, `[a-]`,
   `[a-b-c]`, and `[z-a]` are all invalid. `!` is a negation marker only as the
   first character after `[`; `[!]`, `[]`, and `[!]]` are invalid.

**`!` resolution.** Plan §15 lists `[!abc]` as supported, but the §7.2
`glob-pattern` allowlist omits `!`. This document resolves the inconsistency:
`!` is permitted **only** as the first character of a class (negation), and
rejected everywhere else. The `glob-pattern` validator (TODO row 7) MUST accept
exactly that form so deny patterns and tool glob parameters share one language.

**Failure handling.** An invalid deny pattern causes the catalog loader to
refuse the whole document with `E_INVALID_CATALOG` (TODO row 8); it MUST NOT be
skipped, warned about, or treated as never-matching. As defence in depth, a
matcher handed an invalid pattern MUST fail closed (treat it as matching) and
record an internal error; this path is unreachable through the loader.

---

## 4. Anchoring

- All deny matching is against **absolute** paths. The path validator refuses
  relative paths before matching; a pattern is never applied to a bare basename.
- Matching is **always anchored at the filesystem root**. A leading `/` is
  optional and has no effect on the verdict; it is stripped before matching.
- There is **no unanchored mode and no implicit `**/` prefix**. A pattern that
  does not begin with `**` matches only at the root. For example `etc/shadow`
  matches `/etc/shadow` (the segments line up from the root) but not
  `/home/alice/etc/shadow`.
- To match at any depth, start the pattern with a `**` segment:
  `**/.ssh/**`. This is exactly how the catalog's deny list is written.

---

## 5. Matching semantics

### 5.1 `**` — zero or more whole segments

A segment that is exactly `**` matches **zero or more consecutive whole path
segments**, including none. It never matches part of a segment.

Consequences, all normative:

- `/proc/**/environ` matches `/proc/environ` (zero segments), `/proc/1/environ`,
  and `/proc/1/task/2/environ`.
- `/proc/**/environ` does **not** match `/proc/1/myenviron` (`**` consumes whole
  segments; `myenviron` is one segment that is not `environ`).
- A trailing `**` also matches zero segments: `/dev/**` matches `/dev` itself
  and every descendant. `**/.ssh/**` therefore denies the `.ssh` directory
  itself as well as its contents.
- A leading `**` gives "at any depth" behaviour; it consumes the root-relative
  prefix segments.
- Two adjacent `**` segments are redundant but valid.

### 5.2 Other tokens

| Token | Matches | Examples / limits |
| --- | --- | --- |
| `*` | zero or more characters **within one segment** | `/etc/shadow*` matches `/etc/shadow` and `/etc/shadow-`; never `/etc/shadow/x` |
| `?` | exactly one character within one segment | `/etc/passw?` matches `/etc/passwd`; not `/etc/passw` or `/etc/passwdd` |
| `[abc]` | exactly one character in the set | `**/id_[re]*` matches `id_rsa` and `id_ed25519` |
| `[a-z]` | exactly one character in the inclusive code-point range | `**/id_r[s-z]a` matches `id_rsa` |
| `[!abc]` | exactly one character **not** in the set | `**/file[!0-9].log` matches `filex.log`, not `file7.log` |
| literal | that exact code point; case-sensitive | `.` and `-` are literal outside a class |
| `/` | a segment boundary (structural) | never consumed by `*`, `?`, or a class |

Additional rules:

- Wildcards and classes have no hidden-file exception: `*` matches a leading
  dot (`**/*env` matches `/srv/app/.env`), and a class matches `.` whenever its
  set contains it. `**/*` matches `/srv/app/.git-credentials`.
- A class never matches `/`; matching is segment-scoped, so this is structural.
  For the same reason a `/` inside a class is invalid (§3.2).
- `*` may match the empty run (e.g. `shadow*` matches `shadow`); `?` always
  consumes exactly one character.
- A path of `/` tokenizes to zero segments; `/**` matches it.

### 5.3 Tokenization and the two matched strings

`S_raw` and `S_norm` are both tokenized and both matched. A match on **either**
string denies the path (plan §5.3). Neither string is ever a `realpath`, and no
symlink is followed to produce either one.

Tokenization of a pattern or path string:

1. Remove exactly one leading `/` if present. (Paths always have one; a pattern
   may omit it.)
2. Split on `/`.
3. Discard empty segments. This makes redundant and trailing slashes
   invisible, so `/etc/shadow//` and `/etc/shadow/` cannot evade
   `/etc/shadow*`. Valid patterns never contain empty segments (§3.2), so this
   step is vacuous for patterns and only affects paths.
4. Keep `.` segments as literal segments. `..` segments never reach the matcher
   (the path validator rejects them; patterns containing them are invalid at
   load).

Because step 3 collapses slashes in both strings, the only way the tokenized
`S_raw` and `S_norm` can differ for a validator-accepted path is a `.` segment.
That is why both are checked: a pattern anchored with literals can match
`S_norm` while failing `S_raw` (table row 15). A leading `//` is outside this document:
tokenization discards its empty segment, so `//etc` matches like `/etc`;
whether the path validator admits such a path belongs to path validation
(plan §7.2), not to the glob matcher.

The path validator MUST capture `S_raw` before calling `normpath`. Plan §7.2's
`abspath` step normalizes; if the raw string is discarded there, the two-string
check collapses to a single string and rows 15–16 stop being meaningful.

### 5.4 Algorithm (normative shape)

Let `p[0..m-1]` be the pattern segments and `s[0..n-1]` the path segments.
Compute the boolean table `M[i][j]` — "the first `i` path segments are matched
by the first `j` pattern segments":

```text
M[0][0] = true
M[0][j] = M[0][j-1]                        if p[j-1] == "**"
M[0][j] = false                            otherwise

for i in 1..n:
  for j in 1..m:
    if p[j-1] == "**":
      M[i][j] = M[i][j-1] or M[i-1][j]     # zero segments or one more
    else:
      M[i][j] = M[i-1][j-1] and seg_match(p[j-1], s[i-1])

accepted = M[n][m]
```

`seg_match` matches one pattern segment against one path segment:

- literals compare by code point;
- `?` consumes exactly one character;
- a class consumes exactly one character and tests set/range membership;
- `*` is a greedy wildcard with a single remembered backtrack point (the
  classic iterative algorithm), which is sufficient and does not need a
  recursive matcher.

The implementation MUST be iterative or table-driven. It MUST NOT use
unbounded recursion (a path may have ~2000 segments), MUST NOT raise for any
`str` input, and MUST NOT perform I/O.

**Cost bound.** `seg_match` is worst-case `O(len(pattern_segment) ×
len(path_segment))`. Summed over the table, a full match is bounded by
`O(|P| × |S|)` character comparisons, with the validator caps
`|P| ≤ 256`; the requested path is capped at 4096, so `|S|` is at most 4096 plus
the resolved `{cwd}` prefix. At the cap this is ~1.05 million comparisons per
pattern. `M` needs `O(n)` auxiliary space with rolling rows (or `O(m × n)` if
the straightforward table is used; ~262k booleans at the caps). The deny list is
trusted catalog data, so this bound is a termination and denial-of-service
argument, not a hostile-input argument.

If the matcher is asked for diagnostics, it returns the index of the first
matching pattern in list order (for `cli --explain`). The index has no effect on
the verdict.

### 5.5 Deny-list evaluation

- The list is a **union**: a path is denied if any pattern matches; there are no
  allow patterns, no precedence, and no last-match-wins.
- Evaluation is short-circuit. For deterministic `--explain` output, patterns
  are tried in list order and, for each pattern, `S_raw` is tried before
  `S_norm`. The first hit reports that pattern index and string form. The
  verdict is independent of this order.
- Duplicate patterns are harmless. An empty deny list denies nothing (the
  allowed-roots and symlink checks still apply).
- Denying a directory does not imply denying its descendants. A pattern must
  cover the descendants explicitly: `**/.ssh` denies `/home/user/.ssh` but not
  `/home/user/.ssh/id_rsa`; write `**/.ssh/**` for that. The catalog's deny list
  uses the `/**` form for this reason.
- Invalid patterns cannot reach this stage (catalog load rejects them); if one
  does, matching fails closed as described in §3.2.

---

## 6. Non-goals

These are deliberate exclusions, not omissions. A pattern using a non-goal
construct is either rejected at load by §3.2 or interpreted as stated; it is
never silently expanded.

| Not supported | Reason / what happens |
| --- | --- |
| Brace expansion `{a,b}` | `{`/`}` are outside the allowlist; pattern invalid. |
| Backslash escapes (`\*`, `\?`) | `\` is outside the allowlist; pattern invalid. There is no escape mechanism at all: `*`, `?`, and `[` are made literal with one-member classes (`[*]`, `[?]`, `[[]`), `]` and `-` are literal outside a class, and `!` has no literal spelling. |
| Case folding | Comparison is code-point exact; `os.path.normcase` MUST NOT be called. |
| Unicode normalization (NFC/NFD/NFKC) | `unicodedata.normalize` MUST NOT be called; byte/code-point identity only. |
| `~` expansion inside a pattern | `~` is outside the allowlist. Only the path is `expanduser`ed, before matching. |
| POSIX classes `[[:alpha:]]`, collating symbols, equivalence classes | Classes contain literal ASCII characters and ranges only. |
| Locale-dependent ranges | Ranges compare Unicode code points, independent of `LC_*`. |
| Extglob `!(...)`, `@(...)`, `+(...)`, `?(...)` | `(`, `)`, `+`, `@` are outside the allowlist; `?` is the single-character token. |
| Regex features (`^`, `$`, `+`, `|`, groups, alternation) | All outside the allowlist. |
| Leading `!` to negate a whole pattern (allow-list style) | `!` is only valid as class negation; the deny list is monotone. |
| Implicit `**/` prefix for relative-looking patterns | No unanchored mode (§4). Write the leading `**` explicitly. |
| Trailing `/` as a directory-only marker | Invalid segment at load (§3.2). `**` already matches the directory itself. |
| `**` as a multi-segment wildcard inside a segment | Only a standalone `**` segment is special; elsewhere `**` is `*` (§3.1). |
| `*` crossing `/` | `*` is segment-scoped by definition. |
| Hidden-file exception (dotfiles skipped by `*`) | Not implemented; wildcards match dotfiles (§5.2). |
| Symlink resolution, `realpath`, mount-point awareness | Matching is purely lexical on `S_raw`/`S_norm`; symlinks are refused by the component walk, not by this matcher. |
| Inode, owner, mode, size, or content predicates | Denial is path-string based only. Hardlink-to-denied-inode is a documented residual risk (plan §16). |
| Include/allow patterns, ordering, or last-match-wins | The deny list is a union; order only affects which index `--explain` reports. |
| Pattern normalization (`.`/`//`/case) | Patterns are matched as written; only the optional leading `/` is stripped. |

**Libraries that MUST NOT be used for this matcher:** `fnmatch`, `glob`,
`pathlib.PurePath.match`, `pathlib.Path.glob`, `glob2`, and any shell or
subprocess expansion. Their semantics differ in ways that would break this
spec: `fnmatch` lets `*` cross `/` and applies `normcase`, `PurePath.match`
right-anchors with an implicit `**`, and shell expansion runs in another process.
The matcher is hand-written in `policy.py` from §5.4. A grep-based check in the
path-policy tests asserts none of these modules is imported by `policy.py`.

---

## 7. Decision table (20 rows, normative)

`DENY` means the pattern matches and the path is refused. `ALLOW` means this
pattern does not match; other policy checks (allowed roots, symlinks, existence)
may still refuse the path — the table tests **only** the deny matcher.

A test copies the `pattern`, `path`, and `verdict` columns in order, mapping
`DENY → True` and `ALLOW → False`. The `path` column is an `S_raw`; the verdict
of one row is `match(pattern, S_raw) or match(pattern, os.path.normpath(S_raw))`
(the one-pattern form of `denies`), which is why row 15's `.` path denies. The
last column is commentary, not test input. Exactly 20 rows are normative; adding
a row means changing this version of the spec.

| # | Pattern | Path | Verdict | Why (token / rule exercised) |
| --- | --- | --- | --- | --- |
| 1 | `**/.ssh/**` | `/home/alice/.ssh/id_ed25519` | DENY | Leading `**` spans `home/alice`; trailing `**` spans `id_ed25519`; `.ssh` is a whole-segment match. |
| 2 | `**/.ssh/**` | `/home/alice/.ssh` | DENY | Trailing `**` matches zero segments, so the denied directory itself is refused (needed so listings omit it). |
| 3 | `**/.ssh/**` | `/home/alice/.ssh_backup/key` | ALLOW | Segments are matched whole; `.ssh_backup` is not the literal segment `.ssh`. |
| 4 | `/etc/shadow*` | `/etc/shadow` | DENY | `*` matches the empty run. |
| 5 | `/etc/shadow*` | `/etc/shadow/backup` | ALLOW | `*` never crosses `/`; the path has an extra segment the pattern does not cover. |
| 6 | `/etc/shadow*` | `/home/alice/etc/shadow` | ALLOW | Anchor is the filesystem root and there is no implicit `**/` prefix. |
| 7 | `**/*.pem` | `/etc/ssl/certs/site.pem` | DENY | Leading `**` spans `etc/ssl/certs`; `*.pem` matches the basename. |
| 8 | `/proc/**/environ` | `/proc/environ` | DENY | `**` matches zero whole segments (plan §15's canonical example). |
| 9 | `/proc/**/environ` | `/proc/1/task/2/environ` | DENY | `**` spans two whole segments. |
| 10 | `/proc/**/environ` | `/proc/1/myenviron` | ALLOW | `**` consumes whole segments only; `myenviron` is a different segment. |
| 11 | `/dev/**` | `/dev` | DENY | Trailing `**` matches zero segments. |
| 12 | `/dev/**` | `/dev/disk/by-id/ata-X` | DENY | Trailing `**` spans all descendants. |
| 13 | `**/*env` | `/srv/app/.env` | DENY | `*` consumes the leading `.`; wildcards have no hidden-file exception. |
| 14 | `**/.git-credentials` | `/home/alice/.GIT-CREDENTIALS` | ALLOW | Case-sensitive; no case folding. |
| 15 | `/etc/sudoers.d/**` | `/etc/./sudoers.d/extra` | DENY | `S_raw` fails at the literal `.` segment, but `S_norm` is `/etc/sudoers.d/extra` and matches; a match on either string denies. |
| 16 | `/etc/shadow*` | `/etc/shadow/` | DENY | Tokenization discards the trailing empty segment in both strings (`S_norm` is `/etc/shadow`), so the slash cannot evade the pattern. |
| 17 | `**/id_r[s-z]a` | `/home/alice/keys/id_rsa` | DENY | Inclusive code-point range; `[s-z]` matches `s`. |
| 18 | `/etc/passw?` | `/etc/passwd` | DENY | `?` matches exactly one character. |
| 19 | `/etc/passw?` | `/etc/passwdd` | ALLOW | `?` is exactly one character and the whole segment must be consumed. |
| 20 | `**/file[!0-9].log` | `/srv/a/filex.log` | DENY | Negated class matches one non-digit character. |

Coverage map: `*` empty/non-crossing rows 4–5; anchoring row 6; `**` zero/one/many
rows 7–12; dotfiles row 13; case row 14; `.`-normalized string row 15; slash
normalization row 16; class range rows 7 and 17; `?` rows 18–19; negated class
row 20; whole-segment literal row 3; trailing-`**` directory denial rows 2 and
11.

Exact test transcription (copied verbatim into `tests/test_policy.py` in TODO
row 6; `True` = DENY):

```python
DENIED_PATH_GLOB_CASES = [
    ("**/.ssh/**", "/home/alice/.ssh/id_ed25519", True),
    ("**/.ssh/**", "/home/alice/.ssh", True),
    ("**/.ssh/**", "/home/alice/.ssh_backup/key", False),
    ("/etc/shadow*", "/etc/shadow", True),
    ("/etc/shadow*", "/etc/shadow/backup", False),
    ("/etc/shadow*", "/home/alice/etc/shadow", False),
    ("**/*.pem", "/etc/ssl/certs/site.pem", True),
    ("/proc/**/environ", "/proc/environ", True),
    ("/proc/**/environ", "/proc/1/task/2/environ", True),
    ("/proc/**/environ", "/proc/1/myenviron", False),
    ("/dev/**", "/dev", True),
    ("/dev/**", "/dev/disk/by-id/ata-X", True),
    ("**/*env", "/srv/app/.env", True),
    ("**/.git-credentials", "/home/alice/.GIT-CREDENTIALS", False),
    ("/etc/sudoers.d/**", "/etc/./sudoers.d/extra", True),
    ("/etc/shadow*", "/etc/shadow/", True),
    ("**/id_r[s-z]a", "/home/alice/keys/id_rsa", True),
    ("/etc/passw?", "/etc/passwd", True),
    ("/etc/passw?", "/etc/passwdd", False),
    ("**/file[!0-9].log", "/srv/a/filex.log", True),
]
```

---

## 8. Obligations for the path-policy step (TODO row 6)

1. Implement `match(pattern: str, path: str) -> bool` exactly as §5; expose a
   small `denies(path: str) -> bool` that checks both `S_raw` and `S_norm`
   against every pattern and short-circuits on the first match.
2. Reproduce all 20 rows as a table-driven test with `DENY → True`,
   `ALLOW → False`.
3. Add negative pattern-validation tests: ``, `/`, `/etc/`, `/etc//shadow`,
   `/etc/[a`, `/etc/[]`, `/etc/[z-a]`, `/etc/[a-b-c]`, `/etc/..`,
   `~/.ssh/**`, `/etc/{shadow,gshadow}`, `/etc/\*`, `-rf`, a 257-character
   pattern, `**!`, and an `!` outside a class.
4. Add a test that a denied directory pattern (`/**` forms) prunes descendants
   in walkers, and that a bare directory pattern (`**/.ssh`) does **not** deny
   its children — this is the reason the catalog uses `/**`.
5. Add a property-based test (`hypothesis`) that any valid pattern/path pair
   returns a `bool` without raising, and that a `**` segment behaves like a
   Kleene star over generated segment lists.
6. Assert by grep that `policy.py` imports no matcher library listed in §6 and
   calls no `realpath`.
7. Cross-check every entry in `tools/tools.json` against §3.2 when the catalog
   is assembled (TODO row 26) and reference this document from the README glob
   note (TODO row 30).

---

## 9. Worked edge cases (informative)

- `**` alone matches every absolute path, including `/` (zero segments).
- `/` is not a valid pattern (zero segments); use `/**` to deny every path.
- `**/.ssh` denies the directory but not `/home/alice/.ssh/id_rsa`; add `/**`
  to cover descendants.
- `/etc/*` matches `/etc/shadow` and `/etc/.hidden`, but not `/etc/ssl/x`.
- `**/*` matches every path with at least one segment (i.e. every path except
  `/`).
- A pattern with a `.` segment, such as `/etc/./shadow`, is matched literally
  and will not match `/etc/shadow` because patterns are not normalized. This is
  why the catalog never writes `.` in a deny pattern.
- Because matching uses `str` code points, `?` counts a multi-byte UTF-8
  character as one character, unlike a byte-oriented shell glob. This is
  intentional and consistent for any Python consumer.
