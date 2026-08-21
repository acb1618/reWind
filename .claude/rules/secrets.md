# Secrets and the redaction boundary

`rewind` reads config files off a production box and puts them in a git repo that rides
along in every backup of that machine. ADR-0001 threat **A4** is why the never-store-values
rule is structural rather than policy: if we stored plaintext secrets, every existing backup
process on every customer machine would quietly become a secret exfiltration channel with a
year of retention.

**`internal/redact` is the boundary.** It is pure — no I/O, stdlib only, imports nothing else
from this repo. Read `internal/redact/classify.go` before changing anything here.

## The rule that outranks the rest

**Any collector that touches file contents routes through `redact.Apply`** (whole files) or
`redact.RedactText` (a single line going into an item attribute). No collector decides on its
own that something is safe to record. `configs`, `identity` (sudoers), and `cron` (commands)
all do this today; a new one that does not is rejected on that basis alone.

What may be stored is exactly: **path, mode, owner, size, mtime, sha256, key names, and value
hashes.** That is the whole list.

## Precedence, per candidate path

Evaluated in this order by `internal/collect/configs.go`. Earlier rules win.

1. **Structural gate** (lstat, before any glob). A symlink is recorded with its target and
   never followed — that is the allowlist escape in threat A5, and the recorded target is
   evidence in its own right. A FIFO, socket, or device node is recorded and never opened.
2. **Deny globs win over everything**, including the built-in set and including `watch`. A
   denied path is never opened, never read, never stored; a denied directory is never
   descended.
3. **Allowlist membership** (`DefaultWatchPaths` ∪ `configs.watch`), re-checked per file so a
   walk bug cannot diverge from policy.
4. **Unreadable** → metadata, `reason=unreadable`, facet degraded. A file that was readable
   yesterday and is not today is signal. `ENOENT` between listing and opening is a benign
   race: no item, no degradation.
5. **Oversize** → metadata, `reason=oversize`.
6. **Secret name (F1)** → metadata, `reason=secret_name`.
7. **Content rules F2–F6** → metadata with the matching reason.
8. **Line redaction** on survivors → stored as content.
9. **Facet byte budget**, last, in walk order → metadata, `reason=budget`, facet degraded.
   Demote the remainder; never discard the facet. Partial data survives a partial failure,
   and a degraded facet produces no deletions downstream.

**Secret rules are not overridable by an allow entry.** A user cannot allowlist their way
into storing a `.pem`'s content. There is no `unsafe_store_paths` escape hatch, and adding
one needs a superseding ADR.

Note carefully: a demoted file is **still read**, so its key names and value hashes can be
recorded. The guarantee is about what is *stored*, not what is *opened*.

## The three predicates

**L — line level, high recall, low confidence → redact that value.** All three must hold: the
line parses as an assignment (env/systemd `K=V`, YAML `K: V`, JSON `"k": "v"`, nginx/sshd
directive, or an embedded `k=v` token); the key matches the sensitive vocabulary **or** the
value matches a credential shape; and the value is real (≥ 6 chars, not a boolean, integer,
path, placeholder, or variable reference).

**H — high-entropy assignment, high confidence.** Value ≥ 20 chars, single token, ≥ 90 % in
`[A-Za-z0-9+/=_.-]`, Shannon entropy ≥ 3.6 bits/char, and not excluded as a UUID, checksum,
host, path, or public key material.

**F — whole-file demotion to metadata only.** F1 name globs; F2 a PEM private block whatever
the file is called; F3 non-text; F4 entropy density (≥ 3 high-entropy lines and ≥ 30 % of
content lines, or ≥ 10 outright); F5 a handful of lines that are all credentials; F6 the
residual pass.

### Three details that are load-bearing, not decorative

- **Bare `key` is not in the sensitive vocabulary.** `HostKey`, `AuthorizedKeysFile`, and
  `ssl_certificate_key` are paths. Adding `key` would redact half of a working `sshd_config`
  and destroy the "SSH configuration changed" signal the product exists to report.
- **`nonSecretKeys` protects policy switches.** `AuthenticationMethods publickey,password`
  changing is a high-severity event, not a secret. Redacting it would be a regression dressed
  up as caution.
- **The UUID exclusion protects `/etc/fstab`.** Every fstab on earth is a column of UUIDs at
  roughly 3.5 bits/char. Without the exclusion, H demotes all of them.

### F6, the residual pass, is an invariant — not a heuristic

`Apply` re-scans its own output. If any high-confidence credential pattern survived redaction,
the file is demoted whole, `reason=residual`, regardless of what the line rules concluded.
This is what turns *"our heuristics are good"* into *"we check before we hand anything back"*.
**Do not weaken it into a warning.**

## What this does not guarantee

Line redaction of a stored file is **defence in depth**. The load-bearing protections are, in
order: the allowlist, so we only ever look at named paths; the name, PEM, and binary rules,
which demote without needing a heuristic to be clever; and F6.

Known false negatives, stated plainly because a user deserves to know them:

- argv-shaped secrets — `--password hunter2`, `-phunter2`
- short values under unrecognised key names — `dbpw: cat123`
- deliberately encoded secrets

**Never claim `rewind` detects all secrets.** It does not, and the README must not imply it.

## Value hashes: the residual risk

Value hashes are **unkeyed SHA-256, truncated to 16 hex characters**. They prove *change*,
not confidentiality.

`sha256("hunter2")` sitting in a backup **is** the password — and for a one-line credential
file, `sha256(whole file)` is the same oracle. This is accepted, documented, and matches
ADR-0001's own "record value hashes" wording. HMAC under a per-store key was considered and
declined for v1: it defeats rainbow tables and cross-machine correlation but not a full-backup
adversary, who gets the key and the hash together, and it costs store key management plus a
never-rotate rule. If that trade is ever revisited, it needs an ADR.

## Rules other steps inherit

- **A redacted config is not revertible.** Redaction drops a value and, on a whole-line
  assignment, the rest of the line — an nginx directive loses its trailing `;` and would fail
  `nginx -t`. Any item with `redacted_lines > 0` or `storage != content` is **REFUSED** for
  revert. Step 9 inherits this; it is not a suggestion.
- **`Meta` is not persisted in v1.** `mtime` lives in `Meta` because the architecture rule
  keeps volatile detail out of the digest — a bare `touch` must not invent a change, and
  `sha256` already carries real content change. But `EncodeFacetItems` ignores `Meta` and the
  index stores only `attrs`, so mtime does not survive `Get`. Its Step 5 consumer,
  `doctor --show-redactions`, collects live and has it in hand. Persisting `Meta` is a
  cross-facet model+store change that belongs in its own step. Do **not** "fix" this by moving
  mtime into `Attrs`.

## The CI gate

`test/secretgate` is a blocking CI job with its own name. It plants secrets in a realistic
tree, collects, writes a real store, and then scans **every** surface: every git object
decompressed through go-git (loose objects are zlib-compressed, so a raw directory scan proves
nothing), refs and reflogs, every SQLite value discovered generically from `sqlite_master`, the
raw bytes of every file under the store root after `Close`, and the collector's in-memory
output. `cmd/rewind` covers `doctor`'s output in both forms.

Three properties of that gate matter as much as its assertions:

- **`TestSecretGate_StillStoresNonSecrets` is a negative control.** Without it the gate is
  satisfiable by storing nothing — the classic way a security test rots into a no-op that
  passes forever while protecting nothing.
- **`TestFixturesStillContainPlantedSecrets` is anti-tamper.** The likeliest quiet disable is
  not deleting the job; it is weakening the fixtures.
- **It runs twice** — inside `./...` and as the named job — so deleting the job alone does not
  hide a regression.

**Removing or weakening this gate requires a superseding ADR, not a pull request.**

`test/secretgate` is also the one sanctioned exception to "no unit test touches real disk".
`O_NOFOLLOW`, `O_NONBLOCK`, symlink refusal, and FIFO refusal are properties of real syscalls
and cannot be exercised through an in-memory fixture.

## Auditing before trusting

`rewind doctor --show-redactions [--path P] [--json]` reports, per file, whether its content
would be stored, why not when it would not, how many lines were redacted, and which key names
were found — never a value.

It has **zero store dependency** on purpose: its job is to be run *before* an operator trusts
us, and routing it through a store that refuses to open unless it is root-owned and `0700`
would make it unavailable to exactly the person who needs it. It drives the real collector
rather than a parallel implementation, so the audit cannot drift from what a snapshot
actually stores. Every rendered string goes through `redact.SanitizeText` — a security
control, not formatting, because a filename under a watched directory is attacker-chosen
(threat A6).
