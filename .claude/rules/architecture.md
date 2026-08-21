# Architecture rules

Condensed from `docs/adr/0001-core-architecture.md`. Rationale lives there; obligations live
here. These are not suggestions. Violating one requires a superseding ADR, not a code comment.

## Snapshots

- A snapshot is a FULL capture of every facet. Never a delta against a parent. No chains.
- Facets serialize through the ONE canonical encoder in `internal/model`: sorted keys, items
  sorted by `ItemKey`, string-only attr values, RFC3339 UTC, LF. Nothing else serializes a facet.
- Volatile detail (pids, durations, inodes) goes in `Meta`, never `Attrs`. `Meta` is excluded
  from the digest. Putting a pid in `Attrs` breaks dedup and invents changes.
- `SnapshotID` is the git commit OID. Do not introduce a second id scheme.

## Sessions and triggers

- A session is DERIVED from activity: opens on an event trigger or a non-empty diff, closes
  after the quiet period, on `wrap` exit, or at boot. Never inferred from a vendor's hook.
- Never import or assume a vendor agent hook under `internal/`; they live only in `docs/`.
- `mark`/`wrap` windows outrank derived sessions, absorb the snapshots taken inside them, and
  exempt all of them from pruning.
- Debounce fsevents (30 s quiet, 5 min hard ceiling — the ceiling may not be disabled). Never
  debounce `manual`, `wrap_*`, or `pre_revert`.
- Report what changed DURING a window. Never who changed it. We have no causal evidence.

## Domain model

- Collectors emit typed items: stable `ItemKey`, flat `Attrs map[string]string`. No text
  diffing anywhere in the pipeline, no exceptions outside the firewall raw-blob fallback.
- `ChangeKind` is append-only. Never rename, renumber, or repurpose one; deprecate in place.
- Severity and reversibility come from `model.Kinds`, nowhere else. No severity in `if`s.
- Every `ChangeKind` constant has exactly one `Kinds` entry; the completeness test enforces it.
- `internal/model` has no I/O and imports nothing outside the standard library.

## Storage

- Git is the source of truth. `index.db` holds nothing that `doctor --reindex` cannot rebuild
  from the ref. If you want to store something only in SQLite, you may not.
- Write order is ALWAYS objects → ref update → index row. That update publishes the snapshot;
  nothing partial is ever readable. Refs only fast-forward — never rewrite a commit.
- Labels are refs under `refs/rewind/labels/`. That is the pruning guard — do not replace it
  with a policy check in prune code.
- Only `internal/store` writes to disk. Collectors return values, never write. The sole other
  writer is `internal/revert`, to validated targeted paths.
- One writer, via `flock`. Never hold the lock across a collector timeout. Never break a lock —
  wait, then skip the snapshot.
- Pure-Go dependencies only: `CGO_ENABLED=0` is non-negotiable, so go-git and
  modernc.org/sqlite. Never shell out to the `git` binary.
- Schema changes need a migration file and a `VERSION` bump.

## Failure posture

- Precedence, applied without exception:
  **host availability > store integrity > snapshot completeness > snapshot frequency.**
- A failing, panicking, or hanging collector yields a DEGRADED facet. It never aborts a
  snapshot and never takes down the daemon.
- A degraded or unavailable facet NEVER produces deletion changes. Absence of data is not
  evidence of absence. Additions from a degraded facet are still reported.
- Check the free-space floor BEFORE writing. Below it: prune once, then go read-only. Never
  delete anything outside `/var/lib/rewind`, for any reason.
- Snapshot failure logs to journald and exits 0. Non-zero exits are for misuse only (bad args,
  unreadable config, newer store version). Never make systemd mark the box unhealthy.
- A corrupt store is quarantined to `store.corrupt.<ts>`, never deleted.
- Never restart, reload, or repair a host service outside an explicit `revert --apply`.

## Security

- Store is `0700`/`0600`, root-owned. Refuse to START if looser, non-root, or a symlink.
- Never store secret values. Path, mode, owner, size, mtime, key names, value hashes — that is
  the whole list. Detail in `.claude/rules/secrets.md` (Step 5).
- The store is a root-write amplifier through revert. Treat stored content as untrusted input
  on the way back out: drift check, validator, reversibility gate.
- All file reads: `O_NOFOLLOW`, regular-file check, size cap. Never follow a symlink out of the
  allowlist. Oversized files are metadata-only.
- Every subprocess is `os/exec` with explicit argv. Never build a shell string.
- Sanitize control and escape sequences out of every rendered string before it reaches a
  terminal or a `--json` consumer. This is a security control, not formatting.
- Zero network. No telemetry, no phone-home, no outbound request in the OSS core, ever.
- Do not claim protection against a root attacker. `rewind` is evidence, not a defense.
