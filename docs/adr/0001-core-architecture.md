# ADR 0001 — Core architecture

- **Status:** Accepted
- **Date:** 2026-08-19
- **Scope:** Steps 2 through 11 inherit this document. Later steps may extend it; they may not contradict it.
- **Related:** `BUILD-PLAN-rewind.md` (locked decisions table), `.claude/rules/architecture.md` (the enforceable digest), ADR-0002 (revert safety — pending, Step 9).

---

## Context

`rewind` is a single static binary that runs as root on a Linux server. It periodically
captures the machine's system state, detects what changed between captures, explains the
change in language an operator can act on, and — selectively, with dry-run defaults — puts
it back.

The motivating scenario is an AI coding agent given shell access to a VPS. The agent
installs a package, edits an nginx vhost, opens a port, adds a cron entry, and reports
success. The operator has no cheap way to answer "what did that actually do to my box?"
`etckeeper` answers it for `/etc` and only for `/etc`. `Timeshift` answers it at whole-
filesystem granularity, which is too coarse to explain and too dangerous to roll back
selectively. `AIDE` answers it as a wall of changed hashes. `osquery` answers it if you
already know the query. None of them produce the sentence "Your Redis database is now
reachable from the public internet."

The build plan locked seven decisions before any code was written, to stop each session
relitigating them:

| Decision | Choice |
|---|---|
| Language | Go 1.23+, `CGO_ENABLED=0` |
| Storage | Bare git repo at `/var/lib/rewind/store` for text artifacts + SQLite for structured state |
| Trigger model | Agent-agnostic: interval timer + apt/dpkg hook + inotify on watched paths + explicit `mark`/`wrap` |
| Network | Zero by default |
| Secrets | Record path, key names, and value hashes. Never values. |
| Narration | Rule-based templates in v1 |
| Revert | Dry-run by default, selective by default, never package downgrades in v1 |

Those are inputs to this document, not subjects of it. What the table does not say is what
*follows* from them, and that gap is what blocks the next four sessions. Step 2 cannot build
`internal/store` without exact paths and a schema. Step 5 cannot draw the redaction boundary
without knowing what a stored artifact looks like. Step 7 cannot produce typed changes
without a domain model that makes typed changes expressible. Step 9's safety rails are only
as trustworthy as the data model's ability to prove that a change set round-trips.

This ADR closes that gap in six decisions. Three of them go beyond the locked table; each is
marked **[derived]** and argued, so a future reader can tell what was inherited from what was
reasoned.

---

## Decision 1 — A snapshot is a full state capture, content-addressed

### The question

When `rewind` captures state at time T, does it store the complete state of the machine, or
does it store the difference between T and the previous capture?

### Option A — Delta against the previous snapshot

Each snapshot stores only what changed since its parent. Reconstructing state at T means
replaying the chain from the last full anchor.

In its favour, honestly stated:

- **Write amplification is lower in the naive case.** A 15-minute interval on an idle box
  produces 96 captures a day. Under full capture each one nominally re-serializes the entire
  package list, the entire unit list, the entire config tree. Under deltas, 95 of those are
  nearly empty.
- **The write path is cheaper on large text.** A 200 KB `nftables` ruleset with one line
  changed is one line of delta versus 200 KB of blob.
- **It matches the mental model.** Users think in changes. Storing changes seems aligned.

### Option B — Full capture, content-addressed, deduplicated by the object store

Every snapshot records complete state for every facet. Each facet is serialized to a
canonical byte sequence, hashed, and written as a git blob. Two snapshots whose package list
is byte-identical reference the same object; the second costs a tree entry, not a copy.

### Decision

**Option B. Full capture, content-addressed, with delta compression delegated to the git
packfile.**

The decisive argument is not storage size. It is that **Step 2's retention policy deletes
intermediate snapshots.** The policy is: keep everything for 7 days, hourly for 30 days,
daily for a year, and never prune a labelled snapshot. Under delta semantics, pruning a
snapshot in the middle of a chain is not a deletion — it is a re-anchoring operation that
must reconstruct and rewrite every descendant. A retention pass becomes a rewrite of history
proportional to the chain length, executed by a root daemon, on a box where the user's
concern is that root daemons do surprising things. Under full capture, pruning is `git
update-ref` plus a row delete, and the objects the pruned snapshot uniquely referenced fall
out at the next gc.

Three further arguments, in descending weight:

1. **Corruption is contained.** A damaged blob under full capture costs one facet of one
   snapshot; every other snapshot remains independently readable. A damaged link in a delta
   chain silently poisons every descendant, and the damage is not detectable at read time
   without a full replay against a checksum we would have to invent. Section 5 leans on this
   directly.
2. **Diff between arbitrary snapshots is O(size of the two), not O(distance between them).**
   `rewind diff --between <a> <b>` where `a` is three weeks and 2,000 snapshots before `b` is
   the same cost as diffing two adjacent captures. Under deltas it is a replay of 2,000
   links, twice. The product's flagship read path is `--last-session` and `--since 7d`; making
   those cheap is not an optimization, it is the feature.
3. **The size argument for deltas is mostly wrong anyway.** Git already delta-compresses
   objects *inside the packfile* during repack. Full capture at the model layer and delta
   compression at the storage layer are not in tension — we get both. The correct statement
   is: **deltas belong in the packfile, not in the data model.**

### Mechanics

**Canonical encoding.** A facet's bytes must be identical for identical state, or content
addressing is worthless and every idle snapshot writes a new object. Canonical form is:

- JSON, keys sorted lexicographically at every level, no insignificant whitespace.
- Items sorted by `ItemKey` (see Decision 3).
- Attribute values are **strings only**. No floats (no formatting ambiguity), no nested
  objects, no arrays-of-objects inside an item.
- Timestamps RFC 3339, UTC, second precision.
- LF line endings, no trailing newline inside blob payloads.
- The encoder is one function in `internal/model`. Nothing else serializes a facet.

**Volatile fields are excluded from the hashed payload.** Collection duration, the PID
column of a listening socket, and the snapshot's own timestamp are metadata, not state. If
they were inside the hashed bytes, every capture would produce a new object and dedup would
never fire. PIDs specifically: recorded as item *metadata* and rendered in narration, but a
process restart with an unchanged binary is not a change (see Decision 3 on `Attrs` versus
`Meta`).

**Granularity is per facet, with per-file granularity inside `configs`.** The `packages`
facet is one blob because a package list changes wholesale and is small (roughly 40 KB of
canonical JSON on a stock Ubuntu, well under 10 KB packed). The `configs` facet is an *index*
blob mapping path to content hash, with each watched file stored as its own blob — so editing
one nginx vhost does not rewrite the config tree's object.

### Consequences

- **Storage on an idle box is dominated by the first snapshot.** Steady-state cost per idle
  capture is one commit object, one small tree per facet directory, and the manifest blob —
  low hundreds of bytes. A busy box pays for what actually changed.
- **A scheduled repack is required, not optional.** Loose objects accumulate; the daemon runs
  a repack on a low-frequency timer under `IOSchedulingClass=idle`. Section 5 covers the
  failure mode where repack is interrupted.
- **The encoder is a compatibility surface.** Changing canonical encoding changes every
  digest and orphans dedup against all history. It is versioned by `SchemaVer` on the
  snapshot, and a change to it requires a superseding ADR.
- **Diff can short-circuit without decoding.** Equal facet digests mean zero changes in that
  facet, decided by string comparison of two hashes. This is what makes Decision 4's index
  design pay off.

---

## Decision 2 — A session boundary is derived from activity, never observed from a vendor

### The question

The product's headline read is `rewind diff --last-session`. But the build plan forbids
depending on any agent vendor's hooks as the primary path — that is both a portability
requirement (Cursor, Codex, cron, a human, a compromised process) and a strategic hedge. So
what is a "session" when nothing tells us one started?

### Option A — Take the vendor's word for it

Claude Code emits `SessionStart` / `SessionEnd`; Cursor has its own; wire them up.

Rejected as the primary mechanism, for the reasons the plan already locked, plus one this
ADR adds: **a hook only fires for a cooperating process.** The scenario the product exists
for includes a process that is misbehaving, and a compromised or simply crashed agent emits
no `SessionEnd`. A boundary definition that depends on the subject's cooperation is not a
security-relevant boundary. Vendor hooks ship in `docs/` as convenience wrappers that call
`rewind mark`; nothing under `internal/` may import or assume them.

### Option B — Fixed windows

"A session is an hour." Rejected: it has no relationship to what happened, and it produces
the useless output "here is everything that changed between 14:00 and 15:00" when the
interesting window was four minutes long.

### Option C — Sessions derived from observed activity, with explicit labelling as an override

### Decision

**Option C.** A session is a *derived* interval over the snapshot stream, defined precisely
below, and an explicitly labelled window always outranks the derivation.

### The trigger set

Every snapshot carries exactly one trigger:

| Trigger | Source | Debounce |
|---|---|---|
| `interval` | Timer, default 15 min, jittered ±10% | n/a |
| `apt` | `DPkg::Post-Invoke` hook, explicitly installed via `rewind hook install` | Dedup only (below) |
| `fsevent` | fanotify (fallback inotify) on the configs allowlist | 30 s quiet, 5 min ceiling |
| `manual` | `rewind mark "<label>"` | none |
| `wrap_begin` / `wrap_end` | `rewind wrap -- <cmd>` | none |
| `pre_revert` | Taken automatically before any `revert --apply` | none |
| `boot` | First run after a boot id change | none |

Jitter on the interval trigger exists so that a fleet of machines installed from the same
image does not synchronize its I/O.

### Debounce behaviour

- **Filesystem events coalesce.** A burst of writes to watched paths starts a 30-second quiet
  timer; each new event resets it; one snapshot is taken when it expires. A process writing
  continuously would reset the timer forever, so a **hard ceiling of 5 minutes** forces a
  capture regardless. Both values are configurable; the ceiling may not be disabled.
- **The apt hook is not debounced, but it is deduplicated.** `apt install` can invoke the
  hook several times in one transaction. If a snapshot was taken within the last 5 seconds
  and no watched path has changed since, the hook reuses it rather than writing a new one.
- **Debounce never applies to `manual`, `wrap_*`, or `pre_revert`.** When a human or the
  revert engine asks for a snapshot, they get one. An explicit request that silently returned
  a stale snapshot would break the revert engine's drift check.
- **Coalescing is not suppression.** A coalesced burst produces one snapshot containing the
  *final* state, which is correct — intermediate states during a package install are not
  something we want to offer to revert to.

### Deriving a session

Define **activity** as: any snapshot whose trigger is event-driven (`apt`, `fsevent`,
`manual`, `wrap_begin`), or any snapshot whose diff against its predecessor is non-empty.
An `interval` snapshot identical to its predecessor is not activity — this is what keeps an
idle box from generating a session every 15 minutes.

Then:

1. Activity arrives while no session is open → open a session. Its **open snapshot** is the
   snapshot immediately *preceding* the activity, because the state we want to compare
   against is the state before anything happened. If no predecessor exists, the activity
   snapshot itself anchors the session and the ADR records that this window has no clean
   "before" — the CLI says so rather than inventing one.
2. Further activity extends the session.
3. A **quiet period** (default 10 minutes) with no activity closes it. Closing writes a
   terminating snapshot with the session's id so the window has a definite end state rather
   than trailing off into whatever the next interval capture happens to be.
4. `boot` closes any session left open — the crash and reboot case.

`rewind diff --last-session` is then exactly `diff(session.open_snapshot,
session.close_snapshot)`, with no heuristics at read time.

### How a labelled window relates to automatic snapshots

`rewind mark "<label>"` and `rewind wrap -- <cmd>` create **labelled windows**, which are
sessions with `origin` of `mark` or `wrap` rather than `auto`. The relationship to automatic
snapshots is:

- **A labelled window is authoritative.** Opening one closes any open automatic session
  first; automatic session derivation is suspended for its duration. There is exactly one
  open window at a time.
- **A labelled window absorbs, it does not suppress.** Interval and fsevent snapshots
  continue to be taken inside it and are tagged with its session id. The window's headline
  diff is `open → close`, but the intermediate captures survive, so an operator who sees a
  large window can bisect it. Suppressing them would trade away exactly the resolution the
  product exists to provide.
- **Everything inside a labelled window is exempt from retention pruning**, not only the two
  endpoints. If a window is worth labelling it is worth keeping whole.
- **Windows do not nest.** `rewind wrap` inside an active wrap joins the existing window
  rather than creating a child, and says so. Nesting would make "which window does this
  change belong to" ambiguous for no gain.
- **`wrap` reports the command's exit status alongside the diff and never gates on it.** A
  command that failed may have changed more than one that succeeded.

### The rule that falls out

We record what changed **during a window**. We do not record who changed it. A snapshot
stream is not a causal record: an interval capture that catches a change cannot distinguish
the agent from a cron job that fired in the same minute. Attributing a change to an actor
would be a claim we cannot support and the one class of error that would destroy trust in the
tool. This is why narration says "changed during this window" and never "the agent did this",
and it is a voice rule in Step 8, not a suggestion.

### Consequences

- **Session state is persistent, not in-memory.** The daemon can restart mid-session; the
  open session lives in SQLite and is reconstructible from git.
- **A long-running agent that is idle for 10 minutes produces two sessions.** Accepted:
  `--since` covers the case, and the alternative (a longer quiet period) makes every session
  bleed into unrelated activity. The value is configurable.
- **`wrap` is the flagship UX and the only mechanism that gives exact boundaries.** The docs
  say so plainly: `rewind wrap -- claude` gets a precise window; running the agent bare gets
  a derived one that is usually right.
- **The optional vendor hook snippet in `docs/` is a wrapper around `rewind mark`, nothing
  more.** It has no privileged path into the daemon, and removing it changes nothing about
  correctness.

---

## Decision 3 — The domain model: typed items in, typed changes out

### The question

Step 7 requires that changes are typed semantic facts, never text diffs. That requirement
cannot be satisfied by the diff engine alone — it is a property of the data the collectors
produce. If a collector emits a blob of `systemctl` output, the only diff available is a text
diff, and no amount of cleverness downstream recovers "nginx was enabled".

So the model must make the typed diff nearly mechanical.

### The load-bearing choice

Every collector produces a set of **items**, and an item is identified by a stable key and
described by a flat map of string attributes.

```go
// ItemKey is a stable, collector-assigned identity for one observed thing.
// It must not change when the thing's state changes — only when it is a
// different thing. "port:tcp:0.0.0.0:6379", "pkg:nginx", "unit:sshd.service".
type ItemKey string

// Attrs is the compared state of an item. Values are strings, always.
// Two items with equal keys and equal Attrs are unchanged, by definition.
type Attrs map[string]string

// Meta is observed detail that is NOT part of identity or comparison:
// pids, collection timing, inode numbers. Excluded from the digest.
// Available to narration, never to the differ.
type Meta map[string]string

type Item struct {
    Key   ItemKey
    Attrs Attrs
    Meta  Meta
}
```

Why strings only: canonical encoding becomes trivial and total, comparison is `==` with no
type-aware equality, no float formatting ambiguity can make an unchanged box look changed,
and the diff engine needs no knowledge of any collector's schema. The cost is that a
collector wanting a number formats it, and a collector wanting structure flattens it
(`listen.0`, `listen.1`). That cost is real and accepted: it buys an order-independent,
schema-agnostic differ that Step 7 can property-test over generated corpora, which is the
stated exit gate.

The `Attrs` / `Meta` split is what makes Decision 1's dedup actually fire. A listening socket
whose PID changed after a service restart has identical `Attrs` and different `Meta`; it
produces no change and no new object. Getting this wrong makes every capture novel.

### Core types

```go
package model

const SchemaVersion = 1

type SnapshotID string // full git commit OID, hex; UI abbreviates to 12 chars
type SessionID  string // ULID
type FacetKind  string
type Trigger    string

const (
    FacetPackages FacetKind = "packages"
    FacetServices FacetKind = "services"
    FacetPorts    FacetKind = "ports"
    FacetFirewall FacetKind = "firewall"
    FacetCron     FacetKind = "cron"
    FacetIdentity FacetKind = "identity"
    FacetConfigs  FacetKind = "configs"
)

const (
    TriggerInterval  Trigger = "interval"
    TriggerAPT       Trigger = "apt"
    TriggerFSEvent   Trigger = "fsevent"
    TriggerManual    Trigger = "manual"
    TriggerWrapBegin Trigger = "wrap_begin"
    TriggerWrapEnd   Trigger = "wrap_end"
    TriggerPreRevert Trigger = "pre_revert"
    TriggerBoot      Trigger = "boot"
)

// FacetStatus is the single most important field in the model for correctness.
// See Decision 5: a degraded facet must never produce deletion changes.
type FacetStatus string

const (
    FacetOK          FacetStatus = "ok"          // collected completely
    FacetDegraded    FacetStatus = "degraded"    // attempted, incomplete or failed
    FacetUnavailable FacetStatus = "unavailable" // Available() == false; not applicable here
)

type Facet struct {
    Kind        FacetKind
    Status      FacetStatus
    Digest      string    // sha256 of the canonical encoding of Items
    Items       []Item    // sorted by Key; empty is meaningful only when Status == ok
    CollectedAt time.Time // UTC
    Duration    time.Duration
    Err         string    // human-readable, redaction-safe, set when degraded
}

type Snapshot struct {
    ID        SnapshotID
    Parent    SnapshotID // empty for the first snapshot
    TakenAt   time.Time  // UTC
    Trigger   Trigger
    Label     string     // non-empty for mark/wrap
    SessionID SessionID  // empty if not inside a window
    Host      HostInfo   // hostname, machine-id, boot-id, os release, kernel
    SchemaVer int
    Facets    map[FacetKind]Facet
}
```

### Changes

```go
type ChangeKind string // dotted, append-only; see Step 7 for the full taxonomy

type Severity uint8

const (
    SeverityLow Severity = iota
    SeverityMedium
    SeverityHigh
    SeverityCritical
)

type Reversibility uint8

const (
    ReversibilitySafe    Reversibility = iota // deterministic file rewrite, ufw rule
    ReversibilityRisky                        // service state, cron
    ReversibilityRefused                      // package downgrade, user deletion, /etc/passwd
)

type Change struct {
    ID            int           // 1-based, stable within one diff result; `revert --change 3`
    Kind          ChangeKind
    Facet         FacetKind
    Subject       ItemKey       // machine identity
    Display       string        // human subject: "redis-server on tcp/6379"
    Before        Attrs         // nil on creation
    After         Attrs         // nil on deletion
    Severity      Severity
    Reversibility Reversibility
    Evidence      Evidence
}

// Evidence is what makes a change auditable and the revert drift check possible.
type Evidence struct {
    FromSnapshot SnapshotID
    ToSnapshot   SnapshotID
    FromDigest   string // facet digest at FromSnapshot
    ToDigest     string
}
```

`Severity` is an ordered integer so that sorting CRITICAL-first is `sort.Slice` on a field,
and it marshals to and from a lowercase string so the `--json` surface and the SQLite rows
are stable across any future reordering. Same for `Reversibility`.

Both are declared here rather than in `internal/diff` because `internal/revert` and
`internal/narrate` both consume them and neither may import the differ.

### One table, not scattered conditionals

Step 7 requires severity in a table and a compile-time-declared reversibility per kind. Go
cannot enforce exhaustiveness over string constants, so the honest construction is a registry
plus a test that fails on any gap:

```go
type KindSpec struct {
    Kind          ChangeKind
    BaseSeverity  Severity
    Reversibility Reversibility
    Escalators    []Escalator // declarative, evaluated in order
}

// Escalator raises severity when an attribute condition holds.
// Example: port.opened with bind_class == "public" -> Critical.
type Escalator struct {
    Attr string
    Equals string
    To   Severity
}

var Kinds = map[ChangeKind]KindSpec{ /* one entry per kind, the only place */ }
```

Rules that follow, enforced by tests in Step 7:

- Every `ChangeKind` constant has exactly one `Kinds` entry. A test enumerates the constants
  and fails on any that is missing or duplicated.
- No code outside `model` computes a severity or a reversibility. The differ classifies the
  transition into a kind; the table assigns the rest.
- Escalators are declarative data, so the severity logic is inspectable by a reviewer and by
  `rewind doctor`, and a user can be shown *why* something is CRITICAL.
- `ChangeKind` values are append-only. A kind is never renamed or repurposed, because stored
  narration goldens, user muscle memory, and any `--json` consumer depend on the string.
  Retiring one means marking it deprecated and leaving it in place.

### The classification path, end to end

```
collector -> []Item                                (typed, keyed, flat attrs)
differ    -> keyed set difference on (Key, Attrs)  (order-independent, schema-agnostic)
          -> per-facet classifier                  (attribute transition -> ChangeKind)
          -> model.Kinds lookup                    (severity + reversibility)
          -> []Change                              (typed, revertible, narratable)
```

Nowhere in that path does a line of text get compared to another line of text. The one place
raw text survives is the firewall collector's fallback blob for backends we cannot normalize,
and it is explicitly marked as producing a single low-fidelity `firewall.ruleset_changed`
kind rather than pretending to semantic detail it does not have.

### Consequences

- **Collectors carry the modelling burden.** Writing a collector means designing an item key
  and an attribute vocabulary, which is the hard part and the right place for it. The
  collector rules file makes this explicit.
- **`internal/model` has no I/O and no dependencies outside the standard library.** It is
  importable by every other package, and imports none of them.
- **Adding a `ChangeKind` is a four-file change** — the constant, the `Kinds` entry, the
  narration template, the VM scenario — and Step 10 makes the last one a merge gate.
- **A key change reads as delete + create.** Renaming a systemd unit produces two changes,
  not one. Accepted: inferring renames requires heuristics, and a wrong rename inference in a
  revert path is worse than two honest changes.

---

## Decision 4 — Storage: git is the source of truth, SQLite is a rebuildable index

**[derived]** — the locked table says "git for text artifacts + SQLite for structured state",
which leaves open which one is authoritative. This ADR makes git authoritative for
everything, including structured facets.

### The question

Two stores means two things that can be corrupt, out of date, or in disagreement. What is the
rule that keeps them from diverging?

### Option A — Split ownership

Structured facets live as SQLite rows; git holds only config file text. Faster ad-hoc
queries, no decode step. But it creates two independent corruption domains that can disagree
with each other and no single answer to "which one is right", it forgoes content-addressed
dedup for the structured majority of the data, retention and gc must be hand-rolled twice,
and a corrupt SQLite is unrecoverable history loss.

### Option B — Git is the sole record; SQLite is a derived index

### Decision

**Option B.** Every facet — structured or textual — is serialized canonically and written as
a git blob. SQLite contains nothing that cannot be regenerated by walking the git ref.

The invariant, stated as a command: **`rewind doctor --reindex` drops `index.db` entirely and
rebuilds it from git, and the result is byte-equivalent to what was there before.** That one
property collapses the failure matrix: a corrupt index is a nuisance, not data loss, and
"which one is right" never needs adjudicating. Section 5 depends on this.

### On-disk layout

```
/var/lib/rewind/                 0700 root:root   (refuse to run if looser, or if a symlink)
  VERSION                        0600             store format version, single integer
  store/                         0700             bare git repository
  index.db                       0600             SQLite
  index.db-wal, index.db-shm     0600
  lock                           0600             flock target for writers
  tmp/                           0700             staging for atomic writes; cleared at start
  store.corrupt.<rfc3339>/       0700             quarantine, only ever created by doctor

/etc/rewind/config.toml          0644 root:root   no secrets; safe to read
/etc/rewind/signing.key          0600 root:root   optional, absent by default

/run/rewind/                     0700             pid file only; no socket in v1
```

Logs go to journald. There is no `/var/log/rewind`. There is no listening socket and no unix
socket in v1: the CLI opens the store directly under `flock`, which means the daemon exposes
zero local attack surface (Decision 6).

`/var/lib/rewind` on its own filesystem is documented as recommended, so that filling the
store cannot fill `/`.

### Git object usage

Each snapshot is a real commit on `refs/rewind/snapshots`. Its tree:

```
manifest.json                    canonical; trigger, label, session, host, facet digests+status
facets/packages.json             canonical facet encoding
facets/services.json
facets/ports.json
facets/firewall.json
facets/cron.json
facets/identity.json
facets/configs.json              index: path -> {mode, owner, size, mtime, sha256}
configs/etc/nginx/nginx.conf     content, at its MIRRORED real path
configs/etc/ssh/sshd_config
```

Config contents are stored at their real paths rather than under a hash-derived name. Git
deduplicates by content regardless of path, so this costs nothing, and it makes
`git -C /var/lib/rewind/store show <snap>:configs/etc/nginx/nginx.conf` a working debugging
and disaster-recovery tool for a human with no `rewind` binary available. That is worth a
great deal on a box that is already having a bad day.

Further git conventions:

- **`SnapshotID` is the commit OID.** No parallel id scheme. Abbreviated to 12 characters in
  the UI, resolved by prefix like git.
- **Commits use a fixed identity** (`rewind <rewind@localhost>`) with author and committer
  time both set to the snapshot time, so a commit is a pure function of its content and time.
- **Labels are refs** under `refs/rewind/labels/<label>`, and every snapshot inside a labelled
  window gets one. This turns "never prune a labelled snapshot" from a policy the prune code
  must remember into a reachability property that gc enforces mechanically. A policy bug can
  delete an index row; it cannot delete a reachable object.
- **The reflog on `refs/rewind/snapshots` stays enabled** — it is the recovery path in
  Decision 5 when the ref itself is damaged.
- **Nothing is ever force-updated or rewritten.** The ref only fast-forwards. Pruning moves
  the ref forward past dropped snapshots and lets gc collect what is unreachable; it never
  rewrites a commit.

### Library choice

**go-git (pure Go) and modernc.org/sqlite (pure Go).** **[derived]**

`CGO_ENABLED=0` rules out `mattn/go-sqlite3` outright — that is inherited, not chosen. The
git decision is a genuine choice: shelling out to the system `git` binary would give better
packfile gc and a battle-tested `fsck`. It is rejected because "one static binary on any
distro" and the Step 11 adoption gate (curl to meaningful diff in under three minutes on a
fresh box) are undermined by a hard runtime dependency on a package that minimal server images
do not always carry. A tool whose value proposition is "it works on the box you already have"
should not fail on a box without git.

The cost is real and stated: go-git's repacking and object-store maintenance are weaker than
C git's. Mitigations — a scheduled repack, an object-count threshold surfaced by
`rewind doctor`, and a documented escape hatch where a user *with* git installed can run
`git gc` against the store by hand, since it is an ordinary bare repository with no custom
format.

### SQLite schema

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous  = FULL;   -- correctness over throughput; we write rarely
PRAGMA foreign_keys = ON;

CREATE TABLE schema_version (
  version    INTEGER NOT NULL,
  applied_at TEXT    NOT NULL
);

CREATE TABLE snapshot (
  id          TEXT PRIMARY KEY,          -- commit OID
  parent_id   TEXT REFERENCES snapshot(id),
  taken_at    TEXT NOT NULL,             -- RFC3339 UTC
  trigger     TEXT NOT NULL,
  label       TEXT,
  session_id  TEXT REFERENCES session(id),
  machine_id  TEXT NOT NULL,
  boot_id     TEXT NOT NULL,
  schema_ver  INTEGER NOT NULL,
  status      TEXT NOT NULL              -- complete | degraded | unreadable
);
CREATE INDEX snapshot_taken_at ON snapshot(taken_at);
CREATE INDEX snapshot_session  ON snapshot(session_id);
CREATE INDEX snapshot_label    ON snapshot(label) WHERE label IS NOT NULL;

CREATE TABLE facet (
  snapshot_id TEXT NOT NULL REFERENCES snapshot(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL,
  status      TEXT NOT NULL,             -- ok | degraded | unavailable
  digest      TEXT NOT NULL,             -- sha256 of canonical encoding
  blob_oid    TEXT NOT NULL,
  item_count  INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  err         TEXT,
  PRIMARY KEY (snapshot_id, kind)
);
CREATE INDEX facet_digest ON facet(digest);

-- Item projection, keyed by FACET DIGEST rather than snapshot id.
-- An unchanged facet across 96 daily snapshots contributes rows exactly once.
-- This mirrors Decision 1's content addressing into the query layer.
CREATE TABLE facet_item (
  digest   TEXT NOT NULL,
  item_key TEXT NOT NULL,
  attrs    TEXT NOT NULL,                -- canonical JSON of Attrs
  PRIMARY KEY (digest, item_key)
) WITHOUT ROWID;
CREATE INDEX facet_item_key ON facet_item(item_key);

CREATE TABLE session (
  id             TEXT PRIMARY KEY,       -- ULID
  origin         TEXT NOT NULL,          -- auto | mark | wrap
  label          TEXT,
  opened_at      TEXT NOT NULL,
  closed_at      TEXT,
  open_snapshot  TEXT NOT NULL,
  close_snapshot TEXT
);
CREATE INDEX session_opened_at ON session(opened_at);
```

"Which ports were open on Tuesday" is then:

```sql
SELECT fi.item_key, fi.attrs
FROM snapshot s
JOIN facet f      ON f.snapshot_id = s.id AND f.kind = 'ports'
JOIN facet_item fi ON fi.digest = f.digest
WHERE s.taken_at BETWEEN ?1 AND ?2;
```

— an indexed join, no decoding, no parsing. The digest-keyed projection is the piece that
makes this affordable: without it, a year of 15-minute snapshots would store the package list
35,000 times.

`facet_item` rows are garbage-collected during prune when no surviving `facet` row references
the digest.

### Concurrency and atomicity

- **One writer at a time, enforced by `flock` on `/var/lib/rewind/lock`.** Readers do not take
  it; SQLite WAL gives them a consistent view, and git objects are immutable.
- **The lock is never held across a collector timeout.** Collection happens first and produces
  values; the lock is taken only for the write. This is a daemon rule too (Step 6).
- **Write order is: objects, then ref, then index row.** A snapshot becomes visible at the ref
  update, which is atomic. A crash before it leaves unreferenced objects that gc collects. A
  crash between the ref update and the index insert leaves a snapshot present in git and
  absent from the index — which reindex fixes, and which is the benign direction of the two.
- **A partially written snapshot is unreadable by construction**, satisfying Step 2's
  requirement without a separate mechanism.
- **Collectors never write to disk.** They return values. The store is the only package that
  touches the filesystem, apart from the revert engine's targeted, validated writes.

### Consequences

- SQLite can be deleted at any time. That is a supported recovery action, not an emergency.
- Store format changes need a migration file plus a `VERSION` bump; a binary refusing to open
  a newer store is correct behaviour and must say so in plain language.
- The store is portable: `tar` it and read it on another machine with `git`. Which is also a
  threat-model consideration — see Decision 6 on backups.

---

## Decision 5 — Failure posture: the host outranks the store, the store outranks the snapshot

### The principle

`rewind` is a diagnostic tool. A diagnostic tool that causes an outage has negative value,
and one that causes an outage on a box the operator was already worried about will end the
project. So there is a strict precedence, applied everywhere without exception:

> **Host availability > store integrity > snapshot completeness > snapshot frequency.**

Anything below sacrifices itself for anything above it, silently if necessary and loudly if
possible. There is no failure in the lower three that justifies touching the first.

### Collector failure

- A collector that returns an error, times out, or panics produces a `Facet` with
  `Status: degraded`, a redaction-safe `Err`, and whatever items it managed to gather. The
  snapshot is still written. Nothing aborts.
- Panics are recovered per goroutine in the runner. A panicking collector degrades one facet
  and cannot take the daemon down.
- Timeouts are enforced with a context and, for subprocesses, an actual kill: cancel, then
  `SIGKILL` after a short grace, then reap. A collector that ignores cancellation must not be
  able to hold the runner. The runner returns when the deadline passes regardless of whether
  the child has died.
- `Available() == false` yields `Status: unavailable`, which is distinct from degraded: a
  Debian box has no `rpm`, and that is not a fault.

**The correctness rule that goes with degradation:**

> **A degraded or unavailable facet never produces deletion changes.**

If the services collector times out and returns 40 units instead of 300, the naive set
difference says 260 services were removed. That output is worse than useless — it is a screen
of false CRITICALs that trains the operator to ignore the tool, and if it ever reached the
revert engine it would propose starting services that were never stopped. So the differ
requires `Status == ok` on **both** sides before it emits any deletion, and where a facet is
degraded on either side it reports the facet as incompletely observed for that window and
says so in the output. Additions are still reported from a degraded facet, because a thing we
observed is evidence regardless of what we missed. This asymmetry is deliberate: absence of
data is not evidence of absence, but presence of data is evidence of presence.

Step 7 gets a named test for this. It is the single most likely source of alarming wrong
output in the product.

### Disk pressure

- A **free-space floor**, default `max(1 GiB, 2% of the filesystem)`, is checked *before* a
  snapshot is written, not after.
- Below the floor: run one prune pass at the configured retention; recheck. If still below,
  enter **read-only degraded mode** — stop writing snapshots, keep serving reads, log a
  warning once per hour rather than once per attempt, and surface it prominently in
  `rewind doctor`.
- `rewind` never deletes anything outside `/var/lib/rewind` for any reason. Not logs, not
  caches, not journal files.
- `ENOSPC` mid-write: the ref is not updated, so nothing partial is visible; loose objects
  from the failed attempt are collected by gc. The daemon logs and exits 0.
- The store is size-capped independently of free space (default 2 GiB, configurable), so it
  cannot silently grow to consume a large disk. Reaching the cap triggers prune, then
  read-only degraded mode.
- A snapshot whose collected size would exceed a per-snapshot ceiling degrades the offending
  facet rather than writing it — a runaway config directory does not get to fill the store.

### Git corruption

Detected by `rewind doctor` (object walk from the ref, digest verification against the index)
and on any read failure. Recovery escalates, never skipping a rung:

1. **Index disagrees with git** → drop and rebuild `index.db` from the ref. No data loss.
2. **Individual objects unreadable, ref intact** → mark the affected snapshots `unreadable` in
   the index, exclude them from diffs with an explicit note, repack what remains. Partial
   history loss, contained.
3. **The ref itself is damaged** → walk the reflog to the last good commit and reset the ref
   to it. Snapshots after that point are lost; everything before survives.
4. **Unrecoverable** → move the store to `store.corrupt.<rfc3339>`, initialize a fresh empty
   store, log at error level, and tell the operator exactly where the old one went and how to
   inspect it.

**Rung 4 never deletes.** Quarantine and re-init, always. Disk pressure from an abandoned
quarantine directory is a problem the operator can see and solve; silently destroying the only
record of what changed on their server is not. `rewind doctor` reports quarantine directories
and their size, and removing one is an explicit operator command.

Under every rung, `rewind` exits 0 and the host is untouched.

### Lock handling

`flock` is held by the kernel and released automatically when the holding process dies, so a
lock file lying around is not evidence of a live holder and a stale lock cannot exist in the
sense that a lock *file* protocol would create. The file additionally records holder pid and
boot id **for diagnostics only**. There is no break-lock path: if the lock is genuinely held,
we wait with a timeout and then skip this snapshot. Skipping a snapshot is cheap. Corrupting a
concurrent write is not.

### Daemon and systemd posture

```ini
[Service]
Type=oneshot
Nice=10
IOSchedulingClass=idle
MemoryMax=128M
OOMScoreAdjust=750
TasksMax=64
PrivateTmp=yes
ProtectHome=yes
NoNewPrivileges=yes
SuccessExitStatus=0
```

- **`OOMScoreAdjust=750` is a design statement, not a tuning knob.** Under memory pressure the
  kernel should kill `rewind` before it kills the database the operator actually runs. We
  volunteer to go first. This requires the write path to be crash-safe at every point, which
  Decision 4's ordering already provides.
- **`MemoryMax=128M` means a huge config tree must stream, not buffer.** Facet encoding is
  incremental and per-file content never all resides in memory at once.
- **The timer's process exits 0 on any internal failure.** Snapshot failure is logged to
  journald as a structured warning; it is not an exit code. A non-zero exit would make
  `systemctl is-failed` report the box as unhealthy, which would put `rewind` into the
  operator's monitoring as a source of pages — and a monitoring tool that pages you about
  itself gets uninstalled. Non-zero exits are reserved for genuine misuse: bad arguments,
  unreadable config, a store from a newer version.
- **Nothing restarts, reloads, or repairs a host service outside an explicit
  `revert --apply`.** The daemon has no self-healing behaviours aimed at the host.

### What is explicitly out of scope here

The revert engine's failure posture — validation, drift checks, the SSH lockout guard,
per-change transactionality — is ADR-0002's subject. This ADR only fixes the rule it must
obey: a failed revert leaves the system in the state it was in before that change was
attempted, and reports precisely what did and did not apply.

### Consequences

- Degraded output is a first-class rendering concern, not an error path. Step 8 needs a way to
  say "ports were not fully observed during this window" that does not read as an alarm.
- `rewind doctor` is load-bearing infrastructure, not a convenience command. It is the entry
  point for rungs 1 through 4 and the only surface where the store's health is visible.
- Every failure rung needs a VM scenario. Step 10 already lists disk-full (S9) and git
  corruption (S10); this ADR adds that a hanging collector and a degraded-facet diff are
  required cases.

---

## Decision 6 — Threat model

### Posture

`rewind` runs as root, reads `/etc` including sudoers and SSH configuration, and keeps a
durable, indexed, timestamped history of the machine's security posture. That history is
useful to us and useful to an attacker. This section enumerates what an attacker gains and
what we do about it, and it does not overclaim.

**The store is a reconnaissance dossier.** Not "sensitive files" in the abstract — concretely,
an attacker who reads it obtains:

- Exact versions of every installed package, at every point in time: a ready-made list of
  which known vulnerabilities apply to this box today, and which patches landed when.
- The complete listening map including loopback-only services that a port scan cannot see,
  with owning process names.
- Usernames, uids, shells, group membership, sudoers membership, and SSH key fingerprints —
  which identify *which keys* grant access even though the key material is absent.
- Config file contents: internal hostnames, upstream addresses, database names, paths,
  virtual host layouts.
- A change history that reveals when the box is administered and what the operator was doing.

Everything below follows from taking that inventory seriously.

### Adversaries and mitigations

**A1 — Local unprivileged user who can read the store.**
Gains the dossier above. Mitigations: `/var/lib/rewind` is `0700 root:root`, files `0600`;
no group readability at any level; `rewind` **refuses to start** if the store directory has
group or other permissions, is not owned by root, or is a symlink, and says why; store writes
use `O_NOFOLLOW` and verify the target is a regular file; `rewind doctor` asserts modes and
fails loudly on drift, because permissions drift from backups, `rsync`, and helpful scripts.
Nothing is ever written under a world-readable path — no `/tmp` staging, no `/var/log` output;
staging is `/var/lib/rewind/tmp` and `PrivateTmp=yes` in the unit.

**A2 — Local user who can write the store.** *This is the sharp one.*
Beyond forging history to hide activity ("nothing changed"), a writable store is a **root-write
amplifier through the revert path**: an attacker who plants content in a stored config blob and
waits for an operator to run `rewind revert --apply` has arranged for root to write their
content to `/etc`. The store is therefore a privileged input, and the revert engine treats it
as untrusted data even though it is our own.
Mitigations: the mode enforcement above (A2 requires A1 to have failed first); the drift check,
which refuses to apply when current state does not match the recorded target; validation before
reload, so a poisoned config must survive `nginx -t`, `sshd -t`, `visudo -c` before any service
sees it; `REFUSED` reversibility, which makes `/etc/passwd`, user deletion, and package
downgrades unreachable from the revert path entirely; the absence of any "revert everything"
flag, so every applied change was individually named by a human; and optional signatures below.
ADR-0002 owns the detail; this ADR fixes the threat that motivates the rails.

**A3 — Root-equivalent attacker.**
Gains everything, including the ability to delete the store, edit history, and disable the
timer. **`rewind` is not a defense against root and must never be marketed as one.** Its honest
value against this adversary is evidentiary and probabilistic: an attacker who is careless,
automated, or unaware of `rewind` leaves a diff, and many are. An attacker who is aware and
deliberate erases it. Real tamper-evidence requires the record to leave the box, which means a
network dependency — flatly excluded from the OSS core by the locked table. Off-box append-only
replication is named here as **v2 and out of scope**, and the README states the limitation
plainly rather than letting a buyer infer a property we do not have.

**A4 — Someone who reads a backup of the box.**
The store is a tarball of the machine's security posture and it rides along in every backup,
snapshot, and disk image. This is not a hypothetical secondary concern — it is *the* reason the
never-store-secret-values rule is structural rather than a matter of policy. If we stored
plaintext secrets, every existing backup process on every customer machine would quietly become
a secret exfiltration channel with a year of retention. Mitigations: Step 5's redaction boundary
(metadata and value hashes only, never values), the planted-secrets CI gate that makes a
regression a build failure, and `rewind doctor --show-redactions` so an operator can audit what
we would store *before* trusting us with it.

**A5 — Hostile input to a collector.**
An attacker who controls a filename, a unit name, or a file under a watched path can attempt to
exhaust memory or disk (a 40 GB file in `/etc/nginx/`), block a collector forever (a FIFO or a
device node where a config is expected), escape the allowlist (a symlink from
`/etc/nginx/sites-enabled/` to `/root/.ssh/id_rsa`), or inject through a shell.
Mitigations: per-file size cap (default 1 MiB; larger files are recorded as metadata only, which
is the same treatment secrets get); a per-facet total cap; `O_NOFOLLOW` plus an `fstat` regular-
file check plus `O_NONBLOCK` before reading anything; symlinks are recorded as links and never
followed outside the allowlist; every subprocess is `os/exec` with explicit argv and no shell,
ever; and all collected text is treated strictly as data — no path is interpreted, no template
is executed over it.

**A6 — Injection through our own output.**
We render attacker-influenceable text (config contents, unit names, package descriptions) into
a terminal, and increasingly into the context of an AI agent that is reading `rewind diff`.
Raw ANSI escape sequences in terminal output are a real and long-standing vulnerability class —
they can rewrite the visible line, hide text, or in some terminals trigger responses.
Mitigations: every rendered string passes a sanitizer that strips or escapes control characters
and escape sequences; colour is applied by us, after sanitization, never passed through;
`--json` output is JSON-escaped by construction and is the recommended surface for programmatic
consumers. Step 8 owns the sanitizer; this ADR makes it mandatory rather than optional.

**A7 — The apt hook.**
`DPkg::Post-Invoke` causes our binary to run as root inside every package transaction, which
makes it both a persistence-adjacent surface and an availability risk for `apt` itself.
Mitigations: hook installation and removal are explicit commands, never silent, per the locked
table; the hook line is a fixed argv with no shell interpolation; the hook is written to invoke
`rewind` such that **any failure or absence of the binary cannot fail the package transaction** —
a broken `rewind` must never leave `dpkg` in a half-configured state; and the hook file's
contents are themselves under the configs allowlist, so tampering with it shows up as a change.

### Signed snapshots (optional, off by default)

Mechanism: an ed25519 detached signature over the snapshot manifest digest, stored as a git
note or a sidecar ref; `rewind verify` walks the ref and reports the first snapshot whose
signature is absent or invalid.

Honest limits, documented next to the feature and not only in an ADR: a root attacker who can
read `/etc/rewind/signing.key` can forge signatures, so **on-box key storage makes the feature
tamper-*apparent* against A2 and worth nothing against A3.** It becomes meaningful only when the
private key lives somewhere the box cannot reach — signing on an external host, or a TPM-bound
key where the attacker can sign only while resident. v1 ships the mechanism, the verify command,
and that paragraph. Default off, because a security feature whose limitations are not understood
is worse than its absence.

### Non-mitigations, stated so nobody assumes them

- No protection against a root attacker, as above.
- No integrity guarantee for the box itself. `rewind` observes; it is not `AIDE` and does not
  claim file integrity monitoring across the whole filesystem.
- No detection of in-memory-only compromise, kernel modules, or anything that does not manifest
  in a collected facet.
- No network means no alerting. `rewind` cannot tell you something happened; it can only answer
  when you ask. Alerting requires the v2 control plane and is a conscious trade for the privacy
  posture, which the README states in "What it does NOT do".

### Consequences

- Mode and ownership checks are startup-blocking, and `rewind doctor` surfaces them. A tool
  that silently ran with a world-readable store would be worse than not running.
- The output sanitizer is a security control with a test, not a formatting nicety.
- Every new collector that reads file contents must route through the Step 5 redactor and the
  size/`O_NOFOLLOW` guards. This is the rule future sessions are most likely to breach by
  accident, so it is repeated in `.claude/rules/collectors.md` and `.claude/rules/secrets.md`.

---

## Consequences in summary

**What this architecture buys.** Snapshots that are independently readable and cheap to diff at
any distance. Retention that is a ref update rather than a history rewrite. A single source of
truth with a mechanical recovery story for its index. Changes that are typed all the way from
collection to narration to revert, with severity and reversibility declared in one table. A
daemon that degrades along a stated precedence ordering and volunteers to be killed first. A
store whose worst-case disclosure is a reconnaissance dossier rather than a credential dump.

**What it costs.** Collectors carry the modelling burden — designing keys and attribute
vocabularies is the expensive part of adding one. String-only attributes push formatting into
collectors. Full capture needs scheduled repacking to stay compact. Pure-Go git gives up C git's
maturity in object-store maintenance. Derived sessions are occasionally wrong at the edges in a
way an explicit `wrap` never is.

**What was deliberately not decided here.** The `ChangeKind` taxonomy's full contents (Step 7 —
this ADR fixes only its shape, its append-only rule, and where severity lives). The redaction
heuristics and the watched-path allowlist (Step 5 — this ADR fixes only that a boundary exists
and that all content routes through it). Every revert safety rail (ADR-0002, Step 9). Narration
templates and voice (Step 8).

---

## Compliance checklist

Each rule below is inherited by the step named. A change that violates one is rejected on that
basis alone, regardless of test coverage.

| # | Rule | Enforced in |
|---|---|---|
| 1 | Snapshots are full captures. No delta chains, ever. | Step 2 |
| 2 | One canonical encoder; volatile fields live in `Meta` and stay out of the digest. | Step 2, 3 |
| 3 | Sessions are derived from activity; explicit windows override; nothing under `internal/` may depend on a vendor hook. | Step 6 |
| 4 | We report what changed during a window, never who did it. | Step 8 |
| 5 | Collectors emit typed items with stable keys and string-only attrs. No text diffing. | Steps 3, 4, 5, 7 |
| 6 | `ChangeKind` is append-only; severity and reversibility live in `model.Kinds` and nowhere else. | Step 7 |
| 7 | Git is the source of truth; `index.db` is rebuildable from it by `doctor --reindex`. | Step 2 |
| 8 | Write order is objects → ref → index row. Nothing partial is ever visible. | Step 2 |
| 9 | Only `internal/store` writes to disk (plus `internal/revert`'s validated targeted writes). Collectors return values. | Steps 2, 3 |
| 10 | Host availability > store integrity > snapshot completeness > snapshot frequency. | Step 6 |
| 11 | A degraded or unavailable facet never produces deletion changes. | Step 7 |
| 12 | Snapshot failure logs and exits 0. Non-zero exits are for misuse only. | Step 6 |
| 13 | A corrupt store is quarantined, never deleted. | Step 2, 11 |
| 14 | Store is `0700`/`0600` root-owned; startup refuses anything looser. | Step 2 |
| 15 | Never store secret values. Metadata, key names, and value hashes only. | Step 5 |
| 16 | Subprocesses use explicit argv. No shell strings, anywhere. | Steps 3, 4 |
| 17 | File reads use `O_NOFOLLOW`, a regular-file check, and a size cap. | Steps 4, 5 |
| 18 | All rendered strings are sanitized of control and escape sequences. | Step 8 |
| 19 | Zero network in the OSS core. No telemetry, no phone-home, no outbound anything. | All |
| 20 | Deviating from any of the above requires a superseding ADR, not a code comment. | All |
