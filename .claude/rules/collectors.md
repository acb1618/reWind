# Collector rules

- `internal/collect.Collector` is the whole contract: `Kind() model.FacetKind`,
  `Collect(ctx) (model.Facet, error)`, `Available() bool`. `Run` calls
  `Available()` first and only calls `Collect` when it's true; when it's false
  the facet is `FacetUnavailable` with no `Collect` call at all — this is not
  a fault, so it costs nothing.
- **Several collectors may claim the same `Kind()`** — `DpkgPackagesCollector`
  and `RPMPackagesCollector` both produce `model.FacetPackages` — and `Run`
  resolves the kind by **availability**, not by slice position: the one
  available collector produces the facet, and the kind is reported
  `FacetUnavailable` only when none of its collectors is available. Two
  *available* collectors for one kind is a wiring bug with no correct answer,
  so the facet degrades with an explicit error and neither runs. Never let
  `Run` pick one — silently returning dpkg's inventory on a box that also has
  rpm would read downstream as one removal per package.
- Every collector gets a hard per-collector timeout (`DefaultTimeout`, 5s,
  overridable per `Run` call) and all collectors in a `Run` call execute in
  parallel, each under its own `context.WithTimeout`. `Run` never blocks past
  that timeout even when a collector ignores `ctx` cancellation — it stops
  waiting on the abandoned goroutine and reports a timeout facet instead. A
  well-behaved exec-based collector still gets killed promptly because
  `exec.CommandContext` ties the subprocess lifetime to `ctx`.
- Degrade, don't fail: a collector that returns an error, panics, or times
  out yields `FacetDegraded` with a human-readable `Err`, never an aborted
  snapshot and never a crashed daemon. `Run` recovers panics itself. Partial
  data survives a partial failure — e.g. the services collector still
  reports whatever `list-unit-files` gathered when `list-units` fails, and
  the packages collector still reports dpkg data when snap or flatpak fails.
  Use `buildFacet` (collector.go) to get this sorting/digest/status wiring
  for free instead of reimplementing it per collector.
- No shell strings, ever. Every subprocess goes through the `execFunc`
  indirection (`exec.go`), which is `os/exec.CommandContext` with an explicit
  argv — never `sh -c` or string concatenation into a command line.
- Fixture-testing pattern: collectors take `exec execFunc` and
  `lookPath lookPathFunc` fields (not the package-level `exec.LookPath` /
  `os/exec` calls directly), defaulted to the real thing by the `NewX`
  constructor. Unit tests construct the struct literal directly with a
  fixture-backed `execFunc` (see `testutil_test.go`'s `fixtureExec`/`argKey`)
  reading committed files under `testdata/`. No unit test shells out; only a
  future integration/VM test layer does that.
- A stubbed collector (see `packages_rpm.go`) still fully implements the
  interface — `Available() bool` returns `false` with a `// TODO(...)`
  explaining what's missing, and `Collect` returns an explicit error rather
  than a silently-empty facet, in case something calls it directly instead of
  through `Run`.
- Every collector that touches file **contents** routes them through
  `internal/redact` — `redact.Apply` for a whole file, `redact.RedactText`
  for a single line going into an item attribute. `configs.go` (whole
  files), `identity.go` (sudoers content), and `cron.go` (commands) all
  do. No collector decides for itself that a value is safe to record.
  `.claude/rules/secrets.md` is the contract; read it before writing a
  collector that opens a file.
- File metadata (mode, owner, size, mtime, a symlink's target) comes
  from the injectable `statFunc` (`file.go`, defaulted to `realLstat`),
  never from `os.Lstat` directly — `readFileFunc`/`readDirFunc` expose
  no metadata at all. It lstats, so a symlink reports itself rather
  than its target, and returns the package-local `fileMeta` so
  `syscall.Stat_t` never leaks into a fixture. Stub it with
  `fixtureStat` exactly as `execFunc` and `readFileFunc` are stubbed.
- Owner is recorded as numeric `uid`/`gid`, never as a name. Resolving
  names through `/etc/passwd` would make *renaming a user* change every
  file item on the box. Names are a rendering concern.
- `buildFacet` validates its own output and degrades rather than
  returning an invalid facet. That is not belt-and-braces: a duplicate
  `ItemKey` fails `ValidateSnapshot` inside `store.Put`, which would
  lose the whole snapshot — every other facet included — because one
  collector emitted two items with the same key.
- A collector that can overrun its budget must stop on its own and
  return partial results with a degraded status, and must **never**
  return a non-nil error to do it. `Run` converts a returned error, and
  a hard timeout, into an item-less facet; for `configs` an item-less
  facet later reads as "every config file was deleted". See
  `softDeadline` in `configs.go`.
- No unit test in `internal/collect` touches real disk. The single
  sanctioned exception in the codebase is `test/secretgate`, which
  needs real syscalls to exercise `O_NOFOLLOW`, `O_NONBLOCK`, symlink
  refusal, and FIFO refusal — none of which an in-memory fixture can
  demonstrate.
- File-reading collectors (`cron.go`, `identity.go`) never call `os.Open` or
  `os.ReadFile` directly: every read goes through `safeReadFile` (`file.go`),
  which is `O_NOFOLLOW` + a regular-file check + a size cap, and every
  directory listing goes through the injectable `readDirFunc`. Same
  fixture-testing discipline as `execFunc`: collectors take `readFile
  readFileFunc` / `readDir readDirFunc` fields, defaulted to
  `safeReadFile`/`realReadDir` by the `NewX` constructor, stubbed in tests via
  `fixtureReadFile`/`fixtureReadDir` — no unit test touches real disk. A
  missing file or directory (`os.ErrNotExist`) is not a collection failure;
  it's "nothing here," handled by each collector's `readOptional`/
  `readOptionalDir` helper.
- The firewall collector emits a `fw:policy:<backend>:<table>:<chain>`
  item per chain that declares a default policy, alongside the rule
  items. This is load-bearing rather than completeness for its own
  sake: a default policy moving to `accept` is the widest-open change
  a firewall can make, and no rule item moves when it happens. The
  value is lowercased so the severity table can match one exact value.
- The ports collector's loopback/private/PUBLIC bind classification
  (`classifyBindAddr`) is load-bearing, not cosmetic: the diff engine's
  severity for a newly-opened port comes from this classification, so
  changing what counts as "public" changes what gets escalated later.
- The identity collector reads `/etc/sudoers` **and** `/etc/sudoers.d/*`,
  and keys both by full path (`identity:sudoers:/etc/sudoers`,
  `identity:sudoers:/etc/sudoers.d/app`). The main file is what `visudo`
  edits, so leaving it out made the CRITICAL `identity.sudoer_*` kinds
  unfireable for the most direct privilege change on the box. Full-path
  keys are what keep `/etc/sudoers` from colliding with a drop-in named
  `sudoers`; the diff's display is the key minus its prefix, so nothing
  reconstructs a directory prefix.
- The identity collector's redaction is a security invariant, not a style
  choice: `parsePasswd` structurally never captures the password field (real
  hashes live in `/etc/shadow`, which nothing in this codebase reads), and
  `parseAuthorizedKeys` discards the base64 key blob immediately after
  hashing it into an OpenSSH-style `SHA256:` fingerprint — the raw key bytes
  never reach an `Attrs` value. Any change to either function must keep
  `TestIdentityCollector_NeverEmitsSecretMaterial` (`identity_test.go`)
  passing; that test plants a fake password hash and fake key material and
  asserts neither string appears anywhere in the collected facet.
