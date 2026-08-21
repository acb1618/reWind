# rewind

A single-binary Linux daemon that snapshots server system state, shows in plain language what
changed after an AI agent (or anything else) touched the box, and reverts it safely.

Go 1.23+, `CGO_ENABLED=0`, one static binary.

## Rules index

Read the rule file for a domain before writing code in it.

- [`.claude/rules/architecture.md`](.claude/rules/architecture.md) — snapshot model, session
  boundaries, domain model, storage, failure posture, security invariants. Condensed from
  [`docs/adr/0001-core-architecture.md`](docs/adr/0001-core-architecture.md).
- [`.claude/rules/go-style.md`](.claude/rules/go-style.md) — no panic outside `main`, wrap
  errors with `%w`, table-driven tests, no naked returns, document every exported symbol.
- [`.claude/rules/storage.md`](.claude/rules/storage.md) — the store is the only thing that
  touches disk, every write is atomic (objects → ref → index row), schema changes need a
  migration file, `Prune` is index-only.
- [`.claude/rules/collectors.md`](.claude/rules/collectors.md) — the `Collector` interface,
  the timeout rule, the degrade-don't-fail rule, the no-shell-strings rule, and the
  fixture-testing pattern.
- [`.claude/rules/secrets.md`](.claude/rules/secrets.md) — the redaction boundary, the
  allowlist/deny precedence, what may be stored, and the rule that every collector touching
  file contents routes through the same redactor. **Read this one first.**
- [`.claude/rules/diff.md`](.claude/rules/diff.md) — the ChangeKind taxonomy is append-only,
  severity and reversibility come only from `model.Resolve`, attribute significance is
  three-valued, and a degraded facet never produces deletions while an unavailable one
  produces nothing at all.
- [`.claude/rules/daemon.md`](.claude/rules/daemon.md) — the trigger set, why only the fsevent
  trigger gets a persistent process, the always-exit-0 failure posture, resource ceilings, and
  the rule that vendor hook integrations live only in `docs/`.
- [`.claude/rules/voice.md`](.claude/rules/voice.md) — the four voice rules every user-facing
  string in the project must follow, verbatim, and where they're enforced today.
- [`.claude/rules/revert.md`](.claude/rules/revert.md) — the eight revert safety rails
  verbatim, what holds each one, and the paths revert is permitted to write. Condensed from
  [`docs/adr/0002-revert-safety.md`](docs/adr/0002-revert-safety.md). **A change that
  weakens any rail is rejected regardless of test coverage.**
- [`.claude/rules/testing.md`](.claude/rules/testing.md) — the ten real-VM scenarios in
  `test/vm`, the rule that every new `ChangeKind` needs a matching one, and the CI gate names
  (`vm-integration`, `24h-soak`).

## Non-negotiables

These outrank convenience, test coverage, and any individual feature. A change that weakens
one is rejected on that basis alone.

- **No network calls.** Zero by default: no telemetry, no phone-home, no cloud dependency in
  the OSS core. Not "off by default" — absent.
- **No plaintext secrets.** Secret values are never stored. Path, mode, owner, size, mtime,
  key names, and value hashes only. Any collector touching file contents routes through the
  redactor — `redact.Apply` for whole files, `redact.RedactText` for a single line. See
  [`.claude/rules/secrets.md`](.claude/rules/secrets.md); the `secret-gate` CI job enforces
  it and removing that job requires a superseding ADR.
- **No whole-system reverts.** Revert is dry-run by default and selective by default. There is
  no "revert everything" flag in v1. Package downgrades and `/etc/passwd` edits are refused.
  All eight rails are hard rules in [`.claude/rules/revert.md`](.claude/rules/revert.md); the
  `revert-rails` CI job is their gate, and weakening one needs a superseding ADR.
- **No vendor-specific hook dependency.** Nothing under `internal/` may import or assume a
  Claude Code, Cursor, or any other agent hook. Those live in `docs/` as optional wrappers and
  the product is fully useful without them.
- **Daemon failure must never affect host availability.** Host availability outranks store
  integrity, which outranks snapshot completeness, which outranks snapshot frequency. Snapshot
  failure logs and exits 0.

## Working agreement

- One step of `BUILD-PLAN-rewind.md` per session. Do not chain steps.
- Each step writes its own rules file and adds one line to the index above. This file stays
  lean — it indexes, it does not explain.
- Deviating from an ADR requires a superseding ADR, not a code comment.

## Release

Packaging targets: `curl -fsSL .../install.sh | sh` (`packaging/install.sh`, checksummed
against `dist/checksums.txt`), a `.deb` via nfpm (`packaging/nfpm.yaml`, built by `make deb`),
a static tarball per architecture (`make dist`), and a Homebrew formula
(`packaging/homebrew/rewind.rb`) for driving a remote box from a Mac. `rewind init` is the
first command a stranger runs after any of these — it must print exactly what it will watch,
what it never stores, and where data lives, and wait for confirmation before writing anything.
Every user-facing string, error messages included, must pass `.claude/rules/voice.md` before
it ships — that pass on the `cmd/rewind` surface happened in Step 11; a full internal-error-
string audit of `internal/store`/`internal/diff`/`internal/model`'s should-never-happen
invariant messages is still open, since several bubble to a user unmodified through cobra's
default error printing and several are asserted on by existing tests.

## Launch

The decision to build the paid tier — or not — is pre-committed in
[`docs/go-no-go.md`](docs/go-no-go.md): three thresholds, their operational
definitions, the stop rule, and the kill condition, written before the first public
post so they cannot be rationalised after it. Measured weekly by `scripts/gonogo.sh`
into `docs/go-no-go-measurements.csv`; the day-90 verdict is **read off that file**,
not recalled. Amendments are appended as new dated sections — the original thresholds
are never edited.

Launch assets live in `docs/launch/` ([`sequence.md`](docs/launch/sequence.md) is the
order and its blocking prerequisites). They use `{{NAME}}` pending the name check and
`{{DATA:...}}` for anything that must come from the 30-day agent soak
(`test/vm/agentsoak*.go`, gated behind `REWIND_VM_AGENTSOAK=1`, deliberately separate
from `TestSoak_24Hour`, which is a CI gate and must stay one). **No number reaches a
public post that was not extracted from a real store, and nothing from that store is
published before `test/vm/secrets_scan.go` has been run over it.** Every launch string
passes `.claude/rules/voice.md` — marketing copy is not an exemption.
