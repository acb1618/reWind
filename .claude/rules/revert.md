# Revert rules

**These are not guidelines. A change that weakens any rail below is rejected regardless of
test coverage.**

Condensed from `docs/adr/0002-revert-safety.md`, which argues each rail and names the
failure it prevents. Rationale lives there; obligations live here. `internal/revert` is the
only package in this codebase that writes outside `/var/lib/rewind`, and it does so as root
using content that came out of a git repository — ADR-0001 threat **A2**.

## The eight rails, verbatim

1. **DRY RUN BY DEFAULT.** `rewind revert` prints what it would do. Nothing happens without
   `--apply`.
2. **SELECTIVE BY DEFAULT.** Revert operates on chosen change IDs
   (`rewind revert --change 3,7 --apply`). There is no "revert everything" flag in v1. None.
3. **PRE-REVERT SNAPSHOT.** Always snapshot immediately before applying, labelled
   "pre-revert". A revert is itself an event we can undo.
4. **DRIFT CHECK.** If current state no longer matches the state recorded at the target
   snapshot, refuse and explain, unless `--force`.
5. **REVERSIBILITY GATE.** REFUSED kinds are never applied — package downgrades, user
   deletion, `/etc/passwd` edits. Report them with manual instructions instead.
6. **VALIDATE BEFORE RELOAD.** Config reverts must pass the service's own checker before the
   service is touched: `nginx -t`, `sshd -t -f <file>`, `caddy validate`,
   `systemd-analyze verify` for units, `visudo -c -f` for sudoers. Validation failure aborts
   that change and leaves the file as it was.
7. **SSH LOCKOUT GUARD.** Any change touching sshd_config, sshd_config.d, the firewall, or
   authorized_keys applies behind a confirmation timer: apply, then require `rewind confirm`
   within 60 seconds or automatically roll back. Implemented as a systemd transient timer so
   it survives the CLI process dying — which is exactly what happens when you lock yourself
   out.
8. **TRANSACTIONAL PER CHANGE.** Each change either fully applies or fully doesn't. On
   partial failure across a set, stop, report precisely what applied, and do not continue.

## How each rail is held, and what may not change

- **Rail 1 is structural, not a flag.** `Prepare` and `Apply` are separate functions and
  every effect goes through `Host`. Never add a `dryRun bool` that threads through the
  executors; that is the shape this was written to avoid.
- **Rail 2 lives in `selectChanges`, not in the CLI.** The command line checks it too, for
  the error message. Never add a `Select` sentinel meaning "all", and never add a flag named
  `--all`, `--everything`, `--full`, or shorthand `-a`. `TestRail2_NoRevertEverythingFlag`
  scans the flag set for exactly this.
- **Rail 3 has no default Snapshotter.** A nil one is an error, so no zero value can become
  a path with no snapshot. A snapshot failure aborts; it is never logged and swallowed.
- **Rail 4 compares through `diff.SignificantlyChanged`.** Never compare all attributes:
  a config item's `storage` flipping to `metadata` is rewind's own byte budget, not the
  machine changing. A degraded or unavailable facet yields no drift finding, for the same
  reason it yields no deletions.
- **`--force` skips the drift check and nothing else.** It does not weaken rails 5, 6, 7 or
  8, and no rail may be made conditional on it. Its help text states the limit; keep it
  there.
- **Rail 5 calls `model.Resolve` and ignores `Change.Reversibility`.** A change may have
  come out of the store, and a record claiming a user deletion is "safe" must not be
  believed. Never "optimise" this by reading the field.
- **Three outcomes, not two.** `Refused` (the taxonomy says no) and `Unsupported` (we have
  not built it) mean different things to an operator. Every unsupported kind carries a
  reason string; `TestRail5_EveryKindIsPlannable` fails the build if a kind is neither
  refused, executable, nor listed.
- **Rail 6: a configured checker that is not installed aborts the change.** It never
  degrades into "no checker, carry on". A path with no checker is restored without one and
  the plan says so out loud.
- **Rail 6: prefer a candidate check.** Where a checker accepts a file argument, validate
  before installing. Only `nginx -t` and `apachectl configtest` use install-check-restore,
  because neither can test a file that is not in place.
- **Rail 7: if the timer cannot be armed, the change does not happen.** Applying unguarded
  is never the fallback. Check armability *before* the first mutation, arm *after*.
- **Rail 7: the undo record is written before the action it reverses.** A process killed
  between recording and acting leaves a harmless no-op; killed the other way it leaves an
  sshd_config nobody can log in through and no record of what was there.
- **Rail 7: the journal is data, and `replayUndo` is the single implementation.** In-process
  unwinding and the timer's out-of-process rollback go through the same function, so the
  path that only runs when an operator is locked out is not the one that never gets
  exercised. Never add a second rollback mechanism.
- **Rail 8: `replayUndo` continues past a failure and collects them.** That is the opposite
  of the forward rule, deliberately. It also runs file operations first and reloads last,
  once per service.
- **A change that failed and could not be put back gets `StatusIncomplete`.** Never fold it
  into an ordinary failure.

## What revert may write

Every write target passes `guardPath` before the file is opened, **and again on the way back
out during a rollback** — a path that was safe to change is not automatically still safe to
change back. Absolute, `path.Clean`-stable, no traversal, not a symlink, not reached through
one at any level of its ancestry, and inside the domain its executor declares:

| Executor | May write |
|---|---|
| configs | `collect.DefaultWatchPaths` ∪ `configs.watch`, minus `configs.deny` |
| sudoers | `/etc/sudoers`, `/etc/sudoers.d/<name>` with no separator in the name |
| cron | `/etc/crontab`, `/etc/cron.d/<name>`; personal crontabs via `crontab -u`, never the spool |
| ssh keys | `<recorded home>/.ssh/authorized_keys{,2}` for that one account |

**Revert can never write anywhere rewind was not already allowed to read.** A `deny` rule
stops a write as well as a read. Adding a domain means adding a `domain` implementation and
a `domainRef` name — never widening an existing one to fit a new executor.

## Inherited rules, not restated here

- `.claude/rules/secrets.md` — a redacted or unstored config is REFUSED. The kind table
  expresses this for configs and sudoers; **cron commands are checked per item in the
  executor**, because the kind table cannot express it there and most cron commands hold no
  secret.
- `.claude/rules/architecture.md` — subprocesses are `os/exec` with explicit argv, never a
  shell string; all file reads are `O_NOFOLLOW` plus a regular-file check plus a size cap;
  every rendered string is sanitized.
- `.claude/rules/voice.md` — every user-facing string, error messages included.

## Deliberate deviations, recorded in ADR-0002

- **`/var/lib/rewind/pending` widens the storage rule.** `internal/revert` writes rollback
  journals there, mode 0700. Not `/run` (a tmpfs erases them exactly when needed), not
  `/tmp` (they hold the previous contents of sshd_config), not git (they are not snapshot
  data).
- **The `pre-revert` label ref is a moving pointer.** Each revert repoints it, so older
  pre-revert snapshots become prunable while the index still lists them all.

## What the tests are for

- `rails_test.go` — one named test per rail, each proving the rail **blocks** the dangerous
  thing. A test that only shows the happy path would stay green if the rail were deleted;
  every one of these was checked by removing its guard and confirming it goes red.
- `TestRail5_EveryRefusedKindIsRefused` iterates the whole `model.Kinds` table.
  **`go tool cover` cannot express this gate** — the same reason
  `.claude/rules/diff.md` gives for the severity table. Iterate the table, do not trust the
  percentage.
- `TestRail5_EveryKindIsPlannable` is the completeness gate a future kind must satisfy.
- `paths_test.go` — the threat A2 test, with a negative control so it cannot rot into
  refusing everything.
- `host_disk_test.go` — the one place in this package that touches real disk, for the same
  reason `test/secretgate` does: `O_NOFOLLOW`, the regular-file check, and atomic rename are
  properties of real syscalls.
- Step 10's S1, S3, S6 and S7 are the real proof of rails 6 and 7. Unit tests are the gate;
  a VM losing and regaining SSH is the evidence.
