# ADR 0002 — Revert safety

- **Status:** Accepted
- **Date:** 2026-08-21
- **Scope:** `internal/revert`, `rewind revert`, `rewind confirm`, `rewind rollback`. Step 10's VM scenarios S1, S3, S6 and S7 verify it end to end.
- **Related:** ADR-0001 (core architecture — this document inherits it and may not contradict it), `BUILD-PLAN-rewind.md` Step 9, `.claude/rules/revert.md` (the enforceable digest), `.claude/rules/secrets.md` (inherited, not restated).

---

## Context

Everything rewind has built so far observes. Collectors read, the store records, the
differ compares, the narrator explains. Nothing writes to the machine.

This is the component that writes to the machine, as root, using content that came out of
a git repository. ADR-0001 already named the threat that makes that dangerous:

> **A2 — Local user who can write the store.** *This is the sharp one.* Beyond forging
> history to hide activity, a writable store is a root-write amplifier through the revert
> path: an attacker who plants content in a stored config blob and waits for an operator to
> run `rewind revert --apply` has arranged for root to write their content to `/etc`.

And it fixed the single rule this document has to satisfy:

> A failed revert leaves the system in the state it was in before that change was
> attempted, and reports precisely what did and did not apply.

There is also a plainer risk that has nothing to do with an attacker. The operator running
this command is, by definition, in a bad moment — something changed their machine and they
want it back. They will be in a hurry. They may be on a phone. They may be reverting an
sshd_config through the SSH session that config controls. A revert engine that is merely
*usually* right is worse than no revert engine, because the failure lands on somebody who
had already decided to trust it.

Eight rails follow. Each names the failure it prevents, because a rail whose failure mode
nobody can state is a rail that gets optimised away in a year.

---

## The rails

### Rail 1 — Dry run by default

`rewind revert` prints what it would do and changes nothing. Only `--apply` acts.

**Mechanism.** Not a flag threaded through the engine. `Prepare` and `Apply` are separate
exported functions, and every effect on the machine goes through the `Host` interface.
`Prepare` calls only its reading methods, so there is no code path from planning to a
write for a future refactor to switch on by accident.

**Failure prevented.** An operator types a command to find out what it would do, and it
does it. This is not hypothetical carelessness — it is the reason `terraform plan` exists
as a separate verb from `terraform apply`.

**Test.** `TestRail1_PlanningMutatesNothing` plans every executor's kind against a `Host`
whose every mutating method calls `t.Fatal`. `TestRail1_ApplyIsOffByDefault` asserts the
flag's default.

### Rail 2 — Selective by default

Changes are named individually, by the numbers `rewind diff` printed. There is no flag
that reverts everything, and no value of `Options.Select` that means everything: an empty
selection is `ErrNoSelection`, not an instruction.

**Mechanism.** Enforced in `selectChanges`, not at the command line, so no future caller of
the package can reach a whole-machine revert by passing an empty slice. The command line
enforces it a second time, to give an operator a sentence rather than an error type.

**Failure prevented.** "Revert everything" is the operation that turns a bad afternoon into
a rebuilt machine. Reverting a config edit is a small act; reverting fourteen changes
across services, firewall rules and cron at once is a migration, performed by a tool, with
no review of what was in it. ADR-0001's mitigation list names its absence explicitly: "the
absence of any 'revert everything' flag, so every applied change was individually named by
a human".

**Test.** `TestRail2_SelectionIsRequired`, `TestRail2_UnknownChangeIsRefused`, and
`TestRail2_NoRevertEverythingFlag`, which walks the command's flag set for anything named
`all`, `everything`, `full`, `whole` or shorthand `-a`. That last one exists because this
rail will be broken, if it is broken, by a helpful convenience flag in a diff that looks
kind.

### Rail 3 — Pre-revert snapshot

A full snapshot is taken immediately before anything changes, labelled `pre-revert` and
triggered as `pre_revert`. **If it cannot be taken, the revert does not start.**

**Mechanism.** `Snapshotter.Take` runs before the first host mutation. There is no default
Snapshotter — a nil one is an error — so there is no zero value that could quietly become
a path with no snapshot.

**Failure prevented.** A revert that turns out to be the wrong revert. The operator now
wants the state they had ten seconds ago, and if rewind did not record it, nothing did.
Refusing to start when the snapshot fails follows from the same reasoning: a revert nobody
can undo is not one to begin.

**Consequence, stated rather than fixed.** `store.Put` writes `refs/rewind/labels/pre-revert`,
and that ref is the pruning guard. Each revert repoints it, so older pre-revert snapshots
become prunable while the SQLite index still lists them all
(`ListFilter{Label: "pre-revert"}`). Keeping every pre-revert snapshot unprunable forever
is a retention decision, not a safety one, and belongs with whatever revisits retention.

**Test.** `TestRail3_SnapshotPrecedesAnyChange` asserts *ordering* — the snapshotter records
how many mutations had happened when it ran, and the answer must be zero — rather than
merely asserting that both things happened. `TestRail3_SnapshotFailureAbortsApply` and
`TestRail3_ApplyWithoutSnapshotterRefuses` cover the refusals.

### Rail 4 — Drift check

If the machine no longer looks the way the changes left it, rewind refuses and says which
subject moved. `--force` overrides.

**Mechanism, in two layers.** The first compares every selected change's `After` against
the facets the pre-revert snapshot just collected — one collection serving both rails, so
the check runs against exactly the state recorded as recoverable. The second re-reads the
file's bytes immediately before overwriting them.

The comparison goes through `diff.SignificantlyChanged`, which wraps the differ's own
significance table rather than comparing every attribute. This is load-bearing: a config
item's `storage` flips from `content` to `metadata` when rewind's byte budget ran out on
one run, while the file is byte-identical. Refusing on that would be rewind blocking a
revert over a change it invented about itself — the same failure `.claude/rules/diff.md`
warns about on the reporting side. A degraded or unavailable facet yields no drift finding
at all, for the same reason it yields no deletions: absence of data is not evidence.

**Failure prevented.** Two, one per layer. An operator fixed the problem by hand an hour
ago, and the revert throws their fix away. Or an operator is editing the same file in
another terminal right now, and the write lands between their read and their save.

**What `--force` does not do.** It skips the drift check and nothing else. It does not
weaken the reversibility gate, configuration validation, the lockout guard, or per-change
transactionality, and it cannot be made to — those are not conditioned on it anywhere in
the code. The flag's own help text says so, because an operator reaching for `--force` is
in a hurry and that text is the last place they might learn it.

**Test.** `TestRail4_DriftRefusesWhenLiveStateMoved` has one subtest per layer. That split
is not tidiness: written as a single case it passed with the first layer deleted, because
the second happened to catch the same fixture. A test that cannot say which of two guards
saved it is not evidence that either works. `TestRail4_IgnoredAttributeIsNotDrift` and
`TestRail4_DegradedFacetIsNotDrift` pin the two ways the check must *not* fire, and
`TestRail4_ForceBypassesDriftOnly` proves the other four rails still hold under `--force`.

### Rail 5 — Reversibility gate

Kinds the taxonomy marks `REFUSED` are never applied — package downgrades, user deletion,
anything touching the account files. They are reported with the command to run by hand.

**Mechanism.** The gate calls `model.Resolve` and uses its answer. It does **not** read
`Change.Reversibility` off the change it was handed. A `Change` reaching this package may
have come out of the store, and under threat A2 a record claiming that deleting a user is
"safe" must not be believed because it says so.

**Three outcomes, not two.** A change is `Applicable`, `Refused` (the taxonomy says no), or
`Unsupported` (rewind could in principle, and has not built it). Collapsing the last two
would hide which of rewind's gaps are permanent decisions and which are missing work. Every
unsupported kind carries a reason string an operator reads, and
`TestRail5_EveryKindIsPlannable` fails the build if a future kind is neither refused, nor
executable, nor listed with a reason.

**Failure prevented.** The specific catastrophes the build plan named: a package downgrade
that half-succeeds and leaves a broken dependency graph; a user deletion that orphans every
file they owned; an `/etc/passwd` edit that locks everyone out. And, structurally, the A2
amplifier — `REFUSED` makes those paths unreachable from revert rather than merely
discouraged.

**Test.** `TestRail5_EveryRefusedKindIsRefused` iterates **every** entry in `model.Kinds`
whose reversibility is refused, rather than picking examples. `go tool cover` cannot express
this gate — Go measures statements, so the gate reports fully covered after two cases while
dozens of kinds go untouched, exactly as `.claude/rules/diff.md` says of the severity table.
`TestRail5_ForgedReversibilityIsIgnored` plants the lie.

### Rail 6 — Validate before reload

A restored configuration passes the service's own checker before the service is told about
it.

| Path | Checker | Order |
|---|---|---|
| `/etc/ssh/sshd_config`, `sshd_config.d/**` | `sshd -t -f` | candidate |
| `/etc/sudoers`, `/etc/sudoers.d/*` | `visudo -c -f` | candidate |
| `/etc/systemd/system/**`, `/etc/systemd/network/**` | `systemd-analyze verify` | candidate |
| `/etc/caddy/**` | `caddy validate` | candidate |
| `/etc/nginx/**` | `nginx -t` | install, check, restore |
| `/etc/apache2/**` | `apachectl configtest` | install, check, restore |

**Two orders, and the difference matters.** A checker that accepts a path can test a file
that is not installed yet, so nothing is touched until the new content has already passed.
`nginx -t` has no such mode — a vhost fragment is not a configuration on its own — so the
file really is written before it is checked, and the undo entry recorded *before* that
write is what puts it back byte-for-byte when the check fails.

**A configured checker that is not installed aborts the change.** It never degrades into
"no checker, carry on". Otherwise removing the nginx package would silently switch off
validation for every nginx config revert, at exactly the moment those files are most likely
to be wrong and least likely to be noticed.

**A path with no checker is restored without one, and the plan says so out loud** in the dry
run, so an operator is never left guessing which changes were checked.

**Failure prevented.** The one the build plan's scenario S6 describes: reverting to a
*different* broken config. Also the A2 case — a poisoned config blob must survive
`nginx -t`, `sshd -t`, `visudo -c` before any service reads it.

**Test.** `TestRail6_ValidationFailureAbortsAndRestores` asserts the file is byte-identical
afterwards and that no reload was issued.
`TestRail6_CandidateValidatorNeverTouchesTheRealFile` proves the better order really is
better. `TestRail6_MissingValidatorBinaryAborts` covers the missing checker.
`TestRail6_ReloadOnlyAfterValidationPasses` is the negative control, so the first two cannot
both pass on a build where nothing is ever reloaded.

### Rail 7 — SSH lockout guard

A change that could cut an operator off from the machine applies behind a confirmation
window: apply, then `rewind confirm` within 60 seconds, or it is undone automatically.

**Scope.** `/etc/ssh/sshd_config`, anything under `sshd_config.d/`, any subject naming
`authorized_keys`, any SSH key item, and every change in the firewall facet. The scope is
about *reachability*, not severity: a sudoers edit is CRITICAL and is not guarded, because
getting sudo wrong does not stop you logging in to fix it. A firewall rule may be MEDIUM
and is guarded, because it does. Over-guarding costs one extra command; under-guarding
costs the machine.

**Mechanism, in the order it happens.**

1. **Before anything changes**, establish that the timer *could* be armed — systemd is the
   init system, `systemd-run` and `systemctl` exist. **If it cannot be, the change does not
   happen at all.** Applying unguarded is never the fallback; that would produce exactly the
   state this rail exists to prevent.
2. Write the rollback journal, before the first mutation, and rewrite it after every
   operation added to the undo record — so the file on disk is never more than one operation
   behind the machine.
3. Apply.
4. Arm a systemd transient unit: `systemd-run --unit=rewind-confirm-<token> --on-active=<n>
   -- <rewind> rollback --pending <token>`. If arming fails at this point, everything is
   rolled back immediately.
5. `rewind confirm` stops the unit and deletes the journal. `rewind rollback` replays it.

**Why a transient systemd unit.** The process applying the change is the one whose SSH
session is about to drop. A goroutine, a `time.AfterFunc`, or a forked child all die at
precisely the moment they are needed. systemd outlives the shell that started it.

**Why the journal is data, not closures.** The same undo list has to be unwound in-process
when a change fails halfway, and replayed by a completely separate process when a window
expires. Two mechanisms for one job would mean the path that only runs when an operator is
already locked out is the one that never gets exercised. So there is one `replayUndo`, and
both paths go through it.

**Why the undo is recorded before the action, not after.** A machine killed between
recording and acting has an undo entry for something that never happened — harmless, since
writing a file back to bytes it already holds changes nothing and removing a file that was
never created is tolerated. A machine killed the other way round has an sshd_config it
cannot log in through and no record of what was there before.

**Reboot.** A transient timer does not survive one, and rebooting is the first thing an
operator does when they can no longer reach a machine — so implementing the timer alone
would leave the guard missing in the single scenario it was built for.
`packaging/systemd/rewind-confirm-reconcile.service` runs `rewind rollback --expired` at
boot. That also backstops the applying process being OOM-killed mid-window, which
`OOMScoreAdjust=750` actively invites by design.

**Where the journal lives, and the rule this widens.** `/var/lib/rewind/pending`, mode 0700,
files 0600. `.claude/rules/storage.md` says `internal/revert` writes only to "validated,
targeted paths outside the store"; this ADR widens that to include the pending directory,
and the three alternatives each fail for a concrete reason. Not `/run`: a tmpfs would erase
the rollback material at exactly the moment it is needed. Not `/tmp`: the journal holds the
previous contents of the files that decide who can log in. Not git: it is revert's own
state, not snapshot data.

**Configurable, with a floor.** `[revert] confirm_window` defaults to 60 seconds and may be
lengthened for a slow link or a bastion. It may not be set below `MinConfirmWindow`, and
there is no value that disables it — the same posture `daemon.fsevent_ceiling` takes.

**Failure prevented.** The one every network engineer has already lived through: you apply
a change to the thing carrying your session, and the session ends. `ufw` and Cisco both
solved it with a confirm-or-revert timer; this is that pattern.

**Test.** `TestRail7_TimerArmFailureRefusesToApply` is the critical direction, over three
ways the timer can be unavailable. Also
`TestRail7_GuardedChangeArmsTimerAndWritesJournal`, `TestRail7_JournalWrittenBeforeFirstChange`
(ordering, again asserted rather than assumed), `TestRail7_RollbackRestoresOriginal`,
`TestRail7_ConfirmKeepsTheChangeAndCancelsTheTimer`,
`TestRail7_ExpiredJournalRollsBackOnReconcile`, `TestRail7_UnexpiredJournalSurvivesReconcile`,
and `TestRail7_GuardedSetCoversEveryWayToLoseAccess`. Step 10's S7 locks a real VM out and
watches it come back.

### Rail 8 — Transactional per change

Each change applies fully or not at all. The first failure ends the run, and the report says
precisely what applied, what was put back, and what was never started.

**Mechanism.** Each change runs against its own region of the undo record. On any failure —
write, validation, reload, drift at write time — that region is replayed, the change is
marked, and the run stops. Changes that already succeeded stay applied; changes after the
failure are never begun.

`replayUndo` deliberately inverts the forward rule and continues past a failure, collecting
them all. It runs when something has already gone wrong, and leaving four files
half-restored because the fifth would not chmod is worse than restoring four and reporting
the fifth. It also runs file operations first and reloads afterwards, once per service: a
reload is not the inverse of anything, it is how a service learns a file went back, and
issuing one first would make the service re-read the very content being undone.

**A change that failed *and* could not be put back gets a status of its own**
(`StatusIncomplete`), because that is the one outcome an operator has to be told about
immediately. Folding it into an ordinary failure is how somebody finds out days later.

**Failure prevented.** The half-applied set. Six changes, the fourth fails, and the machine
is now in a state that existed at no point in its history and that no snapshot describes.

**Test.** `TestRail8_PartialFailureStopsAndReportsPrecisely` runs three changes with the
second failing and asserts all three statuses and all three files.
`TestRail8_UnrecoverableFailureIsReportedLoudly` covers the worse case.
`TestRail8_FailedChangeLeavesNoPartialWrite` asserts bytes and mode.

---

## What revert is allowed to write

Beyond the rails, one control deserves its own heading because it is what makes threat A2
concrete rather than abstract.

Every write target passes `guardPath` before the file is opened, and again on the way back
out during a rollback — a path that was safe to change is not automatically still safe to
change back. It must be absolute, already `path.Clean`-stable, free of traversal segments,
not a symbolic link, not reached *through* one at any level of its ancestry, and inside the
domain the executor handling that change declares:

| Executor | May write |
|---|---|
| configs | the watched set: `collect.DefaultWatchPaths` ∪ `configs.watch`, minus `configs.deny` |
| sudoers | `/etc/sudoers` and `/etc/sudoers.d/<name>` with no separator in the name |
| cron | `/etc/crontab` and `/etc/cron.d/<name>`; personal crontabs go through `crontab -u`, never the spool |
| ssh keys | `<recorded home>/.ssh/authorized_keys{,2}` for that one account |

The consequence worth stating plainly: **revert can never write anywhere rewind was not
already allowed to read**, and an operator's `deny` rule stops a write as well as a read.

The ancestry check is the one that repays attention. A link at `/etc/nginx/sites-enabled`
pointing into `/root` would put every write "under `/etc/nginx`" somewhere else entirely,
and the domain check would have approved every one of them. The collector refuses that
escape on the way in; the way out is the direction that writes as root.

`TestPathGuardRefusesTraversalSymlinkAndOutsideAllowlist` covers ten shapes,
`TestPathGuardAllowsTheOrdinaryCase` is its negative control, and
`TestRealHostGuardPathAgainstARealSymlinkedAncestor` runs it against a real link on real
disk.

---

## What rewind performs, and what it hands back

Executors ship for configs, services, cron, ufw firewall rules, sudoers, and SSH key
removal. Three families are deliberately not performed, and each refusal carries the exact
command instead.

**Package operations.** `package.removed` reverses to `apt-get install <version>`, which
downloads from a mirror. Whether that violates "no network calls — not off by default,
absent" is a genuine ambiguity, and the step that can brick a machine is the wrong place to
settle it. It is also not faithful: if `sources.list` drifted, the same version string can
resolve to a different build. `package.installed` reverses to a removal that can take other
packages with it, and rewind cannot know which of those the operator also wanted gone.

**Raw nft and iptables rules.** The collector records the text those tools printed, not the
command that would recreate it, and reconstructing one is a guess that fails silently on
exactly the rules worth getting right. `model.Kinds` already demotes non-ufw rules to RISKY
because "its revert is a hand-built command" — hand-built by a human reading our
instruction, not by us guessing. Chain default policies are refused for the same reason,
with more at stake: that setting decides every packet no rule matched.

**ufw rules are performed, with a converter that refuses rather than guesses.** A delete
finds the rule by *text* in ufw's current listing and deletes it by the number it has right
now, because ufw numbers are positions and one captured minutes ago may since have become
the rule allowing SSH. Re-adding a rule needs the listing text turned back into a command,
which is only unambiguous for a handful of shapes; anything else — an application profile,
an interface binding, an outgoing rule, the IPv6 half of a pair — refuses and prints the
rule. `TestFirewallConversionRefusesAmbiguousRules` is the guard, and
`TestFirewallConversionHandlesTheShapesItClaims` is its negative control.

**Cron commands reach the store through the redactor**, exactly as file content does, so a
line with a value taken out of it is not the line that was there. The kind table does not
demote cron for redaction the way it does configs and sudoers — most cron commands hold no
secret, and refusing all of them would be worse — so the refusal is per item, in the
executor, where the answer is actually known. This is `.claude/rules/secrets.md`'s
"a redacted config is not revertible" applied to the one facet the kind table could not
express it for.

---

## Consequences

- **`internal/revert` is the second package that writes to disk**, and the only one that
  writes outside `/var/lib/rewind`. Everything it writes passes `guardPath`.
- **No unit test in the package touches real disk except `host_disk_test.go`**, which
  exercises `O_NOFOLLOW`, the regular-file check, and atomic rename — properties of real
  syscalls that an in-memory fixture can only *look* like. This is the same exception
  `test/secretgate` already carries, for the same reason.
- **Three small exports were added to existing packages** rather than duplicating logic:
  `diff.SignificantlyChanged` (so the drift check asks exactly the differ's question),
  `redact.ContainsRedaction` (so a caller about to write text back can refuse), and
  `collect.AuthorizedKeyFingerprint` (so a key is identified the same way going out as
  coming in). Each replaces a second implementation that would have been free to drift.
- **`snapshot.TakeAndReport`** hands back the facets alongside the id, so an apply runs the
  collectors once and compares drift against the same observation it recorded as
  recoverable.
- **`rewind rollback` always exits 0 when it has done what it could**, following the rule
  `rewind snapshot` already follows: a systemd unit must never mark the machine unhealthy
  because rewind had a bad day. A rollback that could not finish reports loudly and leaves
  its journal for a human.
- **Step 10 inherits four scenarios** that only a real machine can prove: S1 (restore an
  nginx config), S3 (a root cron entry), S6 (`nginx -t` blocks a bad restore), S7 (an
  unconfirmed sshd_config change rolls itself back and SSH still works).
- **The unsupported table is the extension point.** Adding an executor later is a table edit
  plus a `kinds()` line, and `TestRail5_EveryKindIsPlannable` will not let a new kind land
  unclassified.
