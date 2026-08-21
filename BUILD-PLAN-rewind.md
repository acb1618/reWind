# BUILD-PLAN — `rewind`

**Working name:** `rewind` (binary: `rewind`) — name/trademark check is a Step 12 task, do not print merch.

**One-line:** A single-binary Linux daemon that snapshots server system state, shows you in plain language what changed after an AI agent (or anything else) touched the box, and reverts it safely.

**Conventions used here** (per house rules):
- One Claude Code session per step. Do not chain steps in one session.
- Each step declares model + effort. Respect it; the expensive steps are expensive for a reason.
- Plan mode approval before execution on every step marked **PLAN-MODE: yes**.
- Every step ends green on CI or it isn't done.
- Root `CLAUDE.md` stays lean and indexes into `.claude/rules/`. Each step writes its rules file; the root file only gains an index line.

---

## Locked architectural decisions

These are decided before Step 0 so the agent doesn't relitigate them every session. They go into `.claude/rules/architecture.md` in Step 1.

| Decision | Choice | Why |
|---|---|---|
| Language | Go 1.23+, `CGO_ENABLED=0` | One static binary on any distro. The audience installs binaries, not runtimes. |
| Storage | Bare git repo at `/var/lib/rewind/store` for text artifacts + SQLite for structured state | Git gives free diffing, history and compaction. SQLite makes "which ports were open on Tuesday" a query, not a parse. |
| Trigger model | Agent-agnostic: interval timer + apt/dpkg hook + inotify on watched paths + explicit `mark`/`wrap` | Do **not** couple to Claude Code hooks as the primary path. Works for Cursor, Codex, cron, a human, or a compromised process — and it's the hedge against Anthropic shipping session rollback natively. |
| Network | Zero by default. No telemetry, no phone-home, no cloud dependency in the OSS core | This audience is privacy-paranoid; a daemon that ships your server config off-box is dead on arrival on r/selfhosted. |
| Secrets | `.env` and similar: record **path, key names, and value hashes. Never values.** | Storing plaintext secrets in a git repo on the box is a liability that ends the project. |
| Narration | Rule-based templates in v1. LLM narration is opt-in, BYO-key, v2. | Deterministic, free, offline, auditable. |
| Revert | Dry-run by default, selective by default, never package downgrades in v1 | See Step 9. This is the part that can brick a customer's server. |

---

## Step 0 — Repo scaffold and rules skeleton

**Model:** Haiku 4.5 · **Effort:** low · **PLAN-MODE:** no

Mechanical. Don't spend Opus on directory creation.

```
Create a new Go project called `rewind`, module path github.com/<you>/rewind.

Layout:
  cmd/rewind/          — CLI entrypoint (cobra)
  internal/store/      — snapshot storage (git + sqlite)
  internal/collect/    — state collectors
  internal/diff/       — change detection
  internal/narrate/    — plain-language rendering
  internal/revert/     — revert engine
  internal/model/      — shared domain types
  test/vm/             — VM-based integration tests
  .claude/rules/       — house rules, one file per domain

Set up:
- Go 1.23, CGO_ENABLED=0, static build
- golangci-lint config (errcheck, govet, staticcheck, gosec enabled)
- Makefile: build, test, lint, vet, integration
- GitHub Actions: lint + unit test on push, matrix over ubuntu-22.04 and ubuntu-24.04
- Apache-2.0 LICENSE
- A stub root CLAUDE.md — under 40 lines, index only

Do not write any feature logic. Scaffold only. CI must go green on an empty test suite.
```

**Exit gate:** `make build lint test` green locally and in CI.

**CLAUDE.md update:** Create root `CLAUDE.md` with project one-liner, build/test/lint commands, and an empty `## Rules index` section. Create `.claude/rules/go-style.md` with: no `panic` outside `main`, wrap errors with `%w`, table-driven tests, no naked returns, every exported symbol documented. Add index line.

---

## Step 1 — Architecture decision record

**Model:** Opus 5 · **Effort:** high · **PLAN-MODE:** yes

The most valuable session in the plan. You are locking the decisions that every later step inherits.

```
Read the locked decisions table in BUILD-PLAN-rewind.md.

Write docs/adr/0001-core-architecture.md as a proper ADR covering:

1. Snapshot model. Is a snapshot a full state capture or a delta against the
   previous one? Argue both, pick one, state the storage and diff-cost
   consequences. (Bias: full capture, content-addressed, dedup via git objects.)
2. What constitutes a "session boundary" when we deliberately do not depend on
   any agent vendor's hooks. Define the trigger set, the debounce behaviour, and
   how a labelled window (`rewind mark`) relates to automatic snapshots.
3. The domain model: define Snapshot, Facet, Change, Severity, Reversibility as
   Go types in internal/model. A Facet is one collector's output (packages,
   services, ports, ...). Changes are typed, never text diffs.
4. Storage layout on disk. Exact paths, git object usage, SQLite schema.
5. Failure posture: what happens when a collector fails, when the disk is full,
   when git is corrupt. The daemon must never take the box down.
6. Threat model: this runs as root. Enumerate what an attacker gains if they own
   the rewind store, and what we do about it (file modes, no secret values,
   optional signed snapshots).

Then write .claude/rules/architecture.md as the condensed, enforceable version —
the rules a future session must not violate. Keep it under 80 lines.
```

**Exit gate:** ADR reviewed by you personally. This is the one step you read line by line.

**CLAUDE.md update:** Add `.claude/rules/architecture.md` to the index. Add a `## Non-negotiables` section to root CLAUDE.md with five bullets: no network calls, no plaintext secrets, no whole-system reverts, no vendor-specific hook dependency, daemon failure must never affect host availability.

---

## Step 2 — Domain model and storage layer

**Model:** Sonnet 5 · **Effort:** medium-high · **PLAN-MODE:** yes

```
Implement internal/model and internal/store per docs/adr/0001.

internal/model: Snapshot, Facet, FacetKind, Change, ChangeKind, Severity,
Reversibility. Pure types plus validation. No I/O.

internal/store:
  Init(path) — create /var/lib/rewind with 0700, init bare git repo, create
    SQLite schema, write a version marker
  Put(Snapshot) (SnapshotID, error) — content-address each facet, write blobs
    to git, write the snapshot manifest row to SQLite
  Get(SnapshotID) (Snapshot, error)
  List(filter) ([]SnapshotMeta, error) — by time range, by label, by trigger
  Prune(policy) — retention: keep all for 7 days, hourly for 30 days, daily
    for 1 year. Never prune a labelled snapshot.

Requirements:
- Store must be safe against concurrent writers (flock).
- A partially written snapshot must never be readable. Write then commit.
- Unit tests with a temp dir. Table-driven. Cover the corruption paths:
  truncated blob, missing manifest row, stale lock.
```

**Exit gate:** Unit coverage on `internal/store` ≥ 80%. Corruption tests pass.

**CLAUDE.md update:** Write `.claude/rules/storage.md` — the store is the only thing that touches disk; collectors return values, they never write; every write is atomic; SQLite schema changes require a migration file. Add index line.

---

## Step 3 — Collector framework, packages and services

**Model:** Sonnet 5 · **Effort:** medium · **PLAN-MODE:** no

```
Implement internal/collect.

Collector interface:
  type Collector interface {
      Kind() model.FacetKind
      Collect(ctx context.Context) (model.Facet, error)
      Available() bool   // false on systems where this doesn't apply
  }

Rules:
- Every collector has a hard timeout (default 5s) and is run in parallel.
- A failing collector produces a Facet marked degraded, never an aborted snapshot.
- Shell out via os/exec with explicit argv. Never build shell strings.

Implement two collectors:

1. packages — dpkg-query -W -f='${Package}\t${Version}\t${Status}\n'.
   Also detect and record snap and flatpak lists if present. Structure the output
   as a sorted map, not raw text. Leave an rpm/dnf implementation stubbed with a
   clear TODO and Available() returning false.

2. services — systemctl list-units --type=service --all -o json for runtime
   state, plus systemctl list-unit-files --type=service -o json for
   enabled/disabled/masked. Merge into one facet keyed by unit name, recording
   active state, sub-state, and enablement.

Unit tests use recorded fixture output committed under testdata/. Do not shell
out in unit tests.
```

**Exit gate:** Both collectors produce stable, deterministic facets against fixtures. Parallel runner handles a deliberately hanging collector without blocking.

**CLAUDE.md update:** Write `.claude/rules/collectors.md` — the interface contract, the timeout rule, the degrade-don't-fail rule, the no-shell-strings rule, and the fixture-testing pattern. Add index line.

---

## Step 4 — Collectors: listening ports, firewall, cron, users

**Model:** Sonnet 5 · **Effort:** medium · **PLAN-MODE:** no

```
Add four collectors following .claude/rules/collectors.md.

1. ports — parse `ss -tulpnH`. Record proto, local address, port, and owning
   process name+pid. Crucially, classify each bind address as loopback,
   private, or PUBLIC (0.0.0.0 / ::). That classification drives severity later.

2. firewall — try in order: `nft list ruleset`, `iptables-save` +
   `ip6tables-save`, `ufw status numbered`. Record which backend was found.
   Normalise into a rule list where possible; keep the raw text as a fallback
   blob for diffing.

3. cron — /etc/crontab, /etc/cron.d/*, /etc/cron.{hourly,daily,weekly,monthly}/,
   and per-user crontabs via `crontab -l -u <user>` for every user in
   /etc/passwd with a shell. Also systemd timers.

4. identity — users and groups from /etc/passwd and /etc/group (record
   username, uid, gid, shell, home — never password fields), sudoers files under
   /etc/sudoers.d, and SSH authorized_keys as **fingerprints only, never key
   material**.

Fixture-tested as before.
```

**Exit gate:** Every collector deterministic across two consecutive runs on an unchanged box. `identity` provably never emits key material or password hashes — write an explicit test asserting that.

**CLAUDE.md update:** Append to `.claude/rules/collectors.md`: the public/private/loopback bind classification is load-bearing for severity, and the identity collector's redaction rules are a security invariant with a dedicated test.

---

## Step 5 — Config file collector and the redaction boundary

**Model:** Opus 5 · **Effort:** high · **PLAN-MODE:** yes

This is where a careless implementation puts customer secrets in a git repo forever. Spend the model budget.

```
Implement the `configs` collector.

Watched set (allowlist, NOT all of /etc — noise and secrets):
  /etc/nginx/**, /etc/caddy/**, /etc/apache2/**
  /etc/ssh/sshd_config, /etc/ssh/sshd_config.d/**
  /etc/systemd/system/**, /etc/systemd/network/**
  /etc/docker/daemon.json, docker-compose.y*ml under configured app roots
  /etc/hosts, /etc/fstab, /etc/resolv.conf
  /etc/apt/sources.list, /etc/apt/sources.list.d/**
Configurable: users can add paths. Users can also add deny globs that win over
everything.

Secret handling — this is the security boundary:
- Any file matching *.env, .env*, *secret*, *credential*, *.pem, *.key, id_*,
  or containing a line matching a high-entropy assignment heuristic is stored as
  METADATA ONLY: path, mode, owner, size, mtime, sha256 of the whole file, and
  the list of KEY NAMES with per-value hashes. Never the values.
- Everything else is stored as content, but scanned line-by-line first: any line
  matching the secret heuristic is replaced with a redaction marker carrying a
  hash, so we can still tell "this value changed" without knowing it.
- Write a `rewind doctor --show-redactions` command so a user can audit exactly
  what we would and would not store, BEFORE they trust us.

Tests:
- A fixture tree containing planted fake secrets. Assert that no fixture secret
  value appears anywhere in the resulting store. This test is a permanent CI gate.
- Round-trip: a redacted config still produces a correct "this key's value
  changed" change record.
```

**Exit gate:** The planted-secrets test is wired as a blocking CI job with its own name, so a future contributor cannot quietly disable it.

**CLAUDE.md update:** Write `.claude/rules/secrets.md` — the redaction boundary, the allowlist/denylist precedence, and the rule that any new collector touching file contents must route through the same redactor. This is the file you point future sessions at first. Add index line and a pointer from the `## Non-negotiables` section.

---

## Step 6 — Snapshot triggers and the daemon loop

**Model:** Sonnet 5 · **Effort:** medium · **PLAN-MODE:** yes

```
Implement the daemon and its triggers.

Triggers:
1. Interval — default every 15 minutes, configurable, jittered.
2. Package manager — install an APT hook (DPkg::Post-Invoke) that calls
   `rewind snapshot --trigger=apt`. Make install/uninstall of the hook explicit
   commands, never silent.
3. Filesystem — fanotify (fallback inotify) on the configs allowlist, debounced
   30s, coalescing bursts into one snapshot.
4. Manual — `rewind mark "<label>"` takes a labelled snapshot.
5. Wrapped — `rewind wrap -- <command>` snapshots before, runs the command,
   snapshots after, and prints the diff on exit. This is the flagship UX:
   `rewind wrap -- claude` / `rewind wrap -- cursor-agent`.

Also ship an OPTIONAL, clearly-labelled integration: a Claude Code SessionStart/
SessionEnd hook snippet in docs/ that calls `rewind mark`. It is a convenience,
never a dependency — the product must be fully useful with it absent.

Daemon requirements:
- systemd unit + timer, Restart=on-failure, MemoryMax=128M, Nice=10,
  IOSchedulingClass=idle.
- Never hold a lock across a collector timeout.
- Structured logs to journald. A snapshot that fails logs and exits 0 at the
  timer level — a broken rewind must never make systemd mark the box unhealthy.
```

**Exit gate:** Daemon survives a 24h soak on a test VM with no memory growth and no missed intervals.

**CLAUDE.md update:** Write `.claude/rules/daemon.md` — resource ceilings, the never-degrade-the-host rule, trigger list, and the hard rule that vendor hook integrations live in `docs/` and are never imported by `internal/`.

---

## Step 7 — Diff engine

**Model:** Opus 5 · **Effort:** high · **PLAN-MODE:** yes

The core of the product. Typed semantic changes, not text diffs — this is what makes the output explainable and revertible.

```
Implement internal/diff.

Diff(before, after Snapshot) ([]model.Change, error)

Each Change carries: Kind, Subject, Before, After, Severity, Reversibility,
and the Facet it came from.

Define the ChangeKind taxonomy explicitly, at minimum:
  port.opened.public / port.opened.private / port.closed
  service.started / service.stopped / service.enabled / service.disabled /
    service.masked / service.unit_changed
  package.installed / package.removed / package.upgraded / package.downgraded
  config.created / config.modified / config.deleted / config.permissions_changed
  firewall.rule_added / firewall.rule_removed / firewall.backend_changed
  cron.added / cron.removed / cron.modified
  identity.user_added / identity.sudoer_added / identity.ssh_key_added /
    identity.shell_changed
  secret.value_changed / secret.key_added / secret.key_removed

Severity rules (encode as a table, not scattered ifs):
  CRITICAL — new public listening port; sudoers change; new SSH key; SSH config
    change affecting auth; firewall disabled or flushed
  HIGH — service stopped that was enabled; public port process changed; new user
    with a login shell; cron running as root added
  MEDIUM — config modified; service restarted; package removed
  LOW — package installed/upgraded; private port opened; log-only changes

Reversibility per kind: SAFE (config file rewrite, ufw rule), RISKY (service
state, cron), REFUSED (package downgrade, user deletion, anything touching
/etc/passwd).

Requirements:
- Diff must be order-independent and stable — same inputs, same output, always.
- Property test: diff(a,a) is empty for a large generated corpus.
- Property test: applying a change set to `before` yields facets equal to
  `after` for all SAFE changes. This is what makes Step 9 trustworthy.
```

**Exit gate:** Property tests green over ≥10,000 generated cases. Severity table has 100% branch coverage.

**CLAUDE.md update:** Write `.claude/rules/diff.md` — the ChangeKind taxonomy is append-only (never renumber or repurpose a kind), severity lives in one table, and every new ChangeKind must declare a Reversibility at compile time via an exhaustive switch.

---

## Step 8 — Plain-language narrator

**Model:** Sonnet 5 · **Effort:** medium · **PLAN-MODE:** no
*(If the template taxonomy fights you, escalate the taxonomy design alone to Opus 5 and come back.)*

This is the differentiator. `ss -tulpn` output is not a product; "Redis is now reachable from the internet" is.

```
Implement internal/narrate.

One template per ChangeKind, rendering a Change into:
  headline   — one sentence, no jargon, names the real-world consequence
  detail     — what exactly changed, before → after
  blast      — one sentence on what this affects if left as-is
  fix_hint   — the exact command a human would run to undo it manually

Voice rules:
- Lead with consequence, not mechanism. Not "port 6379 bound to 0.0.0.0".
  Instead: "Your Redis database is now reachable from the public internet.
  Anyone who finds it can read or delete everything in it."
- Never use the words "facet", "snapshot delta", or any internal term.
- Never speculate about intent. We report what changed, not who did it or why.
- Assume the reader has never opened a systemd unit file.

Also implement the terminal renderer:
  rewind diff [--since <dur>|--between <a> <b>|--last-session]
Grouped by severity, CRITICAL first, colour-coded, collapsed by default with
`--verbose` to expand. Add `--json` for machine consumption.

Golden-file tests for every template. A reviewer must be able to read the golden
files and judge the writing quality directly.
```

**Exit gate:** Golden files for all ChangeKinds. Read them yourself out loud — if a sentence needs a second read, rewrite it.

**CLAUDE.md update:** Write `.claude/rules/voice.md` with the voice rules verbatim. Every future user-facing string in the project must conform. Add index line.

---

## Step 9 — Revert engine

**Model:** Opus 5 · **Effort:** maximum · **PLAN-MODE:** yes, mandatory

This step can destroy a customer's server and end the project. Treat it accordingly. Do not let a cheaper model near it.

```
Implement internal/revert.

Non-negotiable safety rails:

1. DRY RUN BY DEFAULT. `rewind revert` prints what it would do. Nothing happens
   without --apply.
2. SELECTIVE BY DEFAULT. Revert operates on chosen change IDs
   (`rewind revert --change 3,7 --apply`). There is no "revert everything"
   flag in v1. None.
3. PRE-REVERT SNAPSHOT. Always snapshot immediately before applying, labelled
   "pre-revert". A revert is itself an event we can undo.
4. DRIFT CHECK. If current state no longer matches the state recorded at the
   target snapshot, refuse and explain, unless --force.
5. REVERSIBILITY GATE. REFUSED kinds are never applied — package downgrades,
   user deletion, /etc/passwd edits. Report them with manual instructions instead.
6. VALIDATE BEFORE RELOAD. Config reverts must pass the service's own checker
   before the service is touched: nginx -t, sshd -t -f <file>, caddy validate,
   `systemd-analyze verify` for units, `visudo -c -f` for sudoers. Validation
   failure aborts that change and leaves the file as it was.
7. SSH LOCKOUT GUARD. Any change touching sshd_config, sshd_config.d, the
   firewall, or authorized_keys applies behind a confirmation timer: apply,
   then require `rewind confirm` within 60 seconds or automatically roll back.
   Model this on the ufw/Cisco confirm pattern. Implement it as a systemd
   transient timer so it survives the CLI process dying — which is exactly what
   happens when you lock yourself out.
8. TRANSACTIONAL PER CHANGE. Each change either fully applies or fully doesn't.
   On partial failure across a set, stop, report precisely what applied, and do
   not continue.

Write docs/adr/0002-revert-safety.md documenting each rail and the failure it
prevents. Every rail needs a named test.
```

**Exit gate:** Every safety rail has a test that proves it *blocks* the dangerous thing, not just that the happy path works. The SSH lockout guard is tested by actually locking a test VM out and confirming automatic recovery.

**CLAUDE.md update:** Write `.claude/rules/revert.md` containing all eight rails verbatim as hard rules, prefixed with "These are not guidelines. A change that weakens any rail below is rejected regardless of test coverage." Reference it from `## Non-negotiables` in root CLAUDE.md.

---

## Step 10 — VM integration harness and CI gates

**Model:** Sonnet 5 · **Effort:** high · **PLAN-MODE:** yes

Unit tests cannot prove a root daemon is safe. This step is what lets you sleep.

```
Build test/vm — real-VM scenario tests.

Harness: QEMU/cloud-init (or Multipass) booting Ubuntu 22.04 and 24.04 images,
driven from Go. Must run in GitHub Actions on the free runner.

Scenarios, each: provision → snapshot → mutate → snapshot → assert detection →
revert → assert restoration → assert box still reachable.

  S1  Install nginx, change a server_name, revert.
  S2  Open port 6379 to 0.0.0.0 via a Redis container. Assert CRITICAL severity
      and correct narration.
  S3  Add a root cron entry. Detect, revert.
  S4  Add a user with a login shell and a sudoers file. Detect at CRITICAL.
      Assert revert is REFUSED with manual instructions.
  S5  Flush iptables. Detect. Revert. Assert connectivity restored.
  S6  Break nginx.conf, then attempt revert to a DIFFERENT broken config.
      Assert `nginx -t` validation blocks it.
  S7  Change sshd_config to PermitRootLogin no and revert without confirming.
      Assert the 60s timer rolls back and SSH still works.
  S8  Plant fake secrets across the tree. Assert zero leakage into the store.
  S9  Fill the disk to 100%. Assert the daemon degrades and the host stays up.
  S10 Corrupt the git store. Assert `rewind doctor` detects and repairs.

CI gates that must be green to merge:
  lint · unit · secrets-leak · vm-integration · 24h-soak (nightly, not per-PR)
```

**Exit gate:** All ten scenarios green on both Ubuntu images. Branch protection enabled requiring them.

**CLAUDE.md update:** Write `.claude/rules/testing.md` — the scenario list, the rule that any new ChangeKind requires a matching VM scenario before merge, and the CI gate names. Add index line.

---

## Step 11 — CLI polish, install path, packaging

**Model:** Sonnet 5 · **Effort:** medium · **PLAN-MODE:** no

```
Finish the user-facing surface.

Commands: init, snapshot, mark, wrap, diff, list, show, revert, confirm,
doctor, prune, hook (install/uninstall apt hook), version.

Install experience — this decides adoption:
- `curl -fsSL https://<domain>/install.sh | sh` with a printed checksum and a
  clearly documented manual path for people who refuse pipe-to-shell (many in
  this audience will, and they're right).
- Also: .deb via nfpm, a static tarball, and a Homebrew formula for the Mac users
  managing remote boxes.
- First-run: `rewind init` must print exactly what it will watch, what it will
  never store, and where data lives — then ask for confirmation.

Do a full pass for .claude/rules/voice.md compliance on every string in the
binary, including error messages. Error messages are product surface.

Add `rewind doctor` — checks disk space, store integrity, collector
availability, hook installation, systemd unit health, and prints a one-screen
verdict.
```

**Exit gate:** A stranger can go from `curl` to a meaningful `rewind diff` in under three minutes on a fresh Hetzner box. Time it.

**CLAUDE.md update:** Append to root `CLAUDE.md` a `## Release` section with the packaging targets and the rule that every user-facing string passes voice review.

---

## Step 12 — Docs, naming check, landing page

**Model:** Sonnet 5 · **Effort:** medium · **PLAN-MODE:** no

```
1. NAME CHECK FIRST. Search USPTO/EUIPO and npm/crates/GitHub for conflicts with
   "rewind" in the developer-tools class. There are existing uses. Produce three
   alternative names with clean results and a recommendation. Do not proceed to
   branding until this is settled.

2. README — the single most important marketing asset. Structure:
   - The 20-second pitch, with a real terminal screenshot of a CRITICAL diff
   - "What it does NOT do" section, early and honest (no cloud, no auto-fix,
     no package downgrades). This audience trusts projects that state limits.
   - Security posture: what is stored, what is never stored, file modes,
     link to .claude/rules/secrets.md equivalent in docs
   - Install, quickstart, uninstall (make uninstall as prominent as install)
   - Comparison table vs etckeeper, Timeshift, AIDE, osquery — honest about
     where those are better

3. docs/ — architecture, threat model, the ADRs, collector reference,
   ChangeKind reference with example narrations.

4. Landing page: single static page, no tracking scripts. Hero = the terminal
   diff. One CTA to GitHub. Email capture only, no signup flow yet.
```

**Exit gate:** Name cleared. README screenshot shows a real, unstaged diff.

**CLAUDE.md update:** Add `## Docs` section noting that README claims are load-bearing — any behaviour change that contradicts the README or the comparison table blocks release until docs are updated in the same PR.

---

## Step 13 — Launch and the go/no-go instrument

**Model:** Opus 5 · **Effort:** medium · **PLAN-MODE:** yes

Strategy session, not a coding session. The point is to find out whether anyone wants this before you build the paid tier.

```
Produce a launch plan and, more importantly, the instrument that tells us
whether to continue.

Content assets (write drafts):
- "I let an AI agent run as root on my server for 30 days. Here's everything it
  changed." — real data from your own soak VM. This is the r/selfhosted post.
- "Your agent has undo. Your server doesn't." — the framing post for HN.
- Three long-tail SEO pages targeting queries nobody currently owns:
  "undo changes an AI agent made to my server", "what did claude code change on
  my vps", "rollback nginx config after ai agent".

Sequencing: GitHub public → r/selfhosted (lead with the 30-day data, not the
product) → HN Show HN a week later → YouTube self-hosting channel outreach.

The go/no-go instrument — define these BEFORE launch so you cannot rationalise
afterwards:
  - 1,000 GitHub stars within 90 days of the r/selfhosted post
  - ≥10 unprompted issues or discussions from real operators (not drive-by)
  - ≥3 people describing an incident rewind actually caught for them

If all three hit: proceed to the paid agency control plane (multi-tenant fleet
view, per-server pricing in the $3–8 band). If fewer than two hit: stop. The
willingness-to-pay thesis in this segment is fragile and the research already
flagged it as the main risk. Do not build the paid tier on hope.

Also define the kill condition: if Anthropic, Coolify, or a major VPS provider
ships native system-state snapshot/rollback for agent sessions, reassess
immediately — the moat is timing, not technology.
```

**Exit gate:** Thresholds written down, dated, and committed to the repo in `docs/go-no-go.md` before the first public post.

**CLAUDE.md update:** Final root `CLAUDE.md` pass. Confirm it is still under ~60 lines, that the rules index is complete, and that `## Non-negotiables` lists: no network by default, no plaintext secrets, no whole-system revert, no vendor hook dependency, host availability outranks everything.

---

## Summary table

| Step | Focus | Model | Effort | Plan mode |
|---|---|---|---|---|
| 0 | Scaffold | Haiku 4.5 | Low | No |
| 1 | Architecture ADR | Opus 5 | High | Yes |
| 2 | Model + storage | Sonnet 5 | Med-High | Yes |
| 3 | Collectors: packages, services | Sonnet 5 | Medium | No |
| 4 | Collectors: ports, firewall, cron, identity | Sonnet 5 | Medium | No |
| 5 | Config collector + redaction | Opus 5 | High | Yes |
| 6 | Triggers + daemon | Sonnet 5 | Medium | Yes |
| 7 | Diff engine | Opus 5 | High | Yes |
| 8 | Narrator | Sonnet 5 | Medium | No |
| 9 | Revert engine | Opus 5 | **Maximum** | **Mandatory** |
| 10 | VM harness + CI | Sonnet 5 | High | Yes |
| 11 | CLI + packaging | Sonnet 5 | Medium | No |
| 12 | Docs + naming | Sonnet 5 | Medium | No |
| 13 | Launch + go/no-go | Opus 5 | Medium | Yes |

**Rough sequencing:** Steps 0–2 are a weekend. Steps 3–8 are the bulk — budget two to three weeks of evenings. Step 9 alone deserves a full uninterrupted session and a day of paranoia. Steps 10–13 are another two weeks. Call it six to eight weeks of part-time work to a launchable OSS core.

**One honest note on scope:** Steps 1, 5, 7, and 9 are the project. Everything else is assembly. If you find yourself short on time, cut collectors (Step 4 can ship with two of four) before you cut safety rails or the redaction boundary.
