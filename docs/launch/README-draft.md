<!--
DRAFT of the repo README (Step 12 deliverable, drafted here because launch is gated
on it). Replace {{NAME}} after the name check clears, and {{DATA:...}} from the real
soak report. Every claim here is load-bearing: a behaviour change that contradicts
this file blocks release until both change in the same PR.
-->

# {{NAME}}

**See what changed on your Linux server after an AI agent touched it — and put it
back.**

An agent with shell access makes dozens of system changes from a one-line prompt.
Packages, services, listening ports, firewall rules, cron jobs, users, config files.
There's no `git diff` for `/etc` and no notification that any of it happened.

{{NAME}} records system state, tells you in plain language what changed between two
points in time, and can selectively revert some of it.

```
{{DATA:screenshot_or_terminal_block}}
```
<!-- Real terminal output of a CRITICAL diff from the soak VM. Not staged, not
     hand-written. The goldens in internal/narrate/testdata/golden/ show the register:
     "Your Redis database is now reachable from the public internet, not just from
     this server. Anyone who finds it can read or delete everything it stores." -->

## What it does not do

Up front, because you're about to point this at `/etc` on a machine you care about.

- **No network calls.** Not "telemetry off by default" — there is no outbound request
  anywhere in the binary. No cloud, no account, no phone-home.
- **No whole-system revert.** There is no `--all` flag, in any spelling, and there
  won't be one. You name the changes you want back. If you want the machine as it was
  on Tuesday, you want Timeshift or a provider snapshot, and those do it properly.
- **No auto-fixing.** It never restarts, reloads, or repairs anything outside an
  explicit `revert --apply` that you ran.
- **No package downgrades.** Rolling a version back can reintroduce a patched
  vulnerability. It reports the change with manual instructions and refuses to do it.
  Same for `/etc/passwd` edits and deleting users.
- **It does not catch every secret.** See the security section — the known gaps are
  named, not glossed.
- **It is not a defence against an attacker who already has root.** It's evidence.
  Anyone with root can delete it.
- **It watches system state, not your application.** A bad migration, a dropped table,
  or broken app code is out of scope entirely.

## Install

```bash
curl -fsSL {{DATA:install_url}} | sh
```

If you'd rather not pipe a URL to a shell — reasonable, and this audience mostly
won't — download the binary and its checksum and verify by hand:

```bash
{{DATA:manual_install_block}}
```

Also available as a `.deb`, a static tarball per architecture, and a Homebrew formula
for driving a remote box from a Mac.

Then:

```bash
{{NAME}} init
```

`init` prints exactly what it will watch, what it will never store, and where the data
lives, and waits for you to confirm before writing anything.

## Uninstall

```bash
{{DATA:uninstall_block}}
```

Removes the binary, the systemd units, the apt hook, and — if you ask it to — the
store at `/var/lib/rewind`. Nothing is left behind that you have to hunt for.

## Quickstart

```bash
{{NAME}} snapshot                    # record the machine right now
# ... let an agent do its thing ...
{{NAME}} diff                        # what changed, in plain language
{{NAME}} revert --change 3,7         # dry run: prints what it would do
{{NAME}} revert --change 3,7 --apply # actually do it
```

Around an agent session specifically:

```bash
{{NAME}} wrap -- claude              # snapshot before and after
{{NAME}} mark "before the deploy"    # or bracket it by hand
```

Other commands: `list`, `show`, `doctor`, `prune`, `confirm`, `rollback`, `hook`,
`daemon`. `{{NAME}} doctor` prints a one-screen health verdict — disk, store
integrity, collector availability, hook and unit status.

## What's watched

Packages (dpkg), services (systemd), listening ports, firewall rules (ufw / iptables /
nft, including chain default policies), cron, users and groups, sudoers, SSH
authorized keys, and config files under an allowlist you can extend.

Every difference is classified into one of 59 change kinds, each with
a fixed severity and a fixed answer to "can this be reverted". Those come from one
table, not from scattered conditionals, so you can read one row to know why something
is marked CRITICAL.

## Reverting safely

Reverting means writing to `/etc` as root using content that came out of a database.
Done carelessly that's a way to break a working server in the name of fixing it. The
rules, all of them hard:

1. **Dry run by default.** Nothing happens without `--apply`.
2. **Selective by default.** You name change IDs. No "revert everything" flag exists.
3. **Pre-revert snapshot**, always, before anything is applied. A revert is itself
   something you can undo.
4. **Drift check.** If current state no longer matches what was recorded, it refuses
   and explains, unless you pass `--force` — which skips the drift check and nothing
   else.
5. **Refused kinds are never applied.** Package downgrades, user deletion,
   `/etc/passwd` edits. Reported with manual instructions instead.
6. **Validate before reload.** `nginx -t`, `sshd -t`, `visudo -c`,
   `systemd-analyze verify`. Validation failure aborts that change and leaves the file
   as it was. A configured checker that isn't installed also aborts — it never
   degrades into "no checker, carry on".
7. **SSH lockout guard.** Anything touching sshd config, the firewall, or
   authorized_keys applies behind a confirmation timer: you run `{{NAME}} confirm`
   within 60 seconds or it rolls itself back automatically. The timer is a systemd
   transient unit, so it survives your SSH session dying — which is exactly the
   scenario it exists for.
8. **Transactional per change.** Each change fully applies or fully doesn't. On a
   partial failure across a set it stops, reports precisely what applied, and does not
   continue.

## Security posture

**What is stored:** path, mode, owner (numeric uid/gid), size, mtime, sha256, key
names, and value hashes. Config file contents are stored for files that pass the
redaction rules, so `{{NAME}} diff` can show you the actual change.

**What is never stored:** secret values. Files whose names, contents, or entropy mark
them as credentials are recorded as metadata only and their contents are never written
anywhere. Private keys, PEM blocks, and binary files are demoted whole. Surviving
files have credential-shaped lines redacted, and then the output is **re-scanned** — if
any high-confidence credential pattern survived, the file is demoted whole anyway.

**Known gaps, stated plainly:** argv-shaped secrets (`--password hunter2`), short
values under unrecognised key names (`dbpw: cat123`), and deliberately encoded secrets
are not detected. **{{NAME}} does not detect all secrets.** Anyone claiming a tool does
is wrong.

**Value hashes are unkeyed SHA-256, truncated.** They prove that a value changed; they
are not confidentiality. `sha256("hunter2")` in a backup is effectively the password.
This is a documented, accepted trade-off, not an oversight.

**Audit before you trust it:**

```bash
{{NAME}} doctor --show-redactions
```

Reports, per file, whether its contents would be stored, why not when they wouldn't,
how many lines were redacted, and which key names were found — never a value. It has
no store dependency, so you can run it before you've installed anything permanent.

**Store permissions:** `0700`/`0600`, root-owned. It refuses to start if the store is
looser-permissioned, not root-owned, or a symlink.

## Compared with

Honestly, including where each of these is better.

| | Watches | Granularity | Tells you what it *means* | Undo |
|---|---|---|---|---|
| **{{NAME}}** | packages, services, ports, firewall, cron, users, config | per change | yes — plain language, with severity | selective, validated, with safety rails |
| **etckeeper** | `/etc` only | per file | no — raw text diff | `git checkout`; you decide what's safe |
| **Timeshift** | whole filesystem | whole system | no | whole-system restore |
| **AIDE / Tripwire** | file integrity, broadly | per file hash | no — "this hash changed" | none |
| **osquery** | everything, if you ask | per query | you write the query | none |

**etckeeper is better** if `/etc` is genuinely all you care about — it's simpler, older,
and has far more production behind it. **Timeshift is better** when you want the whole
machine back. **AIDE is better** at integrity monitoring against a signed baseline;
that's a different job and it's the right tool for it. **osquery is better** at ad-hoc
questions across a fleet.

{{NAME}} is trying to answer one question those don't: *what did that session change,
how bad is it, and can I put it back.*

## Docs

- Architecture and threat model: {{DATA:docs_arch_url}}
- Change kinds, with example narrations: {{DATA:docs_kinds_url}}
- What is and isn't stored: {{DATA:docs_secrets_url}}
- The eight revert rails, argued: {{DATA:docs_revert_url}}

## License

{{DATA:license}}
