---
target: Hacker News — the framing post, published alongside the Show HN, T₀ + 7 days
status: DRAFT
voice: .claude/rules/voice.md applies to every line here.
---

# Your agent has undo. Your server doesn't.

When an AI agent edits your code, you have a complete, boring, well-understood safety
net. You can see every character it changed with `git diff`. You can throw away a bad
change with `git checkout`. You can undo a merged one with `git revert`. Nobody thinks
of this as a feature. It's just the floor.

When the same agent edits your server, you have none of it.

It installs a package, and the only record is a line in `dpkg.log`. It changes an nginx
vhost, and the previous version is gone the moment the file is written. It adds a
sudoers drop-in, opens a port, sets a cron job, adds an SSH key. Each of those is a
one-way door. There is no `git diff` for `/etc`, no `git revert` for a systemd unit,
and — the part that actually bites — **no notification that any of it happened.**

You find out later. Usually from something else breaking, or from a scan, or from
nothing at all.

## This is a new shape of an old problem

Configuration drift is as old as servers. What's changed is the rate and the
attribution.

A human doing ops work makes a handful of changes an hour, remembers most of them, and
tends to feel the weight of the risky ones. An agent working from a one-line prompt
makes {{DATA:median_per_session}} changes in a session, doesn't remember anything
between sessions, and weighs `apt install htop` exactly the same as binding a database
to `0.0.0.0`. Both are just steps toward what you asked for.

That's not a criticism of the agents. It's a structural fact about the interface: you
gave a single instruction and got dozens of system changes, and there is no artifact
in between showing you the difference.

## What's already out there, honestly

This audience has all of these installed, and some of them are better than what I built
at the thing they do.

**etckeeper** puts `/etc` in git. If you only care about `/etc`, it's excellent and it
has a decade of production behind it. It doesn't watch packages, ports, firewall rules,
listening sockets, or users; it gives you a text diff rather than any notion of what a
change *means*; and it has no concept of one change being more alarming than another.

**Timeshift** does whole-system snapshots and restores. It's the right tool when you
want the machine as it was on Tuesday. It's the wrong granularity when you want one
vhost back and nothing else — restoring your whole root filesystem to undo a config
edit is a bigger event than the edit was.

**AIDE / Tripwire** tell you a file's hash changed. That's real integrity monitoring and
they're good at it. They tell you `/etc/ssh/sshd_config` differs from the baseline; they
don't tell you `PermitRootLogin` went from `no` to `yes`, which is the part you needed.

**osquery** is a query engine over system state, and if you know what to ask it, it will
tell you. It's not an undo, and it doesn't watch for you.

**Container/VM snapshots** solve this cleanly when everything lives in a container.
Plenty doesn't.

The gap between them isn't a missing feature. It's that none of them is trying to
answer the question "what did that agent session change, how bad is it, and can I put
it back" — because until recently nobody was asking it.

## What I think the design has to be

I built a thing ({{NAME}}, link at the bottom), but the design constraints are more
interesting than the implementation, and I'd rather argue about those.

**It must never be able to make things worse.** A tool that reverts system state is a
root-write amplifier: it takes content out of a database and writes it to `/etc` as
root. If the database is wrong, or drifted, or the file it produces is invalid, the
tool has just broken a working server in the name of fixing it. So:

- **Dry run by default.** It prints what it would do. Nothing happens without `--apply`.
  Not a flag on a code path — the plan and the apply are separate functions.
- **Selective by default. There is no "revert everything".** Not as a default, not
  behind a flag, not with a confirmation prompt. You name the changes you want back.
  Whole-system rollback is a different product, and a much more dangerous one, and
  Timeshift already does it properly.
- **Drift check.** If the current state doesn't match what was recorded, refuse and
  explain. The world moved on since that snapshot and quietly overwriting whatever
  happened in between is not an undo.
- **Validate before reload.** A restored nginx config passes `nginx -t` before nginx
  is touched; sudoers passes `visudo -c`; a unit passes `systemd-analyze verify`. If
  the checker is configured but not installed, the change is aborted — it never
  degrades into "no checker, carry on".
- **Some things are simply refused.** Package downgrades — reverting a version bump can
  reintroduce a patched CVE, and the tool doesn't know which. Edits to `/etc/passwd`.
  Deleting a user. It reports these with instructions for doing it by hand, and won't
  do them for you.

**And the one I'm proudest of, because it's the failure that actually happens:**

**The SSH lockout guard.** Any revert touching sshd config, the firewall, or
authorized_keys applies behind a confirmation timer. It makes the change, then you have
sixty seconds to run `{{NAME}} confirm` — and if you don't, it rolls itself back. The
timer is a systemd transient unit, not a goroutine in the CLI process, because the
exact scenario it exists for is the one where your SSH session dies and your terminal
is a black rectangle. A safety mechanism that lives inside the process that just lost
its connection is not a safety mechanism.

The rollback journal is written to disk *before* the action it reverses, for the same
reason. Killed between recording and acting, you get a harmless no-op. Killed the other
way round, you get an sshd_config nobody can log in through and no record of what was
there before.

## What it doesn't do

- No network calls. Not "telemetry off by default" — there is no outbound request
  anywhere in it. Nothing to configure, nothing to trust me about.
- No secret values stored, ever. Paths, modes, owners, sizes, hashes, key names. It
  does **not** detect every secret; the README names the cases it's known to miss,
  because you deserve to know them before you point it at your `/etc`.
- No auto-fixing. It won't restart your services, repair anything, or take an action
  you didn't ask for.
- No protection against an attacker who already has root. It's evidence, not a defence.
  Anyone with root can delete it.
- It watches system state, not your application. A bad migration is still all yours.

## The honest summary

Agents doing ops work is going to be normal, quickly, and the tooling gap isn't that
they're careless — it's that there's no diff. Everything else follows from that. You
can't review what you can't see, and you can't undo what wasn't recorded.

{{DATA:repo_url}}

---

## Show HN body (separate submission, same day)

**Show HN: {{NAME}} – see and undo what an AI agent changed on your Linux server**

When an agent edits your code you get `git diff` and `git revert`. When it edits your
server you get nothing — no record of the previous nginx config, no notice that a port
opened or a sudoers file appeared. {{NAME}} snapshots system state (packages, services,
ports, firewall, cron, users, config files), tells you in plain language what changed
between two points in time, and can selectively put some of it back.

The limits first, since they're the interesting part: it's dry-run by default and there
is no "revert everything" flag; package downgrades, user deletion and `/etc/passwd`
edits are refused outright rather than attempted; config reverts must pass the
service's own validator before the service is touched; anything touching sshd or the
firewall applies behind a 60-second confirm-or-auto-rollback timer. It makes zero
network calls and never stores secret values, and it does not catch every secret —
the known gaps are named in the README. It watches system state only, so your
application's own data is out of scope.

Single static Go binary, {{DATA:license}}. I ran it under a real agent with root for
thirty days and wrote up everything it changed: {{DATA:30day_post_url}}

{{DATA:repo_url}}
