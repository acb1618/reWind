---
target query: "what did claude code change on my vps"
status: DRAFT. Static page, no tracking scripts.
note: Names Claude Code because that is the query. Nothing under internal/ depends on
      a vendor hook (.claude/rules/daemon.md) and this page must not imply otherwise —
      it says so explicitly near the bottom.
---

# What did Claude Code change on my VPS?

**Short answer:** Claude Code keeps a transcript of its session, and that's the first
place to look — but the transcript records what it *ran*, not what the machine looks
like now. For system state you have to ask the machine. Both halves are below.

This applies to any agent with shell access. Nothing here is specific to Claude Code
except the first section.

## 1. Read the session back

Claude Code stores session transcripts locally on the machine it ran from, under
`~/.claude/projects/`. Resuming the session (`claude --resume`) and scrolling back
gives you the commands it ran and the files it edited. If it ran on your laptop and
operated on the VPS over SSH, the transcript is on the laptop, not the VPS.

Two limits worth knowing before you rely on this:

- It shows what was **attempted**, not what resulted. A command that partly succeeded
  looks the same as one that fully did.
- It doesn't show **side effects**. `apt install nginx` is one line in the transcript
  and a dozen changes on the box: a new user, a unit file, a listening socket on :80,
  files across `/etc/nginx`.

So the transcript tells you what it was trying to do. The machine tells you what
happened.

## 2. Ask the machine

Scope the time windows to when the session ran.

**Packages:**

```bash
grep -E ' (install|upgrade|remove) ' /var/log/dpkg.log | tail -50
```

**Services started, enabled, or failed:**

```bash
journalctl --since "3 hours ago" | grep -iE 'started|stopped|enabled|masked|failed'
systemctl list-units --state=failed
```

**Anything now listening — check this one even if nothing looks wrong:**

```bash
ss -tlnp
```

A line bound to `0.0.0.0` or `::` is reachable from the internet. A database or cache
that shows up that way (`5432`, `6379`, `27017`, `3306`, `9200`) is the single most
common serious outcome of an agent session, and it's almost never deliberate — it's
the shortest path to "make it reachable from the app".

**Config files touched during the session:**

```bash
find /etc -type f -mmin -180 -printf '%T+ %p\n' 2>/dev/null | sort
```

**Firewall, cron, users, keys:**

```bash
ufw status verbose
cat /etc/crontab ; ls -la /etc/cron.d/
ls -la /etc/sudoers.d/ ; tail -20 /etc/passwd
cat /root/.ssh/authorized_keys
```

**A new sudoers file or a new authorized key is worth reading closely.** Both are
reasonable things for an agent to create while doing what you asked — a deploy user
that can restart services needs sudo — and both are a permanent grant that outlives
the session.

## 3. What you can't reconstruct

Config file *contents*. `find` tells you `/etc/nginx/sites-available/default` was
modified at 14:32. It cannot tell you what was in it at 14:31. Unless something was
recording it — etckeeper, a backup, a VM snapshot — that content is gone.

This is the gap. Everything else on this page leaves a trace somewhere. Config edits
don't.

## 4. Recording it next time

- **etckeeper** puts `/etc` under git. Good, mature, `/etc`-only.
- **Provider or filesystem snapshots** before a session. Coarse but dependable.
- **{{NAME}}** — what I build. It snapshots system state (packages, services, ports,
  firewall, cron, users, config files), narrates the difference in plain language
  instead of a raw text diff, and can selectively revert. Wrap a session with
  `{{NAME}} wrap -- <command>` or bracket it with `{{NAME}} mark`, and afterwards
  `{{NAME}} diff` tells you what that window changed.

  It's a single static binary that makes **no network calls** and never stores secret
  values — paths, modes, owners, sizes, hashes and key names only. It does not catch
  every secret and the README names the gaps.

**It has nothing to do with Claude Code specifically.** There's no plugin, no hook
dependency, no integration required — it watches the machine, so it works the same
whether the changes came from Claude Code, Cursor, a colleague, a runaway script, or
you at 2am. There's an optional shell snippet in the docs that calls `{{NAME}} mark`
at session start and end, and it's exactly the command any shell can run.

{{DATA:repo_url}}

**Related:** [How to undo changes an AI agent made to your server](undo-agent-changes.md) ·
[Rolling back an nginx config after an AI agent edited it](rollback-nginx-after-agent.md)
