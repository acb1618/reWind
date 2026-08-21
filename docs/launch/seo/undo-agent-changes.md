---
target query: "undo changes an AI agent made to my server"
status: DRAFT. Static page, no tracking scripts.
note: The answer comes before the tool. A page that withholds the answer to force
      an install ranks badly and deserves to.
---

# How to undo changes an AI agent made to your server

**Short answer:** there is no single undo. You have to find the changes first, and
most of them are recoverable if you work through the list below in order. Start with
packages and services, because those have logs. Config files are the hard part —
unless something was backing them up, the previous version is gone.

If you're mid-incident, work top to bottom. Nothing here needs anything installed.

## 1. Find out what changed, in this order

**Packages** — `dpkg.log` has timestamps, so you can scope to the session.

```bash
grep -E ' (install|upgrade|remove) ' /var/log/dpkg.log | tail -50
```

On RHEL/Fedora: `dnf history` then `dnf history info <id>`.

**Services** — anything started, stopped, enabled, or masked shows up here.

```bash
journalctl --since "2 hours ago" -u '*' | grep -iE 'started|stopped|reloaded|failed'
systemctl list-units --state=failed
```

**Listening ports** — the change most likely to matter and least likely to be noticed.

```bash
ss -tlnp
```

Anything bound to `0.0.0.0` or `::` is reachable from outside the machine. That's the
line to read carefully.

**Recently modified config files** — this is your best proxy for "what did it edit".

```bash
find /etc -type f -mmin -240 -printf '%T+ %p\n' 2>/dev/null | sort
```

Widen `-mmin` to cover the whole session. `-mmin -1440` is the last day.

**Firewall, cron, users, SSH keys:**

```bash
ufw status verbose ; iptables -S ; nft list ruleset
cat /etc/crontab ; ls -la /etc/cron.d/ ; crontab -l -u root
tail -20 /etc/passwd ; ls -la /etc/sudoers.d/
cat /root/.ssh/authorized_keys ; cat /home/*/.ssh/authorized_keys
```

## 2. Undo what's recoverable

**Packages it installed:** `apt remove <pkg>` — check `apt-mark showmanual` first so
you don't pull out something that was already there.

**Packages it upgraded:** be careful. Downgrading can reintroduce a security fix you
now don't have. Read the changelog before you roll a version back, and prefer fixing
forward.

**Services:** `systemctl disable --now <unit>` to undo an enable, `systemctl unmask` to
undo a mask.

**Firewall:** `ufw reset` then reapply your rules, or reload your saved ruleset with
`iptables-restore < yourfile` / `nft -f yourfile`. If you have no saved ruleset, you're
rebuilding by hand.

**Users and sudo:** `rm /etc/sudoers.d/<name>` to remove a sudo grant — run
`visudo -c` afterwards to confirm you haven't broken sudo for everyone. Deleting a
user is a bigger decision than it looks; check what it owns first with
`find / -user <name> 2>/dev/null | head`.

**SSH keys:** remove the offending line from `authorized_keys`. Keep a second session
open while you do this.

## 3. Config files: the honest part

If you already had one of these, you're fine:

- **etckeeper** — `cd /etc && git log` and `git diff`. This is the best case.
- **A backup or VM snapshot** — restore the single file, not the whole system.
- **`.bak` / `.dpkg-old` files** — some tools leave them: `find /etc -name '*.bak' -o -name '*.dpkg-old'`.
- **The package's pristine copy** — `apt-get install --reinstall -o Dpkg::Options::="--force-confask" <pkg>`
  gets you the shipped default, not your version, but it beats nothing.

If you had none of those, the previous content of that file is not on the machine
anymore. Reconstruct it from your configuration management, your notes, or the
package defaults, and validate before you reload:

```bash
nginx -t
sshd -t -f /etc/ssh/sshd_config
visudo -c -f /etc/sudoers.d/yourfile
systemd-analyze verify /etc/systemd/system/your.service
```

**Always validate before restarting sshd, and always keep a second SSH session open
while you do.** A bad sshd_config plus one closed terminal is how a recoverable
afternoon becomes a console-access afternoon.

## 4. So this doesn't happen again

The reason step 3 is painful is that nothing recorded the file before it was edited.
Any of these fixes that:

- **etckeeper**, if `/etc` is all you care about. Mature, simple, well understood.
- **Filesystem or provider snapshots** before an agent session, if your setup supports
  them. Coarse, but reliable.
- **{{NAME}}**, which is what I build: it snapshots system state around agent sessions —
  packages, services, ports, firewall, cron, users and config files — tells you in
  plain language what changed, and can selectively put config files, cron entries,
  sudoers files and SSH keys back. Dry-run by default, validates before it reloads
  anything, refuses package downgrades and `/etc/passwd` edits, and makes no network
  calls. It doesn't store secret values, and it doesn't catch every secret — the
  README names what it misses.

{{DATA:repo_url}}

**Related:** [What did Claude Code change on my VPS?](what-did-claude-code-change.md) ·
[Rolling back an nginx config after an AI agent edited it](rollback-nginx-after-agent.md)
