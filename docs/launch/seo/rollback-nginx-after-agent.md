---
target query: "rollback nginx config after ai agent"
status: DRAFT. Static page, no tracking scripts.
note: Most specific query of the three and the most likely to be typed mid-incident.
      Answer fast, validate before reload, keep the tool at the bottom.
---

# Rolling back an nginx config after an AI agent edited it

**Short answer:** find a previous copy of the file, put it back, run `nginx -t`, and
only then reload. If `nginx -t` fails, do not reload — the currently running nginx is
still serving with the old config in memory, and it's the only thing keeping your site
up.

That last point is the one people get wrong under pressure. **A broken config on disk
doesn't take your site down. Reloading it does.**

## 1. Don't reload yet

```bash
nginx -t
```

If that passes, nginx will accept the current file. If it fails, you have time —
nginx is still running on the config it loaded last. Fix the file first.

Find what was touched and when:

```bash
find /etc/nginx -type f -mmin -180 -printf '%T+ %p\n' | sort
```

## 2. Find a previous copy

In order of how likely each is to exist:

**etckeeper**, if you have it:

```bash
cd /etc && git log --oneline -- nginx/ | head
git diff HEAD~1 -- nginx/sites-available/default
git checkout HEAD~1 -- nginx/sites-available/default
```

**A backup file left behind** — some editors and tools leave one:

```bash
find /etc/nginx -name '*.bak' -o -name '*~' -o -name '*.dpkg-old' -o -name '*.save'
```

**A VM or filesystem snapshot** — mount it and copy the single file out. Don't restore
the whole system to undo one vhost.

**The package default:**

```bash
apt-get install --reinstall -o Dpkg::Options::="--force-confask" nginx-common
```

This gets you nginx's shipped config, not yours. It's a floor, not a rollback.

**Your configuration management** — Ansible, Puppet, a dotfiles repo, the Terraform
that built the box. If a playbook generated this file, re-running it is the cleanest
fix on this page.

If none of those exist, the previous content isn't on the machine. Rebuild it from
what the site needs to serve and validate as you go.

## 3. Put it back safely

```bash
cp /etc/nginx/sites-available/default /etc/nginx/sites-available/default.broken
cp /path/to/previous /etc/nginx/sites-available/default
nginx -t
```

**Only if `nginx -t` passes:**

```bash
systemctl reload nginx
```

Use `reload`, not `restart`. Reload re-reads config without dropping connections; if
the new config is bad, reload fails and the old workers keep serving. Restart tears
everything down first.

Then confirm it's actually serving:

```bash
curl -sI localhost | head -1
systemctl status nginx --no-pager
journalctl -u nginx --since "5 minutes ago" --no-pager
```

## 4. What an agent typically changes in nginx

Worth checking specifically, because these are the edits that come back later rather
than immediately:

- **`server_name`** — a vhost that stops matching silently falls through to the
  default server. The site "works" and serves the wrong thing.
- **`listen`** — a new `listen` line, or a removed `ssl`, or a port change.
- **`proxy_pass`** — pointed at a new upstream, port, or scheme.
- **`root` / `try_files`** — a changed document root serves a stale build.
- **Certificate paths** — `ssl_certificate` moved to a path that doesn't exist yet.
- **A new file in `sites-enabled/`** — check the whole directory, not just the file
  you think was edited: `ls -la /etc/nginx/sites-enabled/`.

Also check nothing else got exposed while it worked:

```bash
ss -tlnp | grep -v 127.0.0.1
```

## 5. Recording it next time

The reason step 2 is a scavenger hunt is that nothing kept the previous version.

- **etckeeper** — `/etc` in git. If nginx is your main concern, this alone solves it.
- **{{NAME}}** — what I build. It snapshots system state around agent sessions and can
  restore a config file to its previous content. Relevant to this page specifically:
  **it runs `nginx -t` against the restored config before nginx is touched**, and if
  validation fails it aborts that change and leaves the file exactly as it was. That's
  a hard rule, not a flag — a configured checker that isn't installed aborts the
  change too, rather than proceeding without one.

  It's also dry-run by default: `{{NAME}} revert` prints what it would do, and nothing
  happens without `--apply`. Single static binary, no network calls, no secret values
  stored.

{{DATA:repo_url}}

**Related:** [How to undo changes an AI agent made to your server](undo-agent-changes.md) ·
[What did Claude Code change on my VPS?](what-did-claude-code-change.md)
