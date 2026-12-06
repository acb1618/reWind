# rewind

rewind records the state of a Linux server and tells you, in plain language, what changed. You can put some of those changes back.

A package install, a config edit, or a program that opens a port can all leave the machine different from the last time you looked. rewind does not say who made a change or why. It shows you the difference, how serious it is, and whether it can put that one change back.

Each record is a full picture of the machine at that moment. `rewind diff` compares two of them. With no flags, it compares the two most recent records. The first line of a change is the consequence. For a Redis server that starts accepting connections from the public internet, that line is:

> Your Redis database is now reachable from the public internet, not just from this server.

`rewind diff --verbose` adds who is affected. For that Redis case it adds: anyone who finds it can read or delete everything it stores.

rewind is one static binary. It is built with `CGO_ENABLED=0`. The program makes no network calls: no telemetry, no account, no phone-home.

## What it watches

Every snapshot records:

- Installed packages, on a Debian-family system, via `dpkg-query`. `snap` and `flatpak` are included when those commands are installed. An RPM inventory is not collected.
- systemd services: whether each one is running, and whether it is enabled.
- Listening TCP and UDP ports, via `ss`.
- Firewall rules. rewind reads `nft` if it is installed, otherwise `iptables`, otherwise `ufw`.
- Scheduled work: `/etc/crontab`, `/etc/cron.d`, the hourly/daily/weekly/monthly directories, each user's crontab, and systemd timers.
- Accounts: users and groups (name, id, home, shell — never a password), sudoers, and SSH `authorized_keys` as fingerprints. The key itself is not kept.
- Config files on a short list:

```
/etc/nginx/**
/etc/caddy/**
/etc/apache2/**
/etc/ssh/sshd_config
/etc/ssh/sshd_config.d/**
/etc/systemd/system/**
/etc/systemd/network/**
/etc/docker/daemon.json
/etc/hosts
/etc/fstab
/etc/resolv.conf
/etc/apt/sources.list
/etc/apt/sources.list.d/**
```

That list is the default. Add paths, or exclude them, in `/etc/rewind/config.toml`. If the file is missing, rewind uses the list above. An excluded path is never opened and never stored, and an exclusion wins over the default list. There is no setting that stores a secret file's contents.

```toml
[configs]
watch = ["/opt/myapp/conf/**"]
deny = ["/etc/nginx/certs/**"]
app_roots = ["/srv/myapp"]
```

`app_roots` is where rewind looks for Docker Compose files, a few levels down, skipping dependency directories such as `node_modules`. There is no default. Home directories are not walked unless you name them.

If rewind cannot read one of these areas on a given snapshot — the command is missing, or it fails — it reports the gap. Deletions are reported only from a read that succeeded.

## What it never stores

Secret values are not stored.

For a config file, rewind may store the path, mode, owner, size, mtime, a SHA-256 of the file, the names of keys, and hashes of values. When the file passes the checks below, the text is stored too, with credential-shaped lines removed.

A file whose name, contents, or entropy mark it as a credential is stored as metadata only: path and key names, no contents. A PEM private key is treated that way whatever the file is called. So is a binary file. After line redaction, rewind reads its own output again. If a high-confidence credential pattern is still there, the whole file is stored as metadata only.

rewind does not detect every secret. These get through:

- a secret passed as a command argument, such as `--password hunter2`
- a short value under a key name rewind does not recognise, such as `dbpw: cat123`
- a secret that was deliberately encoded

Value hashes are SHA-256 with no key, cut to 16 hex characters. They show that a value changed. They do not keep the value secret. The hash of a short password can be looked up, and for a one-line credential file the hash of the whole file is the same kind of lookup.

Before you trust a machine with this, run:

```bash
sudo rewind doctor --show-redactions
```

For each watched file it reports whether the contents would be stored, why not when they would not, how many lines were redacted, and which key names were found. It never prints a value. It does not need a store, so you can run it before `rewind init`.

A config whose values were redacted, or that was stored as metadata only, cannot be restored. The missing bytes are the secret, and putting a half-redacted file back would hand the service a broken config.

## Where the data lives

`rewind init` creates the store at `/var/lib/rewind`. Override the path with `--store`.

The directory is mode `0700`. rewind refuses to open it if group or world can read it, if it is a symlink, or if it is not owned by the user running rewind. Run rewind as root. The history is a git repository at `/var/lib/rewind/store`, next to an index at `/var/lib/rewind/index.db`.

A backup of the server that includes `/var/lib/rewind` includes this history. That is why secret values stay out of it.

`rewind prune` prints how it would thin that history and removes nothing until you pass `--apply`. The default keeps every snapshot for 7 days, then one per hour for 30 days, then one per day for a year. A snapshot with a label is kept at any age. Pruned snapshots drop out of `rewind list`, `show`, and `diff`.

Nothing in the rewind binary leaves the machine. The install script in the next section is the exception: it downloads a release. After the binary is installed, rewind stays on the box.

If a snapshot fails, rewind writes the error to the system log and exits successfully. A problem inside rewind does not mark the machine as failed, and rewind does not restart or repair a service on its own.

## Install

rewind runs on Linux. This repository has four ways to get the binary. The `.deb` is the one that also installs the timer and the file watcher.

### .deb

`make deb` builds a `.deb` for `linux/amd64` and `linux/arm64` with [nfpm](https://nfpm.goreleaser.com/), using `packaging/nfpm.yaml`. You need nfpm on the machine that runs `make deb`. The package:

- installs the binary at `/usr/bin/rewind`
- installs unit files for a 15-minute timer, a one-shot snapshot, the file watcher, and a boot-time check that undoes a change nobody confirmed before a restart
- creates `/var/lib/rewind` at mode `0700`

Installing the package reloads the list of units. It does not enable or start anything. Removing the package stops and disables `rewind.timer` and `rewind.service` if you had enabled them. It leaves `rewind-confirm-reconcile.service` as it is, and it does not delete `/var/lib/rewind`. When you want the history gone, remove that directory yourself.

Install a built package with `dpkg -i`.

### Install script

`packaging/install.sh` documents this command:

```bash
curl -fsSL https://get.rewind.sh/install.sh | sh
```

On Linux `x86_64` or `arm64`, the script downloads `rewind_linux_amd64.tar.gz` or `rewind_linux_arm64.tar.gz` and `checksums.txt` from the GitHub releases of `rewind-project/rewind`, checks the SHA-256, and copies the single binary to `/usr/local/bin/rewind`. Set `REWIND_INSTALL_DIR` to choose another directory. Set `REWIND_VERSION` to a release tag to skip "latest". The script uses `sudo` only when that directory is not writable by you. It does not install unit files, and it does not start rewind.

To do those steps yourself: download the tarball and `checksums.txt` from that release, run `sha256sum -c checksums.txt --ignore-missing`, unpack, and `sudo install -m 0755 rewind /usr/local/bin/rewind`. A `.deb` from the same releases page installs with `dpkg -i`.

The unit files in this repository call `/usr/bin/rewind`. The script installs to `/usr/local/bin/rewind`. Use the `.deb` when you want the timer and the file watcher packaged with the binary.

### Static tarball

`make dist` builds `dist/rewind_linux_amd64.tar.gz` and `dist/rewind_linux_arm64.tar.gz`, each containing one `rewind` binary, and writes `dist/checksums.txt` over both. Same checksum file the install script verifies.

### Homebrew

`packaging/homebrew/rewind.rb` is a Homebrew formula for the rewind command, including on a Mac, for people who manage a Linux server from there. The install line the formula documents is:

```bash
brew install rewind-project/tap/rewind
```

The URL and checksum in the formula in this repository are placeholders a release is meant to fill in. `make dist` builds the Linux tarballs. It does not build the Darwin tarballs the formula also names. Snapshots and the file watcher run on the Linux server.

## First run

Whatever you installed, the first command is:

```bash
sudo rewind init
```

`init` prints the paths it will watch, what it will not store, and the directory the data will live in. It then waits. The prompt is `Set this up now? [y/N]`. `y` or `yes` creates the store. Anything else prints `Not set up. Nothing was written.` and exits. `--yes` skips the question.

Then take the first record:

```bash
sudo rewind snapshot
```

### Taking records on a schedule

After the `.deb` is installed, turn the pieces on yourself.

```bash
sudo systemctl enable --now rewind.timer
```

`rewind.timer` takes a snapshot about every 15 minutes. A short random delay keeps machines installed from the same image from all writing at once.

```bash
sudo systemctl enable --now rewind.service
```

`rewind.service` runs `rewind daemon`, which watches the config paths. By default, a burst of writes becomes one snapshot after the files have been quiet for 30 seconds, and never later than 5 minutes after the burst started.

```bash
sudo systemctl enable rewind-confirm-reconcile.service
```

That unit runs `rewind rollback --expired` at boot. The 60-second wait described under [Putting a change back](#putting-a-change-back) is a short-lived timer. It does not survive a restart. This unit is what undoes a change that was still waiting when the machine rebooted. The package installs the unit and leaves it disabled.

```bash
sudo rewind hook install
```

That writes an apt hook at `/etc/apt/apt.conf.d/99rewind`, so a snapshot is taken after apt finishes a package change. `sudo rewind hook uninstall` removes it. Neither command runs unless you ask.

You can also record by hand, with no timer and no hook:

```bash
sudo rewind mark "before the deploy"
sudo rewind wrap -- your-command --flags
```

`mark` takes one labelled snapshot. A label keeps that snapshot when you prune. `wrap` takes a snapshot, runs the command you named (no shell in between), takes another snapshot, and prints which areas differ. The sentences are in `rewind diff`.

Hooks from Claude Code, Cursor, or any other agent are optional. rewind records the machine without them. The only hook document in this repository is [docs/claude-code-integration.md](docs/claude-code-integration.md), and that hook runs `rewind mark`.

## Reading what changed

```bash
sudo rewind diff
sudo rewind diff --since 24h
sudo rewind diff --between <older>,<newer>
sudo rewind diff --verbose
sudo rewind list
sudo rewind show <snapshot-id>
sudo rewind doctor
```

`rewind diff` numbers each change. Those numbers are what `revert` takes. `rewind list` prints recent snapshots, newest first, with the time and any label. `rewind show` prints what one snapshot recorded. `rewind doctor` prints a short health report: free disk, whether the store opens, which areas of this machine rewind can read, and whether the apt hook and the unit files are present.

`rewind doctor --repair` renames a damaged store to `<path>.corrupt.<timestamp>` (for the default path, `/var/lib/rewind.corrupt.<timestamp>`) and starts an empty store in its place.

## Putting a change back

`rewind revert` changes nothing until you pass `--apply`. You name changes by the numbers `rewind diff` printed. There is no flag that reverts every change.

```bash
sudo rewind revert --change 3,7
sudo rewind revert --change 3,7 --apply
```

The first command prints the plan. The second carries it out. For each change you named, the plan says whether rewind will apply it or leave it to you, and why.

Before it writes anything, rewind does all of the following:

1. It prints the plan. `--apply` is what makes a change happen.
2. It takes a fresh snapshot first, labelled `pre-revert`, so the revert itself is something you can look at and undo.
3. It stops if the machine no longer matches the recorded state, and it says what drifted. `--force` skips that comparison. Validation, the confirmation timer, and the refusals below still apply.
4. It will not install, remove, or downgrade a package. That means downloading software, or removing packages you might still want, and rewind makes no network calls. The plan tells you the command to run yourself.
5. It will not edit `/etc/passwd` or `/etc/group`, and it will not delete a user. A wrong write there can lock people out and orphan every file that user owns.
6. It will not close a listening port. A port is a program holding a socket. The report names the program; you stop or reconfigure it.
7. It will not restore a secret value. The value was never stored, so there is nothing to write back.
8. It checks a config with the service's own checker before it reloads the service: `nginx -t`, `apachectl configtest`, `sshd -t`, `caddy validate`, `systemd-analyze verify` for units, `visudo -c` for sudoers. A failed check leaves that file as it was. If the checker rewind expects is not installed, that change is aborted.
9. For a change that touches sshd config, the firewall, or `authorized_keys`, it applies the change and then waits 60 seconds for you to run `rewind confirm`. If you do not, rewind puts the previous contents back. The wait is armed with the service manager, so it still fires if your SSH session has already died. If that timer cannot be armed, the change is not applied.
10. It applies one change fully or not at all. If one change in a set fails partway, rewind stops, says exactly which ones were applied, and does not continue.

`rewind confirm` keeps a change that is waiting on that timer. `rewind confirm --status` shows what is waiting and how long is left. `rewind rollback` puts back a change nobody confirmed.

rewind writes only paths it was already allowed to read: the config list above (minus anything you denied), `/etc/sudoers` and `/etc/sudoers.d`, system crontabs, and the `authorized_keys` file of the account the change names. While a guarded change is waiting, the previous file contents sit in `/var/lib/rewind/pending`.

`--no-reload` restores files and does not tell the service to re-read them. Outside `revert --apply`, rewind does not restart, reload, or repair a service.

Anyone who already has root can delete `/var/lib/rewind`. rewind keeps a record of what changed. It does not stop someone who can already do that.

## Building

```bash
make build
```

`make build` compiles `bin/rewind` with `CGO_ENABLED=0`. The result is one static binary. The project is Go 1.23 or later; `go.mod` in this tree requires Go 1.25, so build with that.

`make test` runs the tests. `make dist` and `make deb` are the packaging targets above.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Further reading

- What a snapshot contains and how it is stored: [docs/adr/0001-core-architecture.md](docs/adr/0001-core-architecture.md)
- Why revert prints a plan first, and the argument for each check: [docs/adr/0002-revert-safety.md](docs/adr/0002-revert-safety.md)
- What may be stored, and the known gaps, in full: [.claude/rules/secrets.md](.claude/rules/secrets.md)
- The revert checks, and the paths revert is allowed to write: [.claude/rules/revert.md](.claude/rules/revert.md)
