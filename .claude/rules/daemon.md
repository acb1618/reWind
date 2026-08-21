# Daemon and trigger rules

Condensed from `docs/adr/0001-core-architecture.md` Decision 2 and the "Daemon
and systemd posture" section. Rationale lives there; obligations live here.

## The trigger set

| Trigger | Source | Debounce |
|---|---|---|
| `interval` | `rewind.timer` → `rewind-snapshot.service` (oneshot), default 15 min, ~10% jitter via `RandomizedDelaySec` | n/a |
| `apt` | `DPkg::Post-Invoke` hook at `/etc/apt/apt.conf.d/99rewind`, installed only by `rewind hook install` | none in this step |
| `fsevent` | fanotify (fallback inotify) on the configs allowlist, run by `rewind daemon` | 30s quiet, 5min hard ceiling — configurable via `[daemon]` in config.toml, ceiling never disabled |
| `manual` | `rewind mark "<label>"` | none |
| `wrap_begin` / `wrap_end` | `rewind wrap -- <command>` | none |
| `pre_revert` | Taken automatically before `revert --apply` | none (Step 9) |
| `boot` | Not implemented yet | — |

**The interval trigger's period and jitter are realized by the shipped
`rewind.timer` unit, not a config.toml field.** An operator changes them with
`systemctl edit rewind.timer`. `config.toml`'s `[daemon]` section only
controls the fsevent debounce and ceiling, because those are read by
`rewind daemon` itself, not by systemd.

**`SessionID`/session-window derivation (open/close, quiet-period closing,
labelled-window absorption) is deferred.** The ADR's full model needs
diff-based "activity" detection, which does not exist until the diff engine
(Step 7) does. Every snapshot's `SessionID` is empty for now. Do not bolt
session state onto this step's daemon loop; it belongs with the diff engine
that can actually derive activity correctly.

## Only `rewind daemon` is persistent

The interval and apt triggers never need a resident process — a systemd timer
and an apt hook both just exec `rewind snapshot`. `rewind daemon` exists
*only* for the fsevent trigger, because fanotify/inotify need a continuously
running event loop. Nothing else in this codebase should grow a background
goroutine loop; if a future trigger needs one, it goes through this same
process, not a second daemon binary.

## Failure posture, restated for this layer

- **`rewind snapshot` always exits 0 except for genuine misuse** (a bad
  `--trigger` value, an unreadable config, a store that cannot be opened at
  all). A *snapshot* failure — a collector erroring, the store lock timing
  out — is logged and swallowed. This command is wired into both the systemd
  timer and the apt hook; neither may ever see a failed exit status because
  rewind had a bad day. The apt hook line also carries `|| true` as belt-and-
  suspenders on top of this.
- **`rewind daemon` treats "no watcher could be started" as a clean exit, not
  a failure.** fanotify and inotify both being unavailable (no
  `CAP_SYS_ADMIN`, a very old kernel, a sandboxed container) is logged at
  `WARN` and `Run` returns nil. A persistent process with nothing left to
  watch has nothing to gain from `Restart=on-failure` churning it.
- **Never hold the store's write lock across a collector run.** `Store.Put`
  already acquires and releases the lock only around the write itself (see
  `.claude/rules/storage.md`); every trigger path goes through
  `internal/snapshot.Take`, which calls `collect.Run` (no lock) and then
  `Put` (lock for the write only) — nothing in this layer adds a wider lock
  of its own.

## Resource ceilings and hardening (`packaging/systemd/`)

`rewind.service` (the persistent daemon) and `rewind-snapshot.service` (the
timer's oneshot) both carry: `Nice=10`, `IOSchedulingClass=idle`,
`MemoryMax=128M`, `OOMScoreAdjust=750`, `TasksMax=64`, `PrivateTmp=yes`,
`ProtectHome=yes`, `NoNewPrivileges=yes`. `rewind.service` additionally sets
`Restart=on-failure`; the oneshot does not, since a timer-invoked process has
nothing to restart into.

**`OOMScoreAdjust=750` is a design statement, not a tuning knob.** Under
memory pressure the kernel should kill `rewind` before it kills the database
the operator actually runs.

**`ProtectHome=yes` has a known tension with `configs.app_roots`.** If an
operator points `app_roots` at a path under `/home`, this hardening flag can
block reads there. This is the ADR's locked value, kept as-is rather than
silently loosened — an operator who hits this uses a `systemctl edit` drop-in
to relax it for their box, and `rewind doctor` (Step 11) is where this
should eventually be surfaced as a diagnosable warning.

## Vendor hooks stay out of `internal/`

The Claude Code `SessionStart`/`SessionEnd` snippet lives only in
`docs/claude-code-integration.md`. It calls `rewind mark`, the same command
available to any shell — it has no privileged path into the daemon, and
nothing under `internal/` imports or assumes it exists. Removing the doc file
changes nothing about what rewind can do.
