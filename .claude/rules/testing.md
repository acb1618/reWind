# Testing rules

`test/vm` is the real-VM integration harness for Step 10, gated behind
`-tags=integration` (`make integration`) so `go test ./...` never needs
QEMU/KVM. It boots real Ubuntu 22.04/24.04 guests, installs the binary
this checkout just built, and drives it exactly as an operator would.

- **Every new `ChangeKind` requires a matching VM scenario before
  merge.** If a change adds or extends a `model.ChangeKind`, `test/vm`
  must gain (or an existing scenario must be extended to cover) a real
  provision → snapshot → mutate → snapshot → detect → revert → assert
  scenario exercising it on a real box, not just a unit-level fixture.
  This is what keeps the diff taxonomy honest against real system
  behavior, not only `internal/model`'s own tables.
- **The ten scenarios and what each proves:**
  - S1 (nginx `server_name` change) — the baseline detect + revert +
    reload path every later scenario builds on.
  - S2 (a bare `redis-server` bound to `0.0.0.0`) — CRITICAL port
    exposure, revert refused, the manual `fix_hint` is proven to
    actually close the exposure. Runs a plain process rather than a
    Docker container: the ports facet keys off the listening socket,
    not off Docker, so this is a deliberate substitution, not a gap.
  - S3 (a root `/etc/crontab` entry) — cron facet detect + revert.
  - S4 (a new user + a sudoers.d file) — REFUSED user creation versus
    a separately revertable sudoers entry, asserted independently
    against each change id, not as one bundled refusal.
  - S5 (`iptables -F` after `ufw` is configured) — REFUSED, not
    auto-reverted: `KindFirewallFlushed` discards individual rule text
    on collapse, so there is nothing to replay. The manual fix
    (`ufw reload`) is proven to actually reprogram the kernel table.
    This scenario does not assert "connectivity is cut, then
    restored" — but on a fresh `ufw enable`, that assertion would be
    backwards, not merely inapplicable: ufw's default incoming policy
    *is* the kernel's INPUT chain policy (DROP, out of the box), and
    `iptables -F` flushes rules, never chain policy, so a flush under
    ufw's real default locks a box out rather than opening it,
    confirmed against a real guest. The setup explicitly forces the
    INPUT policy to ACCEPT — a deliberate substitution, same pattern as
    S2's bare process — so the scenario this kind exists to prove (the
    flush opens the box wide, CRITICAL) is the one actually exercised;
    this harness has no way to drive a guest that has locked out its
    own SSH session. `iptables -F` alone is also not a real flush under
    a dual-stack `ufw`: it clears nft's `ip filter` table but leaves
    `ip6 filter` — ufw's complete, separate IPv6 chains — untouched,
    confirmed against a real guest by a differ that correctly refused
    to collapse the change while IPv6 rules genuinely still remained.
    The scenario flushes both families. `ufw reload` then restores
    ufw's real defaults, INPUT policy DROP included, which undoes the
    ACCEPT substitution the setup depends on and locks the harness out
    — permanently, not slowly; three CI runs were spent widening
    timeouts against what turned out to be a steady state. So the fix
    runs **detached**, captures `iptables -S`/`ip6tables -S` to files
    on the guest, and only then tears the ruleset back down to hand
    the SSH channel back. Every assertion reads a capture taken before
    that hand-back, so it judges ufw's reload and never the harness's
    own substitution. Rule counts count `-A` lines, not output lines:
    a fully flushed table still prints its three `-P` policy lines, so
    counting lines would let "the fix restored something" pass on a
    table where it restored nothing.
  - S6 (nginx broken twice) — rail 6 (validate before reload) blocks a
    revert whose candidate content is itself invalid, leaving the
    on-disk file and the running service untouched.
  - S7 (`PermitRootLogin no`, unconfirmed) — rail 7 (the confirm
    window plus the boot-time reconcile unit) rolls the change back
    on its own; runs at `config.MinConfirmWindow` (10s), the shortest
    window the codebase allows, not the real 60s default, so the
    suite doesn't spend minutes waiting out timers.
  - S8 (planted secrets across a real VM's real store) — pulls the
    whole store off the guest and runs the same scan-every-surface
    technique `test/secretgate` uses in-process (reimplemented
    standalone in `test/vm/secrets_scan.go`, since the original is
    `*testing.T`-coupled test code), plus an independent live
    `rewind doctor --show-redactions` check on the guest itself.
  - S9 (disk filled to real capacity) — asserts today's actual
    graceful-degradation behavior (logged failure, exit 0, no crash,
    store stays uncorrupted, host stays reachable), not the
    "prune-then-read-only" mechanism `architecture.md` describes
    aspirationally — no free-space-floor code exists in
    `internal/store` yet. Building that mechanism is a separate,
    undecided piece of future work, not something this step added.
  - S10 (a corrupted loose git object) — `rewind doctor --repair`
    detects it, quarantines the store to `store.corrupt.<timestamp>`
    (never deleted), and starts a fresh one. This is the capability
    that motivated adding `doctor --repair` in this same step; see
    `internal/store/repair.go`.
- **A scenario's context is its guest's lifetime.** `boot` starts
  QEMU with `exec.CommandContext`, so the context
  `newScenarioVMFor` returns is what keeps the kernel alive — when
  it expires the guest is SIGKILLed, and the first symptom is an
  EOF from SSH that reads exactly like the box having died on its
  own. Anything measured in hours asks `newScenarioVMFor` for a
  lifetime covering the whole run; handing a long context to
  `v.Run` while the guest was booted under a short one buys
  nothing. This is what failed the nightly `24h-soak` every night:
  a 24-hour test on a guest with a ten-minute lifetime, dying at
  its first post-sleep command.
- **Nothing waits on a detached guest sequence by reconnecting.**
  `systemd-run` returns as soon as the unit is queued, while SSH is
  still healthy, so a reconnect succeeds immediately and proves
  only that the guest was already reachable — the reads that
  follow then race a unit still writing its captures. S5 waits for
  a sentinel file the sequence touches last, tolerating the
  connection loss in between.
- **CI gate names, exactly as they appear in
  `.github/workflows/ci.yml` and `.github/workflows/soak.yml`:**
  `lint`, `test`, `secret-gate`, `revert-rails`, `vm-integration`
  (per-PR, both Ubuntu versions), and `24h-soak` (nightly schedule
  only, gated behind `REWIND_VM_SOAK=1` so a per-PR run of
  `test/vm`'s own test binary skips `TestSoak_24Hour` instantly
  instead of running a day-long test on every pull request).
- **Removing or weakening any of these gates requires a superseding
  ADR**, the same rule every other gate in this repo follows.
