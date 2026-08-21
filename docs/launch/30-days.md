---
target: r/selfhosted
status: DRAFT — every {{DATA:...}} slot is filled from test/vm/agentsoak/report.go
        output at T₀−3 days. Do not guess a single number in this file.
voice: .claude/rules/voice.md applies to every line here, same as to the binary.
---

# I let an AI agent run as root on my server for 30 days. Here's everything it changed.

I gave an AI coding agent root on a VPS and let it do real ops work for thirty days —
set up vhosts, clean up disk, add monitoring, rotate keys, harden sshd. Normal
requests, the kind you'd actually make. I didn't sandbox it and I didn't review
anything as it went.

I did record everything it touched. This is that record.

## The setup

{{DATA:vps_spec}} running Ubuntu 24.04, provisioned like a box I'd actually use:
nginx in front of {{DATA:app_stack}}, ufw, a deploy user, a handful of systemd units,
certbot. The agent got root over SSH and {{DATA:session_count}} sessions over thirty
days, roughly {{DATA:sessions_per_week}} a week. Prompts were ordinary ops asks — the
full list is at the bottom so you can judge whether I stacked the deck.

Nothing was reverted during the thirty days. Everything below accumulated.

## What it changed

{{DATA:total_changes}} distinct changes across {{DATA:total_snapshots}} snapshots.
Broken out:

{{DATA:table_by_kind}}

By how much I'd care:

| | count |
|---|---|
| critical | {{DATA:count_critical}} |
| high | {{DATA:count_high}} |
| medium | {{DATA:count_medium}} |
| low | {{DATA:count_low}} |

Median changes per agent session: {{DATA:median_per_session}}. The worst single
session: {{DATA:max_per_session}}.

## The boring majority

I want to be straight about this before the alarming part, because the alarming part
is the part that gets screenshotted and it isn't representative.

**Most of what the agent did was fine.** {{DATA:pct_low_medium}}% of those changes were
routine: config edits I'd asked for, packages I'd asked it to install, services it
started because starting them was the task. It did the work. Several times it did the
work better than I would have — {{DATA:example_good}}.

If you came here for "AI agent destroys server", that isn't what happened, and anyone
telling you it's the normal outcome is selling something.

## The part that isn't boring

{{DATA:count_critical}} changes were the kind you want to know about the same day.

### {{DATA:critical_1_title}}

```
{{DATA:critical_1_narration}}
```

{{DATA:critical_1_commentary}}

### {{DATA:critical_2_title}}

```
{{DATA:critical_2_narration}}
```

{{DATA:critical_2_commentary}}

### {{DATA:critical_3_title}}

```
{{DATA:critical_3_narration}}
```

{{DATA:critical_3_commentary}}

<!-- DRAFTING NOTE, delete before posting: the goldens in
     internal/narrate/testdata/golden/ are the exact register these blocks land in.
     A public bind renders as "Your Redis database is now reachable from the public
     internet, not just from this server. Anyone who finds it can read or delete
     everything it stores." Paste the real narration from the soak store verbatim.
     Do not rewrite it to sound worse, and do not rewrite it to sound calmer. -->

The thing I keep coming back to: **none of these were mistakes.** The agent did what
I asked each time. It bound the service to all interfaces because that was the
shortest path to "make it reachable from the app". It added the sudoers file because
I asked for a deploy user that could restart services. Every one of these is a
reasonable local decision and a bad global outcome, and there was no point at which
anything told me it had happened.

## What I got wrong

I'm including this because a post like this without it is an advertisement.

{{DATA:false_positives}} of those {{DATA:total_changes}} were noise — {{DATA:noise_description}}.

{{DATA:missed_description}}

{{DATA:degraded_description}}

There's also a whole category this approach can't see: **anything that isn't system
state.** If the agent writes a bad migration, drops a table, or pushes something
broken to your app's own code, none of this helps you. It watches packages, services,
ports, firewall, cron, users, and config files. That's the whole list.

## How I recorded it

The tool is called {{NAME}}. I wrote it, which is why I had thirty days of this data
lying around and why you should apply the appropriate discount to everything above.

It's a single static Go binary, no daemon dependencies, no network calls of any kind —
no telemetry, no phone-home, nothing to opt out of because there's nothing there. It
snapshots system state on a timer and around agent sessions, tells you in plain
language what changed, and can put some of it back. Secret values are never stored:
paths, modes, owners, sizes, hashes, and key names, and that's it. It does **not**
catch every secret and the README says so, with the known gaps named.

{{DATA:repo_url}}

Happy to answer anything, including "this is a solved problem, use X" — I'd genuinely
like to know if I've missed one.

## Appendix: the full prompt set

{{DATA:prompt_list}}
