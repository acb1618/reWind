# Go / no-go: the decision rule for the paid tier

**Written 2026-08-21. Committed before the first public post, deliberately.**

This document exists so that the decision to build — or not build — the paid agency
control plane is made now, while nothing is at stake, rather than in ninety days while
staring at a number we have feelings about.

The research flagged willingness-to-pay in the self-hosting segment as the primary
risk of this whole project. That risk does not go away because a launch went well.
Stars are not revenue and enthusiasm is not a purchase. The three thresholds below are
an attempt to measure the thing that actually predicts willingness to pay — operators
running this on real machines and telling us it caught something — rather than the
thing that is easy to measure.

**Amendments to this file are appended below as new dated sections, with the reason.
The original thresholds are never edited.** If that rule feels inconvenient in ninety
days, that is precisely the feeling it was written to survive.

---

## T₀

**T₀ is the day the r/selfhosted post goes live.** Not the day the repo goes public,
not the day of the HN post. All three windows below run from T₀.

- T₀ = `____-__-__` *(fill in on the day; do not backdate)*
- Day 30 = `____-__-__`
- Day 60 = `____-__-__`
- **Day 90 — the verdict = `____-__-__`**

---

## The three thresholds

1. **1,000 GitHub stars within 90 days of T₀.**
2. **≥10 unprompted issues or discussions from real operators.**
3. **≥3 people describing an incident {{NAME}} actually caught for them.**

### What those words mean

Thresholds 2 and 3 are the ones that will get argued with at day 90, so they are
defined now.

**Unprompted** — the person opened the issue or started the discussion on their own.
Not in reply to us asking. If we posted "what would you want to see next?" and someone
answered, that is a valuable answer and it does **not** count toward threshold 2. The
threshold is measuring whether people come to us, and a solicited response cannot
measure that.

**Real operator** — the text carries evidence of a running machine: a version string, a
log excerpt, a real path, a distro and release, a config detail, a specific service.
"Cool project, starred" is drive-by. "Feature request: support Alpine" from someone
with no other evidence of running it is drive-by. A bug report with a stack trace and
a distro is a real operator, even if it is one line long, and even if it is angry.

**Incident caught** — a first-person account of a specific change on the person's own
machine that they saw in a diff, or reverted, or say they would otherwise have missed.

Not counted:
- "This would have saved me last year." (Retrospective enthusiasm, not an incident.)
- "I can see how this would help." (Hypothetical.)
- Our own test scenarios, our own soak VM, or anything we ran.
- A change {{NAME}} reported that the person already knew about and expected. A tool
  that confirms what you already knew is not the same as a tool that caught something.

**Threshold 3 reports are a subset of threshold 2.** They count toward both. They are
not independent evidence, and treating them as such would let three good reports
manufacture a second threshold out of nothing.

---

## The decision rule

| Result | Decision |
|---|---|
| **3 of 3 hit** | **Go.** Build the paid agency control plane: multi-tenant fleet view, per-server pricing in the $3–8 band. |
| **2 of 3 hit** | **Hold.** No paid build yet. One 90-day extension, once only — see below. |
| **Fewer than 2 hit** | **Stop.** Do not build the paid tier. |

### The hold case, defined now so it cannot become an infinite hold

A 2-of-3 result gets exactly one 90-day extension. Before the extension starts, write
down which single threshold is missing and what specific action is meant to move it.
If it has not hit by the end of the extension, that is a **stop** — the extension is
not renewable, and a 2-of-3 at day 180 is a clearer no than a 2-of-3 at day 90 was.

### The stop case

Stop means: do not build the paid tier. It does not mean delete the project. The OSS
core stays maintained, issues get answered, and the thing continues to be useful to
whoever is using it. What stops is the commercial thesis, because the evidence for it
did not arrive.

**The failure mode this rule exists to prevent** is the one where 1,400 stars and zero
incident reports gets read as validation. Stars measure that the *idea* is appealing.
Incident reports measure that the *tool* is running on machines people care about.
Only the second one predicts that somebody will pay $5 a month per server. If the
counters split that way — threshold 1 hit, threshold 3 missed — that is a 1-of-3 or
2-of-3 result and it is read as written, not reinterpreted as "well, the stars are
the real signal".

---

## The kill condition

**If Anthropic, Coolify, or a major VPS provider ships native system-state snapshot and
rollback for agent sessions, reassess immediately** — regardless of where the three
counters stand, including at 3 of 3.

**The moat here is timing, not technology.** Nothing in this codebase is beyond a
platform vendor who decides they want it. What we have is that nobody has decided yet.

Reassessment is concrete, not a feeling: within one week of noticing, append a dated
section to this file answering, honestly, whether {{NAME}} still has a reason to exist
alongside the thing that shipped. Candidate reasons, in the order they are most likely
to actually hold:

- It works across providers, and theirs works only on their own infrastructure.
- It works at the OS level, and theirs stops at the container or VM boundary.
- The revert safety rails — dry-run by default, selective by default, drift check,
  validate-before-reload, the SSH lockout guard — are the hard part, and a
  snapshot/restore feature is not the same product.
- It stores no secrets and makes no network calls, and theirs is a cloud service.

If none of those hold once the competing thing is real and in front of us, **stop, even
at 3 of 3.** A validated market that a platform vendor just entered for free is not a
market.

### Watchlist, checked at every measurement point

- Anthropic release notes and the Claude Code changelog
- Coolify releases
- Hetzner, DigitalOcean, Fly.io, Railway changelogs and blogs
- Any "agent sandbox" or "agent rollback" primitive from a major cloud

---

## How this gets measured

`scripts/gonogo.sh` appends one row per week to `docs/go-no-go-measurements.csv`. Stars
and raw issue counts come from the GitHub API; the two qualifying columns are entered
by hand, against the definitions above, because no API can judge "real operator".

**Every qualifying issue and every incident report gets its permalink logged in the
notes column at the time it is read.** Reconstructing them at day 90 from memory is
exactly how threshold 3 quietly becomes "four things that felt like incidents".

The day-90 verdict is read off the CSV. It is not recalled, re-litigated, or estimated.
