# Diff engine rules

`internal/diff` turns two snapshots into typed changes. Condensed from
BUILD-PLAN Step 7 and ADR-0001 Decisions 3 and 5. Rationale lives there;
obligations live here.

## The taxonomy

- **`ChangeKind` is append-only.** Never rename, renumber, or repurpose one.
  Stored narration goldens, an operator's muscle memory, and every `--json`
  consumer depend on the string. Retire a kind by marking it deprecated and
  leaving it in place.
- **Every kind lives in `internal/model/kinds.go`**, declared with the explicit
  `ChangeKind` type on its own line — `kinds_completeness_test.go` AST-scans for
  exactly that shape and enforces a bijection with the `Kinds` table.
- **Do not add a kind nothing can emit.** `TestEveryKindIsReachable` drives a
  real diff for all 59 and fails on any that no fixture produces. An unfireable
  kind is dead weight that will never be narrated or reverted, and Step 10 makes
  a VM scenario a merge gate, so it would block a merge forever. This is why
  there is no `firewall.disabled` and no `service.restarted`.

## Severity and reversibility

- **`model.Resolve` is the only place either is computed.** The differ picks a
  kind; the table assigns the rest. No severity in an `if`, ever.
- **Escalators only raise severity; demotions only move reversibility toward
  refused.** Declaration order therefore cannot change an answer, and a reviewer
  can read one table row to know why something is CRITICAL.
- **When a rule cannot be written as an attribute condition, split the kind
  instead of reaching for a conditional.** `Escalator` matches one exact value,
  and "a user with a login shell" has no single value to match — there are five
  spellings of nologin. Choosing between `identity.user_added` and
  `identity.system_user_added` is classification, which is the differ's job.
  Computing the severity is not.
- **`Condition.SubjectGlobNot` exists so rules can be written in the fail-safe
  direction.** "Anything that is not a ufw rule is riskier to revert" keeps its
  meaning when a backend nobody anticipated appears; enumerating the known-risky
  backends positively would silently treat the newcomer as safe.
- **A redacted or unstored config is REFUSED for revert**, expressed as
  demotions on the kind rather than re-implemented in Step 9. See
  `.claude/rules/secrets.md`; that rule is inherited, not restated.
- **Ports are always REFUSED.** rewind reverts configuration, not runtime
  consequences: there is no such thing as "closing a port", only stopping or
  reconfiguring the process that holds the socket.

## Attribute significance is three-valued

Declared per attribute in `significance.go`. An attribute with no rule defaults
to significant *and* is reported in `Report.UnknownAttrs`, so a collector that
grows a field becomes visible rather than silently compared or silently dropped.

- **significant** — any difference is a real change.
- **ignored** — key-derived (a ports item's address, a package's source) or
  observational (a config item's `storage`, `reason`, `redacted_lines`). The
  observational ones are load-bearing: `storage` flips content↔metadata purely
  because the facet's byte budget ran out on one run, while the file is
  byte-identical. Reporting that would be rewind inventing a change about itself.
- **unknownable** — compared, but a difference where either side is empty is
  suppressed, because empty means "not observed" for that attribute.

**Do not generalise "empty means unknown" into a blanket rule.** It is true for
the four services attributes (a one-sided `systemctl` failure backfills `""`
across every unit on the box), for a config's `sha256`, and for a port's
`process`. It is false for `identity.shell` — empty means `/bin/sh` — and for
`identity.home` and a group's `members`.

## Degraded, unavailable, absent

| before | after | behaviour |
|---|---|---|
| ok | ok | full diff |
| degraded | ok / degraded | additions and modifications; **no deletions** |
| ok / degraded | degraded | additions and modifications; **no deletions** |
| unavailable or absent | anything | **no changes at all** |

- **Deletions require `FacetOK` on both sides.** ADR-0001 calls this the single
  most likely source of alarming wrong output: a services collector that times
  out and returns 40 units instead of 300 would otherwise report 260 removals.
  `degraded_test.go` walks the whole status matrix.
- **`unavailable` is not `degraded`, and the difference cuts the other way.**
  Unavailable means `Available()` returned false and `Collect` was never called,
  so additions are not evidence either: installing `ss` on a box that lacked it
  would fabricate a screenful of newly-opened ports, several of them CRITICAL,
  describing sockets that had been listening for a year.
- **An incompletely observed facet must say so.** "Nothing changed" and "we
  could not see" must never look the same, which is why `DiffReport` exists
  alongside the spec'd `Diff`.

## Determinism

- **Sort key is `(Facet, Subject, Kind)`. Severity is deliberately not in it.**
  `Change.ID` is a user-facing handle for `revert --change 3`; if severity led
  the order, retuning one escalator would renumber every change in every report
  and a diff printed yesterday would point at something else today. Step 8 sorts
  a display copy.
- **The engine sorts its input items itself.** Nothing may depend on a caller
  handing over a sorted facet; the order-independence property test asserts it.
- **Duplicate `(Facet, Subject, Kind)` is checked at runtime**, not asserted in
  a comment, and returns an internal error.

## Positional keys

Firewall rules and cron jobs are keyed by index. Inserting one ufw rule at
position 1 renumbers everything below it, so keyed set difference reports N
removals and N additions for a four-word change.

- Those two facets supply their own pairing, matching on **content** first. This
  is the one sanctioned escape hatch from generic keyed set difference; do not
  grow a third user without a very good reason.
- **Residual pairing is by exact ItemKey.** A modification change carries one
  Subject and `Apply` replays it by looking that subject up, so pairing two
  differently-keyed items would produce a change that cannot be replayed.
- **A reorder is not a renumber.** A firewall matches first rule wins, so moving
  an allow above a deny changes what the box does. Reordering is computed per
  chain, on the sequence of surviving rules, not per item.
- **`Apply` does not model these two facets**, and that is a property of the
  facets rather than a gap: their keys are positions, so the key set is not
  preserved across a change. Their reverts rewrite the crontab or issue
  `ufw delete`.

## Chain policies are items

A chain's default policy is what happens to a packet no rule matched,
so flipping INPUT from drop to accept opens the box completely without
touching a rule. The collector emits it as
`fw:policy:<backend>:<table>:<chain>` with a lowercased `policy`
attribute — lowercased in the collector because iptables says `ACCEPT`
and nft says `accept`, and an `Escalator` matches one exact value.

- **Policy items are not rules.** `isFirewallRule` excludes them, so
  they pair by key, never positionally, and never count toward the
  rule totals that decide `firewall.flushed`.
- **A one-sided policy item reports nothing.** It means the chain,
  table, or backend came or went, which the rule changes and the
  backend marker already report.

## Facet-level collapse

Switching backend from iptables to nft removes every iptables item and adds
every nft one; a flush removes all of them at once. Both are reported as one
change. Faithfully listing two hundred rows is technically accurate and
operationally useless, which is the failure the ADR warns trains operators to
ignore the tool.

## Rendering

Every string that reaches `Change.Display` goes through `redact.SanitizeText`.
This is a security control, not formatting: a filename under a watched directory
is attacker-chosen (threat A6) and a firewall rule is text straight off the wire.
`Change.Before` and `Change.After` carry raw collector attributes, so Step 8
sanitizes again at render time.

## What the tests are for

- `degraded_test.go` — the named exit-gate test for the rule above.
- `reachability_test.go` — every declared kind is emitted by something.
- `property_test.go` — `diff(a,a)` is empty, output is order-independent, and
  replaying a diff reproduces the later snapshot. Ten thousand generated cases;
  `-short` trims the corpus, CI does not.
- `internal/model/kinds_test.go` — every table row, every escalator, and every
  demotion is exercised. **`go tool cover` cannot express this gate**: Go
  measures statements, so `Resolve` reports 100% after two test cases while
  fifty-odd rows go untouched. Iterate the table, do not trust the percentage.
