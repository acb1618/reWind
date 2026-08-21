# Launch sequence

The decision rule lives in [`docs/go-no-go.md`](../go-no-go.md) and was written and
committed **before** any of this. Read it first.

## Order, and why it is this order

| # | Action | Timing | Gate |
|---|---|---|---|
| 0 | `docs/go-no-go.md` committed and dated | done | — |
| 1 | Agent-soak harness built; 30-day run starts | now | step 0 committed |
| 2 | Name check settled; README, landing page, all drafts written | during the soak | — |
| 3 | Soak ends; report extracted; secrets scan over the store snapshot | T₀ − 5 days | **clean scan** |
| 4 | `{{DATA:...}}` slots filled; full voice pass on every asset | T₀ − 3 days | — |
| 5 | **GitHub public** | T₀ − 2 days | everything below under "blocking" |
| 6 | **r/selfhosted — the 30-day data post** | **T₀** | data real; tool named once, at the bottom |
| 7 | Answer every comment, without defensiveness | T₀ … T₀+7 | — |
| 8 | **HN: framing post + Show HN** | T₀ + 7 days | — |
| 9 | The three SEO pages go live | T₀ + 7 days | — |
| 10 | YouTube self-hosting channel outreach | T₀ + 14 days | — |
| 11 | `scripts/gonogo.sh` row | every week | — |
| 12 | **Verdict** | T₀ + 90 days | read the CSV; apply the rule |

**Data first, product second.** The r/selfhosted post leads with thirty days of real
change records and names the tool once, at the bottom. That ordering is the whole
strategy for that subreddit: a post that opens with the product is an ad, gets read as
an ad, and the top comment says so. If the tool has to be mentioned in the first half
to make the post work, the post isn't good enough yet.

**The repo goes public two days before the post,** not the same morning. A repo with
zero stars at the moment a large thread lands reads as organic, and two days is a
window to catch a broken install script before a few thousand people pipe it to a
shell.

**HN comes a week later,** on the framing argument rather than the data. Different
audience, different question: r/selfhosted wants to know what happened on the box, HN
wants to know why the design is the way it is. The revert safety rails are the
interesting content there, particularly the ones that make the tool refuse to act.

## Blocking prerequisites — nothing goes public until all four are true

1. **The name check has cleared.** USPTO/EUIPO in the developer-tools class, plus
   npm, crates, and GitHub. `rewind` has known conflicts and this was never done.
   Note that the module path is already `github.com/rewind-project/rewind`, so a
   rename touches the module path, the binary name, the systemd units, the store path
   `/var/lib/rewind`, the config path `/etc/rewind/config.toml`, and every doc.
   **Settle it before the repo URL and the domain exist**, not after.
2. **The README ships** — draft at [`README-draft.md`](README-draft.md), with a real
   unstaged terminal screenshot of a CRITICAL diff.
3. **The landing page ships** — one static page, no tracking scripts.
4. **The secrets scan over the day-30 store snapshot found nothing.** That store holds
   a real machine's config tree and it is the input to a public post.

## Standing rules for the launch itself

- **Every post, comment, and email is sent by a person.** Drafts here are drafts.
- **The "what it got wrong" section stays in.** In the post, in the README, in the
  comments. It is the reason the post survives contact with an audience that has
  every alternative already installed.
- **Do not argue in the comments.** "This is a solved problem, use etckeeper" is a
  reasonable position and the honest answer is where etckeeper is genuinely better.
  The comparison table exists so that answer is already written down.
- **Every claim made publicly is a claim the code has to keep true.** A README that
  contradicts behaviour blocks release until both change together.
- **Check the kill-condition watchlist at every weekly measurement**, not only when
  something feels off. The moat is timing.

## Assets

| File | What |
|---|---|
| [`30-days.md`](30-days.md) | r/selfhosted post — the launch |
| [`agent-has-undo.md`](agent-has-undo.md) | HN framing post + Show HN body |
| [`README-draft.md`](README-draft.md) | repo README |
| [`seo/undo-agent-changes.md`](seo/undo-agent-changes.md) | "undo changes an AI agent made to my server" |
| [`seo/what-did-claude-code-change.md`](seo/what-did-claude-code-change.md) | "what did claude code change on my vps" |
| [`seo/rollback-nginx-after-agent.md`](seo/rollback-nginx-after-agent.md) | "rollback nginx config after ai agent" |

All of them use `{{NAME}}` so a rename is a find-replace, and `{{DATA:...}}` for
anything that must come from the soak report. **No `{{` may survive into a published
asset:**

```bash
grep -rn '{{' docs/launch/
```
