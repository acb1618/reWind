# Claude Code integration (optional)

This is a convenience wrapper, not a dependency. `rewind` works fully without
it — every trigger in `.claude/rules/daemon.md` (interval, apt, filesystem,
manual, wrap) is agent-agnostic by design. If you'd rather get exact before/
after boundaries around an agent session specifically, `rewind mark` gives
Claude Code's session hooks something to call.

Nothing under `internal/` knows this file exists. It has no privileged path
into the daemon: it runs the same `rewind mark` command you could run
yourself from a shell.

## What it does

Add this to your Claude Code hooks configuration (typically
`.claude/settings.json` in a project, or your user settings) to take a
labelled snapshot at the start and end of every session:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "rewind mark \"claude session start\""
          }
        ]
      }
    ],
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "rewind mark \"claude session end\""
          }
        ]
      }
    ]
  }
}
```

## Why `mark` and not a dedicated wrapper

`rewind wrap -- claude` already gives you an exact before/after pair with no
hook configuration at all — it's the flagship UX for exactly this. This
snippet exists for the case where you're already running Claude Code some
other way (an IDE integration, a long-lived session you don't want to
restart under `wrap`) and just want session boundaries marked without
changing how you invoke the agent.

## What this does not do

- It does not tell `rewind` who made a change. Every snapshot's narration
  reports what changed *during a window*, never who did it — an interval
  capture during your session cannot be distinguished from a cron job that
  happened to fire in the same minute, and `rewind` does not pretend
  otherwise. See `.claude/rules/architecture.md`.
- It does not require Claude Code to be present. Remove this hook and
  `rewind` is exactly as capable as it was with it.
