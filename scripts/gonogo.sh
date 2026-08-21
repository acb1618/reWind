#!/bin/sh
# gonogo.sh — append one weekly measurement row to docs/go-no-go-measurements.csv.
#
# The three thresholds in docs/go-no-go.md are decided at day 90 by reading this
# CSV, not by remembering how the launch felt. That only works if the rows exist
# at the time, so run this weekly.
#
#   scripts/gonogo.sh <owner/repo> [T0-date-YYYY-MM-DD]
#
# Stars and issue counts come from the GitHub API. The two columns that decide
# thresholds 2 and 3 — qualifying_issues and incident_reports — cannot be counted
# by an API, because "a real operator" and "an incident we actually caught" are
# judgements. The script prompts for them and shows the definitions first.

set -eu

REPO="${1:-}"
T0="${2:-}"
CSV="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)/docs/go-no-go-measurements.csv"

if [ -z "$REPO" ]; then
	echo "usage: scripts/gonogo.sh <owner/repo> [T0-date-YYYY-MM-DD]" >&2
	exit 2
fi

if [ ! -f "$CSV" ]; then
	echo "no measurements file at $CSV" >&2
	exit 2
fi

api() {
	curl -fsSL -H 'Accept: application/vnd.github+json' \
		"https://api.github.com/repos/$REPO" 2>/dev/null || echo '{}'
}

json_num() {
	# Reads a top-level integer field out of a GitHub API response without
	# requiring jq to be installed on whatever box this is run from.
	sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" | head -1
}

BODY="$(api)"
STARS="$(printf '%s' "$BODY" | json_num stargazers_count)"
OPEN="$(printf '%s' "$BODY" | json_num open_issues_count)"

if [ -z "$STARS" ]; then
	echo "could not read star count for $REPO — check the name and your network" >&2
	echo "recording the row anyway with blank counters is worse than no row; stopping" >&2
	exit 1
fi

TODAY="$(date -u +%Y-%m-%d)"
DAY=""
if [ -n "$T0" ]; then
	# Day number since T0, best-effort across GNU and BSD date.
	if T0S="$(date -u -d "$T0" +%s 2>/dev/null)"; then :;
	elif T0S="$(date -u -j -f %Y-%m-%d "$T0" +%s 2>/dev/null)"; then :;
	else T0S=""; fi
	[ -n "$T0S" ] && DAY="$(( ( $(date -u +%s) - T0S ) / 86400 ))"
fi

cat <<'DEFS'

  Threshold 2 — a qualifying issue or discussion is UNPROMPTED (not a reply to
  us asking) and from a REAL OPERATOR (a version string, a log excerpt, a real
  path, a distro, a config detail). "Cool project, starred" does not count.

  Threshold 3 — an incident report is a FIRST-PERSON account of a specific
  change on their own machine that they saw, reverted, or would have missed.
  "This would have saved me last year" does not count. Neither does a change
  they already knew about and expected.

  Incident reports are a SUBSET of qualifying issues. Count them in both.
  Paste every permalink into the notes — reconstructing these at day 90 is how
  threshold 3 turns into four things that felt like incidents.

DEFS

printf 'closed issues (from the repo, hand count): '; read -r CLOSED
printf 'discussions: '; read -r DISC
printf 'qualifying issues/discussions this week (threshold 2, cumulative): '; read -r QUAL
printf 'incident reports (threshold 3, cumulative): '; read -r INC
printf 'notes / permalinks: '; read -r NOTES

# Commas in a free-text field would corrupt the row; the notes column is quoted.
printf '%s,%s,%s,%s,%s,%s,%s,%s,"%s"\n' \
	"$TODAY" "$DAY" "$STARS" "$OPEN" "$CLOSED" "$DISC" "$QUAL" "$INC" \
	"$(printf '%s' "$NOTES" | tr '"' "'")" >>"$CSV"

echo
echo "recorded: $TODAY  stars=$STARS  qualifying=$QUAL  incidents=$INC"
echo
echo "  threshold 1 — 1,000 stars:        $STARS / 1000"
echo "  threshold 2 — 10 real operators:  $QUAL / 10"
echo "  threshold 3 — 3 incidents caught: $INC / 3"
echo
echo "kill-condition watchlist: Anthropic/Claude Code changelog, Coolify releases,"
echo "Hetzner / DigitalOcean / Fly.io / Railway changelogs. Check them now, not later."
