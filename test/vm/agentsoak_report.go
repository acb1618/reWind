//go:build integration

package vm

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Extraction for the 30-day agent soak. Every number in the launch post
// comes from here, off the real store via `rewind diff --json`, so that
// no figure in a public post was ever typed by hand.

// soakChange is this file's own view of a change record. It deliberately
// does not reuse assert_test.go's jsonChange: that type lives in a test
// file, and the report has to be usable outside `go test`.
type soakChange struct {
	ID            int    `json:"id"`
	Kind          string `json:"kind"`
	Facet         string `json:"facet"`
	Subject       string `json:"subject"`
	Severity      string `json:"severity"`
	Reversibility string `json:"reversibility"`
	Headline      string `json:"headline"`
	Detail        string `json:"detail"`
	Blast         string `json:"blast"`
	FixHint       string `json:"fix_hint"`
}

type soakDiff struct {
	From    string       `json:"from"`
	To      string       `json:"to"`
	Changes []soakChange `json:"changes"`
}

// SoakReport is what the launch post is written from.
type SoakReport struct {
	Sessions        int
	Snapshots       int
	TotalChanges    int
	ByKind          map[string]int
	BySeverity      map[string]int
	ByReversibility map[string]int
	PerSession      []int
	Criticals       []soakChange
	StoreBytes      int64
	PeakRSSKB       int64
}

// collectSoakReport walks every recorded session window on the guest and
// accumulates the change record across the whole run.
func collectSoakReport(ctx context.Context, v *VM, sessionPairs [][2]string) (SoakReport, error) {
	rep := SoakReport{
		ByKind:          map[string]int{},
		BySeverity:      map[string]int{},
		ByReversibility: map[string]int{},
	}

	for _, pair := range sessionPairs {
		stdout, stderr, err := v.RunRewind(ctx, "diff", "--from", pair[0], "--to", pair[1], "--json")
		if err != nil {
			return rep, fmt.Errorf("diff %s..%s: %w (%s)", pair[0], pair[1], err, stderr)
		}
		var d soakDiff
		if err := json.Unmarshal([]byte(stdout), &d); err != nil {
			return rep, fmt.Errorf("unmarshal diff %s..%s: %w", pair[0], pair[1], err)
		}

		rep.Sessions++
		rep.PerSession = append(rep.PerSession, len(d.Changes))
		rep.TotalChanges += len(d.Changes)
		for _, c := range d.Changes {
			rep.ByKind[c.Kind]++
			rep.BySeverity[c.Severity]++
			rep.ByReversibility[c.Reversibility]++
			if strings.EqualFold(c.Severity, "critical") {
				rep.Criticals = append(rep.Criticals, c)
			}
		}
	}
	return rep, nil
}

// Render produces the markdown that fills the {{DATA:...}} slots in
// docs/launch/30-days.md.
//
// Everything here came off the guest's store, and a store holds config
// file content from a real machine. Nothing from this function goes into
// a public post until test/vm/secrets_scan.go has been run over the same
// store snapshot — see .claude/rules/secrets.md.
func (r SoakReport) Render() string {
	var b strings.Builder

	fmt.Fprintf(&b, "total_changes: %d\n", r.TotalChanges)
	fmt.Fprintf(&b, "total_snapshots: %d\n", r.Snapshots)
	fmt.Fprintf(&b, "session_count: %d\n", r.Sessions)
	fmt.Fprintf(&b, "median_per_session: %d\n", median(r.PerSession))
	fmt.Fprintf(&b, "max_per_session: %d\n", max(r.PerSession))
	fmt.Fprintf(&b, "store_bytes: %d\n", r.StoreBytes)
	fmt.Fprintf(&b, "peak_rss_kb: %d (ceiling is 128 MiB = %d KiB)\n", r.PeakRSSKB, 128*1024)

	b.WriteString("\ntable_by_kind:\n\n| change | times |\n|---|---|\n")
	for _, k := range sortedKeys(r.ByKind) {
		fmt.Fprintf(&b, "| `%s` | %d |\n", k, r.ByKind[k])
	}

	b.WriteString("\nby severity:\n\n")
	for _, s := range []string{"critical", "high", "medium", "low"} {
		fmt.Fprintf(&b, "count_%s: %d\n", s, r.BySeverity[s])
	}

	b.WriteString("\nby reversibility:\n\n")
	for _, k := range sortedKeys(r.ByReversibility) {
		fmt.Fprintf(&b, "%s: %d\n", k, r.ByReversibility[k])
	}

	b.WriteString("\ncritical changes, in full:\n")
	for i, c := range r.Criticals {
		fmt.Fprintf(&b, "\n--- critical %d: %s (%s)\n", i+1, c.Kind, c.Subject)
		fmt.Fprintf(&b, "HEADLINE\n%s\n\nDETAIL\n%s\n\nBLAST\n%s\n\nFIX HINT\n%s\n",
			c.Headline, c.Detail, c.Blast, c.FixHint)
	}

	b.WriteString("\n-- The post also needs the things no counter produces. " +
		"Read the full change list and write these by hand:\n" +
		"   false_positives, noise_description, missed_description, degraded_description.\n" +
		"   A post without them is an advertisement.\n")

	return b.String()
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func median(xs []int) int {
	if len(xs) == 0 {
		return 0
	}
	sorted := append([]int(nil), xs...)
	sort.Ints(sorted)
	return sorted[len(sorted)/2]
}

func max(xs []int) int {
	m := 0
	for _, x := range xs {
		if x > m {
			m = x
		}
	}
	return m
}
