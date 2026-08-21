//go:build integration

package vm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// These mirror the wire shapes in cmd/rewind/{diff,revert,confirm}.go
// field for field. They live here rather than importing cmd/rewind
// (an unexported main package cannot be imported) or internal/model
// directly for the wire format (the CLI's JSON is a narrower,
// flattened projection of it) — but assertions below still compare
// severity/reversibility/kind strings against internal/model's own
// constants, so a rename there is caught at compile time rather than
// silently producing a passing test that checks nothing.
type jsonChange struct {
	ID            int               `json:"id"`
	Kind          string            `json:"kind"`
	Facet         string            `json:"facet"`
	Subject       string            `json:"subject"`
	Display       string            `json:"display"`
	Severity      string            `json:"severity"`
	Reversibility string            `json:"reversibility"`
	Before        map[string]string `json:"before,omitempty"`
	After         map[string]string `json:"after,omitempty"`
	Headline      string            `json:"headline"`
	Detail        string            `json:"detail"`
	Blast         string            `json:"blast"`
	FixHint       string            `json:"fix_hint"`
}

type jsonReport struct {
	From    string       `json:"from"`
	To      string       `json:"to"`
	Changes []jsonChange `json:"changes"`
}

type jsonPlannedChange struct {
	ID        int    `json:"id"`
	Kind      string `json:"kind"`
	Display   string `json:"display"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
	Manual    string `json:"manual,omitempty"`
	Guarded   bool   `json:"guarded"`
	Validator string `json:"validator,omitempty"`
}

type jsonPlan struct {
	From          string              `json:"from"`
	To            string              `json:"to"`
	DryRun        bool                `json:"dry_run"`
	Guarded       bool                `json:"guarded"`
	ConfirmWindow string              `json:"confirm_window"`
	Changes       []jsonPlannedChange `json:"changes"`
}

type jsonChangeResult struct {
	ID      int    `json:"id"`
	Kind    string `json:"kind"`
	Display string `json:"display"`
	Status  string `json:"status"`
	Err     string `json:"error,omitempty"`
}

type jsonPending struct {
	Token     string             `json:"token"`
	CreatedAt time.Time          `json:"created_at"`
	Deadline  time.Time          `json:"deadline"`
	Changes   []jsonChangeResult `json:"changes"`
}

type jsonResult struct {
	PreRevertSnapshot string             `json:"pre_revert_snapshot,omitempty"`
	Changes           []jsonChangeResult `json:"changes"`
	Pending           *jsonPending       `json:"pending,omitempty"`
	Error             string             `json:"error,omitempty"`
}

type repairReport struct {
	StorePath     string   `json:"store_path"`
	OpenedOK      bool     `json:"opened_ok"`
	Corrupt       bool     `json:"corrupt"`
	SnapshotCount int      `json:"snapshot_count,omitempty"`
	CorruptIDs    []string `json:"corrupt_snapshot_ids,omitempty"`
	Repaired      bool     `json:"repaired"`
	QuarantinedTo string   `json:"quarantined_to,omitempty"`
	Message       string   `json:"message"`
}

// mark runs `rewind mark "<label>"` and returns the printed snapshot id.
func mark(t *testing.T, ctx context.Context, v *VM, label string) string {
	t.Helper()
	stdout, stderr, err := v.RunRewind(ctx, "mark", label)
	if err != nil {
		t.Fatalf("rewind mark %q: %v (stderr: %s)", label, err, stderr)
	}
	return strings.TrimSpace(stdout)
}

// diffJSON runs `rewind diff --last-session --json` and unmarshals it.
func diffJSON(t *testing.T, ctx context.Context, v *VM) jsonReport {
	t.Helper()
	stdout, stderr, err := v.RunRewind(ctx, "diff", "--last-session", "--json")
	if err != nil {
		t.Fatalf("rewind diff --json: %v (stderr: %s)", err, stderr)
	}
	var report jsonReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("unmarshal diff report: %v\n%s", err, stdout)
	}
	return report
}

// revertPlanJSON runs a dry-run `rewind revert --change ... --json`.
func revertPlanJSON(t *testing.T, ctx context.Context, v *VM, changeIDs ...int) jsonPlan {
	t.Helper()
	stdout, stderr, err := v.RunRewind(ctx, "revert", "--change", joinIDs(changeIDs), "--json")
	if err != nil {
		t.Fatalf("rewind revert --json (dry run): %v (stderr: %s)", err, stderr)
	}
	var plan jsonPlan
	if err := json.Unmarshal([]byte(stdout), &plan); err != nil {
		t.Fatalf("unmarshal revert plan: %v\n%s", err, stdout)
	}
	return plan
}

// revertApplyJSON runs `rewind revert --change ... --apply --json`.
func revertApplyJSON(t *testing.T, ctx context.Context, v *VM, changeIDs ...int) jsonResult {
	t.Helper()
	stdout, stderr, err := v.RunRewind(ctx, "revert", "--change", joinIDs(changeIDs), "--apply", "--json")
	// A refused or incomplete change makes revert exit non-zero even
	// though it produced a perfectly valid, meaningful report — the
	// caller inspects the report's own status fields, not err.
	if stdout == "" {
		t.Fatalf("rewind revert --apply --json: %v (stderr: %s)", err, stderr)
	}
	var result jsonResult
	if unmarshalErr := json.Unmarshal([]byte(stdout), &result); unmarshalErr != nil {
		t.Fatalf("unmarshal revert result: %v\n%s", unmarshalErr, stdout)
	}
	return result
}

// doctorRepairJSON runs `rewind doctor --repair --store <path> --json`.
func doctorRepairJSON(t *testing.T, ctx context.Context, v *VM, storePath string) repairReport {
	t.Helper()
	stdout, stderr, err := v.RunRewind(ctx, "doctor", "--repair", "--store", storePath, "--json")
	if err != nil {
		t.Fatalf("rewind doctor --repair --json: %v (stderr: %s)", err, stderr)
	}
	var report repairReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("unmarshal repair report: %v\n%s", err, stdout)
	}
	return report
}

func joinIDs(ids []int) string {
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = fmt.Sprintf("%d", id)
	}
	return strings.Join(strs, ",")
}

// findChangeByKind returns the first change of the given kind, failing
// the test if none is present.
func findChangeByKind(t *testing.T, report jsonReport, kind string) jsonChange {
	t.Helper()
	for _, c := range report.Changes {
		if c.Kind == kind {
			return c
		}
	}
	t.Fatalf("no change of kind %q in report; got kinds: %v", kind, changeKinds(report))
	return jsonChange{}
}

func changeKinds(report jsonReport) []string {
	out := make([]string, len(report.Changes))
	for i, c := range report.Changes {
		out[i] = c.Kind
	}
	return out
}

func assertSeverity(t *testing.T, c jsonChange, want string) {
	t.Helper()
	if c.Severity != want {
		t.Errorf("change %d (%s) severity = %q, want %q", c.ID, c.Kind, c.Severity, want)
	}
}

func assertReversibility(t *testing.T, c jsonChange, want string) {
	t.Helper()
	if c.Reversibility != want {
		t.Errorf("change %d (%s) reversibility = %q, want %q", c.ID, c.Kind, c.Reversibility, want)
	}
}

func findPlannedChange(t *testing.T, plan jsonPlan, changeID int) jsonPlannedChange {
	t.Helper()
	for _, pc := range plan.Changes {
		if pc.ID == changeID {
			return pc
		}
	}
	t.Fatalf("no planned change with id %d", changeID)
	return jsonPlannedChange{}
}

func findChangeResult(t *testing.T, result jsonResult, changeID int) jsonChangeResult {
	t.Helper()
	for _, cr := range result.Changes {
		if cr.ID == changeID {
			return cr
		}
	}
	t.Fatalf("no change result with id %d", changeID)
	return jsonChangeResult{}
}

// mustReachable is the "still reachable" check every scenario ends
// with: a fresh SSH dial, independent of any cached session.
func mustReachable(t *testing.T, ctx context.Context, v *VM) {
	t.Helper()
	if !v.Reachable(ctx, 15*time.Second) {
		t.Fatal("guest is not reachable over SSH after the scenario's mutation/revert")
	}
}
