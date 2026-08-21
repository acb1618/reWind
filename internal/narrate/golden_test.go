package narrate

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// update regenerates golden files instead of comparing against them:
//
//	go test ./internal/narrate/... -run TestGolden -update
var update = flag.Bool("update", false, "regenerate golden files")

// TestEveryKindHasATemplate is this package's mirror of
// internal/model's kinds completeness test: every ChangeKind that
// model.Kinds declares must have exactly one narrate template, and
// this package must never register a template for a kind the taxonomy
// does not declare.
func TestEveryKindHasATemplate(t *testing.T) {
	for kind := range model.Kinds {
		if _, ok := templates[kind]; !ok {
			t.Errorf("no narrate template registered for %q", kind)
		}
	}
	for kind := range templates {
		if _, ok := model.Kinds[kind]; !ok {
			t.Errorf("narrate template registered for %q, which is not a declared ChangeKind", kind)
		}
	}
}

// TestFixturesCoverEveryKind guards the golden suite itself: without
// this, a kind quietly missing from goldenFixtures would just never be
// rendered or reviewed, and nothing would fail.
func TestFixturesCoverEveryKind(t *testing.T) {
	seen := map[model.ChangeKind]bool{}
	for _, c := range goldenFixtures() {
		if seen[c.Kind] {
			t.Errorf("duplicate fixture for %q", c.Kind)
		}
		seen[c.Kind] = true
	}
	for kind := range model.Kinds {
		if !seen[kind] {
			t.Errorf("no golden fixture for %q", kind)
		}
	}
}

// TestGolden renders every fixture and compares it against a
// committed golden file. Run with -update to (re)write them after a
// deliberate wording change.
//
// A reviewer judging the writing should read testdata/golden/*.golden
// directly — that is the whole point of this test existing.
func TestGolden(t *testing.T) {
	dir := filepath.Join("testdata", "golden")
	if *update {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir golden dir: %v", err)
		}
	}

	for _, c := range goldenFixtures() {
		c := c
		t.Run(string(c.Kind), func(t *testing.T) {
			effective := c.After
			if effective == nil {
				effective = c.Before
			}
			sev, rev, err := model.Resolve(c.Kind, c.Subject, effective)
			if err != nil {
				t.Fatalf("model.Resolve(%q): %v", c.Kind, err)
			}
			c.Severity, c.Reversibility = sev, rev

			n, err := Render(c)
			if err != nil {
				t.Fatalf("Render(%q): %v", c.Kind, err)
			}

			got := formatGolden(c, n)
			path := filepath.Join(dir, goldenFilename(c.Kind))

			if *update {
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatalf("write golden %s: %v", path, err)
				}
				return
			}

			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden %s: %v (run with -update to create it)", path, err)
			}
			if got != string(want) {
				t.Errorf("golden mismatch for %q (run with -update to accept):\n--- want ---\n%s\n--- got ---\n%s", c.Kind, want, got)
			}
		})
	}
}

// goldenFilename turns a ChangeKind like "port.opened.public" into a
// filesystem-safe name, port.opened.public.golden.
func goldenFilename(kind model.ChangeKind) string {
	safe := strings.ReplaceAll(string(kind), "/", "_")
	return safe + ".golden"
}

// formatGolden renders a fixture and its narrative into the fixed,
// diffable text block a reviewer reads.
func formatGolden(c model.Change, n Narrative) string {
	var b strings.Builder
	fmt.Fprintf(&b, "kind: %s\n", c.Kind)
	fmt.Fprintf(&b, "severity: %s\n", c.Severity)
	fmt.Fprintf(&b, "reversibility: %s\n", c.Reversibility)
	fmt.Fprintf(&b, "\nHEADLINE\n%s\n", n.Headline)
	fmt.Fprintf(&b, "\nDETAIL\n%s\n", n.Detail)
	fmt.Fprintf(&b, "\nBLAST\n%s\n", n.Blast)
	fmt.Fprintf(&b, "\nFIX HINT\n%s\n", n.FixHint)
	return b.String()
}
