package collect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/diff"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

// TestConfigsCollector_RedactedValueChangeIsObservable is the
// round-trip the redaction boundary has to earn: a config whose
// secret we deliberately cannot read must still tell an operator that
// that secret's value changed — and must not claim anything else
// changed with it.
//
// It runs through store.Put and store.Get rather than over the
// collector's output directly, because that is where a signal carried
// in the wrong field would silently vanish.
func TestConfigsCollector_RedactedValueChangeIsObservable(t *testing.T) {
	const composePath = "/srv/app/docker-compose.yml"
	compose := func(password string) string {
		return "services:\n  db:\n    image: postgres:16\n    environment:\n" +
			"      POSTGRES_USER: app\n" +
			"      POSTGRES_PASSWORD: " + password + "\n"
	}

	v1 := collectComposeFixture(t, compose("hunter2sekrit"))
	v2 := collectComposeFixture(t, compose("correcthorsebatterystaple"))

	s := openRoundTripStore(t)
	ctx := context.Background()

	id1, err := s.Put(ctx, roundTripSnapshot(time.Now().UTC(), v1))
	if err != nil {
		t.Fatalf("Put v1: %v", err)
	}
	id2, err := s.Put(ctx, roundTripSnapshot(time.Now().UTC().Add(time.Second), v2))
	if err != nil {
		t.Fatalf("Put v2: %v", err)
	}

	got1, err := s.Get(ctx, id1)
	if err != nil {
		t.Fatalf("Get v1: %v", err)
	}
	got2, err := s.Get(ctx, id2)
	if err != nil {
		t.Fatalf("Get v2: %v", err)
	}

	changes, err := diff.Diff(got1, got2)
	if err != nil {
		t.Fatalf("diff.Diff: %v", err)
	}

	// Exactly two changes, and the second one is the whole point of
	// the secret items existing: the file's own bytes are redacted, so
	// "this credential's value changed" can only be carried by an item
	// of its own.
	want := []struct {
		subject model.ItemKey
		kind    model.ChangeKind
	}{
		{model.ItemKey(model.ConfigFileItemPrefix + composePath), model.KindConfigModified},
		{model.ItemKey(model.ConfigSecretItemPrefix + composePath + ":POSTGRES_PASSWORD"), model.KindSecretValueChanged},
	}

	if len(changes) != len(want) {
		t.Fatalf("got %d changes, want %d:\n%s", len(changes), len(want), renderChanges(changes))
	}
	seen := map[string]bool{}
	for _, c := range changes {
		seen[string(c.Subject)+"|"+string(c.Kind)] = true
		// A rotated credential must never be revertible: we never
		// stored either value, so we could not put one back.
		if c.Kind == model.KindSecretValueChanged && c.Reversibility != model.ReversibilityRefused {
			t.Errorf("a rotated secret is reported as %v; we never stored the value", c.Reversibility)
		}
	}
	for _, w := range want {
		if !seen[string(w.subject)+"|"+string(w.kind)] {
			t.Errorf("expected a %s on %s, got:\n%s", w.kind, w.subject, renderChanges(changes))
		}
	}

	// And no value reached the change record either — the differ is
	// downstream of the redaction boundary, not a way around it.
	for _, c := range changes {
		for _, attrs := range []model.Attrs{c.Before, c.After} {
			for _, v := range attrs {
				for _, secret := range []string{"hunter2sekrit", "correcthorsebatterystaple"} {
					if strings.Contains(v, secret) {
						t.Fatalf("secret %q reached a change record", secret)
					}
				}
			}
		}
	}

	// The stored bytes carry the redaction marker and neither value.
	stored, err := s.GetConfigContent(ctx, id2, composePath)
	if err != nil {
		t.Fatalf("GetConfigContent: %v", err)
	}
	if !strings.Contains(string(stored), "<rewind:redacted sha256:") {
		t.Errorf("stored content carries no redaction marker:\n%s", stored)
	}
	for _, secret := range []string{"hunter2sekrit", "correcthorsebatterystaple"} {
		if strings.Contains(string(stored), secret) {
			t.Fatalf("secret %q survived into the store", secret)
		}
	}
	// The unrelated key is untouched, which is what makes the change
	// report above meaningful rather than merely non-empty.
	if !strings.Contains(string(stored), "POSTGRES_USER: app") {
		t.Errorf("an unrelated line was redacted:\n%s", stored)
	}
}

// collectComposeFixture collects a single compose file under a
// configured app root, which is the smallest fixture that exercises
// the whole path: watch, read, redact, and store.
func collectComposeFixture(t *testing.T, body string) model.Facet {
	t.Helper()
	fx := configsFixture{
		dirs: map[string][]os.DirEntry{
			"/srv":     dirEntries("app"),
			"/srv/app": dirEntries("docker-compose.yml"),
		},
		files: map[string]string{"/srv/app/docker-compose.yml": body},
		cfg:   config.Configs{AppRoots: []string{"/srv"}},
	}
	f := collectFixture(t, fx)
	if f.Status != model.FacetOK {
		t.Fatalf("Status = %s (%s), want ok", f.Status, f.Err)
	}
	return f
}

func renderChanges(changes []model.Change) string {
	var b strings.Builder
	for _, c := range changes {
		fmt.Fprintf(&b, "  %s on %s: %v -> %v\n", c.Kind, c.Subject, c.Before, c.After)
	}
	return b.String()
}

func openRoundTripStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Init(filepath.Join(t.TempDir(), "rewind"))
	if err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func roundTripSnapshot(taken time.Time, configs model.Facet) model.Snapshot {
	return model.Snapshot{
		TakenAt:   taken.Truncate(time.Second),
		Trigger:   model.TriggerManual,
		Host:      model.HostInfo{Hostname: "test", MachineID: "m", BootID: "b"},
		SchemaVer: model.SchemaVersion,
		Facets:    map[model.FacetKind]model.Facet{model.FacetConfigs: configs},
	}
}
