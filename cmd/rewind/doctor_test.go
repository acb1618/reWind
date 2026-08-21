package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plantedDoctorSecrets are values the audit must describe without
// ever printing. doctor is the command an operator runs *before*
// trusting rewind, so a leak here would be a leak into the one
// output they read most carefully.
var plantedDoctorSecrets = []string{
	"PLANTEDaK3mZ9qX7vB2nL5tR8wY4cF6hJ1dG0sP",
	"PLANTEDhunter2",
	"PLANTEDcompose1",
}

func buildDoctorTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	write := func(rel, body string, mode os.FileMode) {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(body), mode); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	write("nginx/nginx.conf",
		"server {\n  server_name app.example.com;\n"+
			"  proxy_set_header Authorization \"Bearer PLANTEDaK3mZ9qX7vB2nL5tR8wY4cF6hJ1dG0sP\";\n}\n", 0o644)
	write("myapp/.env", "DB_PASSWORD=PLANTEDhunter2\n", 0o600)
	write("compose/docker-compose.yml",
		"services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: PLANTEDcompose1\n", 0o644)
	// A filename carrying a terminal escape sequence: doctor renders
	// paths, so this is where an escape would reach a terminal.
	write("nginx/esc\x1b[2Kape.conf", "listen 8081;\n", 0o644)

	return root
}

func runDoctor(t *testing.T, root string, asJSON bool) string {
	t.Helper()
	var out bytes.Buffer
	err := runShowRedactions(context.Background(), &out,
		filepath.Join(t.TempDir(), "absent.toml"), root, asJSON)
	if err != nil {
		t.Fatalf("runShowRedactions: %v", err)
	}
	return out.String()
}

// TestDoctorShowRedactionsNeverPrintsAValue is the point of the
// command: it tells an operator exactly what would and would not be
// stored, and printing a value while explaining that values are never
// stored would be the worst possible failure.
func TestDoctorShowRedactionsNeverPrintsAValue(t *testing.T) {
	root := buildDoctorTree(t)

	for _, asJSON := range []bool{false, true} {
		got := runDoctor(t, root, asJSON)
		for _, secret := range plantedDoctorSecrets {
			if strings.Contains(got, secret) {
				t.Errorf("doctor printed the secret %q (json=%v)", secret, asJSON)
			}
		}
	}
}

// TestDoctorOutputCarriesNoControlSequences guards threat A6: a
// filename under a watched directory is attacker-influenceable, and
// it reaches a terminal through this command.
func TestDoctorOutputCarriesNoControlSequences(t *testing.T) {
	root := buildDoctorTree(t)

	for _, asJSON := range []bool{false, true} {
		got := runDoctor(t, root, asJSON)
		for i, r := range got {
			if r == '\n' || r == ' ' || (r == '\t' && asJSON) {
				continue
			}
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
				t.Fatalf("doctor output carries a control character %q at byte %d (json=%v)", r, i, asJSON)
			}
		}
	}
}

func TestDoctorReportsDecisionsAndKeyNames(t *testing.T) {
	root := buildDoctorTree(t)
	got := runDoctor(t, root, false)

	for _, want := range []string{
		"STORED AS CONTENT",
		"METADATA ONLY",
		"key names found (values are never stored)",
		"DB_PASSWORD",
		"Authorization",
		"secret_name",
		"No value from any of these files is stored.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("doctor output is missing %q:\n%s", want, got)
		}
	}
}

// TestDoctorWarnsAboutUnconfiguredAppRoots turns a silent gap into a
// visible one, which is the whole reason the app_roots default is
// empty rather than a guess.
func TestDoctorWarnsAboutUnconfiguredAppRoots(t *testing.T) {
	var out bytes.Buffer
	err := runShowRedactions(context.Background(), &out,
		filepath.Join(t.TempDir(), "absent.toml"), "", false)
	if err != nil {
		t.Fatalf("runShowRedactions: %v", err)
	}
	if !strings.Contains(out.String(), "app_roots: (none configured)") {
		t.Errorf("doctor did not warn that compose files are unwatched:\n%s", out.String())
	}
}

func TestDoctorJSONIsWellFormed(t *testing.T) {
	root := buildDoctorTree(t)
	got := runDoctor(t, root, true)

	var report redactionReport
	if err := json.Unmarshal([]byte(got), &report); err != nil {
		t.Fatalf("doctor --json emitted invalid JSON: %v\n%s", err, got)
	}
	if len(report.Files) == 0 {
		t.Fatal("the report lists no files")
	}
	if report.Summary.Content == 0 || report.Summary.Metadata == 0 {
		t.Errorf("summary looks wrong: %+v", report.Summary)
	}
	if report.Summary.Secrets == 0 {
		t.Error("no key names were reported, but the fixture plants several")
	}
	for _, f := range report.Files {
		if f.Storage == "" {
			t.Errorf("file %s has no storage decision", f.Path)
		}
	}
}

func TestDoctorWithNoFlagsRunsHealthCheck(t *testing.T) {
	root := t.TempDir()
	var out bytes.Buffer
	cmd := newDoctorCommand()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--store", filepath.Join(root, "store"), "--config", filepath.Join(root, "missing-config.toml")})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("doctor with no flags: %v", err)
	}
	if !strings.Contains(out.String(), "rewind doctor:") {
		t.Fatalf("expected a health-check verdict, got: %s", out.String())
	}
}

func TestDoctorRejectsBothModesAtOnce(t *testing.T) {
	cmd := newDoctorCommand()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--show-redactions", "--repair"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("doctor accepted both --show-redactions and --repair")
	}
}

func TestDoctorRejectsAMalformedConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte("[configs]\ndeny = [\"relative/path\"]\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	var out bytes.Buffer
	if err := runShowRedactions(context.Background(), &out, path, "", false); err == nil {
		t.Fatal("doctor accepted a config with a relative deny glob")
	}
}
