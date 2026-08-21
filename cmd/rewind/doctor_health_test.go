package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestRunDoctorHealthOnFreshMachine(t *testing.T) {
	storePath := newCmdStorePath(t)
	var out bytes.Buffer
	if err := runDoctorHealth(context.Background(), &out, missingConfigPath(t), storePath, false); err != nil {
		t.Fatalf("runDoctorHealth: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "rewind doctor:") {
		t.Fatalf("expected a verdict line, got: %s", got)
	}
	if !strings.Contains(got, "rewind init") {
		t.Fatalf("expected a hint to run rewind init for a missing store, got: %s", got)
	}
}

func TestRunDoctorHealthJSON(t *testing.T) {
	storePath := newCmdStorePath(t)
	var out bytes.Buffer
	if err := runDoctorHealth(context.Background(), &out, missingConfigPath(t), storePath, true); err != nil {
		t.Fatalf("runDoctorHealth: %v", err)
	}
	var report healthReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("expected valid JSON, got error %v for: %s", err, out.String())
	}
	if report.Verdict == "" {
		t.Fatal("expected a non-empty verdict")
	}
	if len(report.Collectors) == 0 {
		t.Fatal("expected at least one collector reported")
	}
}
