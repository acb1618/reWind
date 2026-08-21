package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHookInstallUninstall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "99rewind")

	var install bytes.Buffer
	if err := runHookInstall(&install, path); err != nil {
		t.Fatalf("runHookInstall: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read installed hook: %v", err)
	}
	if !strings.HasPrefix(string(data), aptHookMarker) {
		t.Fatal("installed hook does not start with the marker")
	}
	if !strings.Contains(string(data), "rewind snapshot --trigger=apt") {
		t.Fatalf("installed hook does not call rewind snapshot --trigger=apt: %s", data)
	}

	var uninstall bytes.Buffer
	if err := runHookUninstall(&uninstall, path); err != nil {
		t.Fatalf("runHookUninstall: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("hook file still exists after uninstall: err=%v", err)
	}
}

func TestHookUninstall_MissingFileIsNotAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "99rewind")
	var out bytes.Buffer
	if err := runHookUninstall(&out, path); err != nil {
		t.Fatalf("runHookUninstall on a missing file: %v", err)
	}
	if !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("output = %q, want a note that there is nothing to do", out.String())
	}
}

func TestHookUninstall_RefusesAHandEditedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "99rewind")
	if err := os.WriteFile(path, []byte("DPkg::Post-Invoke {\"/usr/bin/my-own-hook\";};\n"), 0o644); err != nil {
		t.Fatalf("write hand-edited hook: %v", err)
	}

	var out bytes.Buffer
	err := runHookUninstall(&out, path)
	if err == nil {
		t.Fatal("runHookUninstall: expected a refusal for a file without rewind's marker, got nil")
	}
	if !strings.Contains(err.Error(), "does not carry rewind's marker") {
		t.Errorf("error = %v, want it to explain the refusal", err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatalf("hand-edited file was removed: %v", statErr)
	}
}
