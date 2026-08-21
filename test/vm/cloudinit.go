//go:build integration

package vm

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"text/template"
)

//go:embed cloudinit/user-data.base.yaml.tmpl
var baseUserDataTmpl string

//go:embed cloudinit/user-data.scenario.yaml.tmpl
var scenarioUserDataTmpl string

// cloudInitParams fills in a user-data template.
type cloudInitParams struct {
	Hostname     string
	SSHPublicKey string
}

// buildSeedISO renders tmplText, pairs it with a minimal meta-data, and
// packs both into a NoCloud seed ISO at destPath — using cloud-localds
// where present (the idiomatic wrapper) and falling back to
// genisoimage directly otherwise. Callers pass baseUserDataTmpl (which
// installs packages, once, when building a base image) or
// scenarioUserDataTmpl (which only re-authorizes a fresh SSH key
// against a per-scenario overlay's already-provisioned account) — the
// two must never be conflated, or every scenario boot would re-run a
// full package install.
func buildSeedISO(ctx context.Context, destPath, tmplText string, params cloudInitParams) error {
	tmpl, err := template.New("user-data").Parse(tmplText)
	if err != nil {
		return fmt.Errorf("vm: parse cloud-init template: %w", err)
	}
	var userData bytes.Buffer
	if err := tmpl.Execute(&userData, params); err != nil {
		return fmt.Errorf("vm: render cloud-init template: %w", err)
	}

	dir, err := os.MkdirTemp("", "rewind-cloudinit-")
	if err != nil {
		return fmt.Errorf("vm: cloud-init tempdir: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	userDataPath := filepath.Join(dir, "user-data")
	if err := os.WriteFile(userDataPath, userData.Bytes(), 0o600); err != nil {
		return fmt.Errorf("vm: write user-data: %w", err)
	}
	metaData := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", params.Hostname, params.Hostname)
	metaDataPath := filepath.Join(dir, "meta-data")
	if err := os.WriteFile(metaDataPath, []byte(metaData), 0o600); err != nil {
		return fmt.Errorf("vm: write meta-data: %w", err)
	}

	if path, lookErr := exec.LookPath("cloud-localds"); lookErr == nil {
		cmd := exec.CommandContext(ctx, path, destPath, userDataPath, metaDataPath) //nolint:gosec // G204: path is cloud-localds resolved via exec.LookPath, args are this harness's own temp files
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			return fmt.Errorf("vm: cloud-localds: %w: %s", runErr, out)
		}
		return nil
	}

	genPath, err := exec.LookPath("genisoimage")
	if err != nil {
		return fmt.Errorf("vm: neither cloud-localds nor genisoimage found on PATH: %w", err)
	}
	cmd := exec.CommandContext(ctx, genPath, //nolint:gosec // G204: genPath is genisoimage resolved via exec.LookPath, args are this harness's own temp files
		"-output", destPath, "-volid", "cidata", "-joliet", "-rock", userDataPath, metaDataPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("vm: genisoimage: %w: %s", err, out)
	}
	return nil
}
