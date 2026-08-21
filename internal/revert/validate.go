package revert

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rewind-project/rewind/internal/redact"
)

// DefaultStagingDir is where a candidate file waits while its own
// service checks it. ADR-0001 fixes the location: never /tmp, never
// anywhere world-readable, because a candidate sshd_config is as
// sensitive as the installed one.
const DefaultStagingDir = "/var/lib/rewind/tmp"

// validator is one service's own syntax checker.
type validator struct {
	// Name is what an operator sees in the plan, written as the command
	// they would recognise.
	Name string
	// bin is the program, looked up before it is trusted to exist.
	bin string
	// candidate is true when the checker can test a file that is not
	// installed yet, given its path.
	//
	// The distinction decides the whole shape of the write. A candidate
	// checker means nothing is touched until the new content has
	// already passed — the strictly better order. A checker without one
	// tests whatever is installed, so the only way to use it is to
	// install, check, and put the old file back if it complains.
	candidate bool
	// argv builds the command for a path.
	argv func(path string) []string
}

// validatorRule binds a validator to the paths it governs.
type validatorRule struct {
	patterns []string
	matcher  *redact.Matcher
	v        validator
}

// validatorRules is the registry. First match wins, and the list is
// ordered from most specific to least.
var validatorRules = mustCompileValidators([]validatorRule{
	{
		patterns: []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/**"},
		v: validator{
			Name: "sshd -t", bin: "sshd", candidate: true,
			argv: func(p string) []string { return []string{"-t", "-f", p} },
		},
	},
	{
		// visudo is the one checker that exists precisely because
		// editing this file wrong locks everyone out of sudo. Using it
		// is not optional.
		patterns: []string{"/etc/sudoers", "/etc/sudoers.d/*"},
		v: validator{
			Name: "visudo -c", bin: "visudo", candidate: true,
			argv: func(p string) []string { return []string{"-c", "-f", p} },
		},
	},
	{
		patterns: []string{"/etc/systemd/system/**", "/etc/systemd/network/**"},
		v: validator{
			Name: "systemd-analyze verify", bin: "systemd-analyze", candidate: true,
			argv: func(p string) []string { return []string{"verify", p} },
		},
	},
	{
		patterns: []string{"/etc/caddy/**"},
		v: validator{
			Name: "caddy validate", bin: "caddy", candidate: true,
			argv: func(p string) []string {
				return []string{"validate", "--adapter", "caddyfile", "--config", p}
			},
		},
	},
	{
		// nginx -t tests the installed configuration and has no way to
		// be pointed at a single candidate file, because a vhost
		// fragment is not a configuration on its own. So this one is
		// install-check-restore, and the restore is what makes it safe.
		patterns: []string{"/etc/nginx/**"},
		v: validator{
			Name: "nginx -t", bin: "nginx", candidate: false,
			argv: func(string) []string { return []string{"-t"} },
		},
	},
	{
		patterns: []string{"/etc/apache2/**"},
		v: validator{
			Name: "apachectl configtest", bin: "apachectl", candidate: false,
			argv: func(string) []string { return []string{"configtest"} },
		},
	},
})

func mustCompileValidators(rules []validatorRule) []validatorRule {
	for i := range rules {
		m, err := redact.NewMatcher(rules[i].patterns, nil)
		if err != nil {
			panic(fmt.Sprintf("revert: validator patterns for %s are malformed: %v", rules[i].v.Name, err))
		}
		rules[i].matcher = m
	}
	return rules
}

// validatorFor returns the checker that governs a path, if any.
func validatorFor(path string) (validator, bool) {
	for _, r := range validatorRules {
		if r.matcher.Allows(path) {
			return r.v, true
		}
	}
	return validator{}, false
}

// ensureValidatorAvailable checks that a governed path's checker is
// actually installed, before anything is written.
//
// A missing checker aborts the change. It must never degrade into
// "no checker, carry on": that would mean removing the nginx package
// silently turns off validation for every nginx config revert, which
// is the moment those files are most likely to be wrong and least
// likely to be noticed.
func ensureValidatorAvailable(h Host, v validator) error {
	if _, err := h.LookPath(v.bin); err != nil {
		return fmt.Errorf("%w: %s is what checks this file, and it is not installed. rewind will not write a configuration it cannot check", ErrNoValidator, v.bin)
	}
	return nil
}

// runValidator executes a checker against a path and turns a failure
// into a message that quotes the checker rather than paraphrasing it.
func runValidator(ctx context.Context, h Host, v validator, path string) error {
	args := v.argv(path)
	out, err := h.Run(ctx, v.bin, args...)
	if err != nil {
		return fmt.Errorf("%w: %s said: %s", ErrValidation, v.Name, redact.SanitizeText(trimOutput(out)))
	}
	return nil
}

// stageCandidate writes content to a private directory under the
// original file's own name, so a checker that cares about the filename
// — systemd-analyze does, since a unit's name is part of its meaning —
// sees the name it will really have.
//
// The caller removes the returned directory.
func stageCandidate(h Host, stagingDir, target string, content []byte, mode os.FileMode) (path string, cleanup func(), err error) {
	dir := filepath.Join(stagingDir, "candidate-"+sanitizeComponent(filepath.Base(target)))
	if err := h.MkdirAll(dir, 0o700); err != nil {
		return "", func() {}, err
	}
	p := filepath.Join(dir, filepath.Base(target))
	if err := h.WriteFile(p, content, mode.Perm(), -1, -1); err != nil {
		return "", func() {}, err
	}
	return p, func() { _ = h.Remove(p) }, nil
}

// sanitizeComponent reduces a filename to characters that are safe in a
// path component rewind constructs. The base name comes from a change
// record, which is untrusted data on the way back out.
func sanitizeComponent(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return "file"
	}
	return out
}
