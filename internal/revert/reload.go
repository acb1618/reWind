package revert

import (
	"context"
	"fmt"
	"strings"

	"github.com/rewind-project/rewind/internal/redact"
)

// reloadRule binds a set of paths to the service that has to be told
// about them.
type reloadRule struct {
	patterns []string
	matcher  *redact.Matcher
	// units are candidate unit names, tried in order; the first one
	// systemd actually has loaded is used. Two distributions spell the
	// SSH daemon's unit differently, and picking the wrong one turns a
	// successful revert into a failed reload.
	units []string
	// daemonReload means the change is to a unit file itself, so
	// systemd has to re-read its own configuration rather than reload a
	// service.
	daemonReload bool
}

// reloadRules says which service, if any, learns about a restored file.
//
// The list is short on purpose. A reload is a visible event on a
// production machine, and rewind only performs one where the connection
// between the file and the service is unambiguous. Everything else —
// /etc/hosts, /etc/fstab, an apt source, a docker daemon.json — is
// written and left alone, and the plan says so, because guessing that
// an operator wanted Docker restarted would take their containers down
// to fix a config typo.
var reloadRules = mustCompileReloads([]reloadRule{
	{patterns: []string{"/etc/nginx/**"}, units: []string{"nginx.service"}},
	{patterns: []string{"/etc/caddy/**"}, units: []string{"caddy.service"}},
	{patterns: []string{"/etc/apache2/**"}, units: []string{"apache2.service", "httpd.service"}},
	{patterns: []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/**"}, units: []string{"ssh.service", "sshd.service"}},
	{patterns: []string{"/etc/systemd/system/**", "/etc/systemd/network/**"}, daemonReload: true},
})

func mustCompileReloads(rules []reloadRule) []reloadRule {
	for i := range rules {
		m, err := redact.NewMatcher(rules[i].patterns, nil)
		if err != nil {
			panic(fmt.Sprintf("revert: reload patterns %v are malformed: %v", rules[i].patterns, err))
		}
		rules[i].matcher = m
	}
	return rules
}

// reloadFor returns the command that tells the owning service to pick
// up a restored file, or ok=false when nothing needs telling.
//
// It resolves the unit now rather than at apply time so the dry run
// prints the command that will really run, on this machine, with this
// distribution's spelling of the unit name.
func reloadFor(ctx context.Context, h Host, path string) (argv []string, ok bool) {
	for _, r := range reloadRules {
		if !r.matcher.Allows(path) {
			continue
		}
		if r.daemonReload {
			return []string{"systemctl", "daemon-reload"}, true
		}
		if unit, found := firstLoadedUnit(ctx, h, r.units); found {
			return []string{"systemctl", "reload", unit}, true
		}
		// The file is governed but its service is not installed. There
		// is nothing to reload and nothing wrong: restoring an nginx
		// vhost on a machine where nginx was removed is still a
		// legitimate thing to want.
		return nil, false
	}
	return nil, false
}

// firstLoadedUnit returns the first of several candidate unit names
// that systemd has actually loaded.
func firstLoadedUnit(ctx context.Context, h Host, units []string) (string, bool) {
	for _, u := range units {
		out, err := h.Run(ctx, "systemctl", "show", "-p", "LoadState", "--value", u)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(out)) == "loaded" {
			return u, true
		}
	}
	return "", false
}
