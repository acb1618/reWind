package revert

import (
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/redact"
)

// A domain is the set of paths one executor is permitted to write.
//
// This is the answer to ADR-0001 threat A2: the store is a root-write
// amplifier, because an attacker who plants bytes in a stored blob and
// waits for `revert --apply` has arranged for root to write their
// content wherever the change says. The path on a change therefore
// comes from untrusted data even though rewind wrote it, and every
// write target is re-checked against the domain its executor declares
// rather than trusted because it is on a change record.
//
// The practical consequence is worth stating plainly: revert can never
// write anywhere rewind was not already allowed to read.
type domain interface {
	// allows reports whether absPath is inside this domain.
	allows(absPath string) bool
	// describe names the domain in plain language, for the refusal
	// message an operator reads.
	describe() string
}

// configsDomain is the watched set the configs collector read from —
// the built-in allowlist plus the operator's additions, minus their
// denies. Built from the same patterns and the same matcher the
// collector uses, so the two cannot diverge.
type configsDomain struct{ m *redact.Matcher }

func newConfigsDomain(cfg config.Configs) (configsDomain, error) {
	allow := make([]string, 0, len(collect.DefaultWatchPaths)+len(cfg.Watch))
	allow = append(allow, collect.DefaultWatchPaths...)
	allow = append(allow, cfg.Watch...)
	m, err := redact.NewMatcher(allow, cfg.Deny)
	if err != nil {
		return configsDomain{}, fmt.Errorf("revert: build the watched-path list: %w", err)
	}
	return configsDomain{m: m}, nil
}

func (d configsDomain) allows(absPath string) bool { return d.m != nil && d.m.Allows(absPath) }
func (d configsDomain) describe() string           { return "the config files rewind watches" }

// sudoersDomain is /etc/sudoers and its drop-in directory, and nothing
// else. The drop-in name may not contain a separator, so a change
// naming "../../etc/shadow" as a drop-in has nowhere to land even
// before the traversal check sees it.
type sudoersDomain struct{}

func (sudoersDomain) allows(absPath string) bool {
	if absPath == "/etc/sudoers" {
		return true
	}
	rest, ok := strings.CutPrefix(absPath, "/etc/sudoers.d/")
	return ok && rest != "" && !strings.Contains(rest, "/")
}

func (sudoersDomain) describe() string { return "/etc/sudoers and /etc/sudoers.d" }

// cronDomain is the system crontab and its drop-in directory. Per-user
// crontabs are not here: they are written through `crontab -u`, never
// by touching the spool directly, because the spool's location and
// permissions are the cron implementation's business.
type cronDomain struct{}

func (cronDomain) allows(absPath string) bool {
	if absPath == "/etc/crontab" {
		return true
	}
	rest, ok := strings.CutPrefix(absPath, "/etc/cron.d/")
	return ok && rest != "" && !strings.Contains(rest, "/")
}

func (cronDomain) describe() string { return "/etc/crontab and /etc/cron.d" }

// authorizedKeysDomain is one named user's authorized_keys files,
// under the home directory recorded for them. Scoping it to a single
// home rather than "any path ending in authorized_keys" is what stops
// a change that claims a home of "/" from turning into a write to
// /.ssh/authorized_keys.
type authorizedKeysDomain struct{ home string }

func (d authorizedKeysDomain) allows(absPath string) bool {
	if d.home == "" || d.home == "/" {
		return false
	}
	for _, name := range []string{"authorized_keys", "authorized_keys2"} {
		if absPath == path.Join(d.home, ".ssh", name) {
			return true
		}
	}
	return false
}

func (d authorizedKeysDomain) describe() string {
	return "the .ssh directory of the account this key belongs to"
}

// guardPath is the check every write target passes before the engine
// opens it. It runs before the write, and it runs again on the way
// back out during a rollback: a path that was safe to change is not
// automatically still safe to change back.
func guardPath(h Host, absPath string, d domain) error {
	if err := checkPathShape(absPath); err != nil {
		return err
	}
	if !d.allows(absPath) {
		return fmt.Errorf("%w: %s is outside %s, so rewind will not write to it",
			ErrOutsideDomain, redact.SanitizeText(absPath), d.describe())
	}
	return checkNoSymlink(h, absPath)
}

// checkPathShape rejects anything that is not a plain, absolute,
// already-cleaned path. A path that changes under filepath.Clean
// contains a traversal, a doubled separator, or a trailing slash —
// none of which a collector ever produced, so any of them means the
// record was built by something other than rewind.
func checkPathShape(absPath string) error {
	safe := redact.SanitizeText(absPath)
	switch {
	case absPath == "":
		return fmt.Errorf("%w: the change names no file to write", ErrUnsafePath)
	case !strings.HasPrefix(absPath, "/"):
		return fmt.Errorf("%w: %s is not an absolute path", ErrUnsafePath, safe)
	case path.Clean(absPath) != absPath:
		return fmt.Errorf("%w: %s is not a plain path — it contains a traversal or a redundant separator", ErrUnsafePath, safe)
	}
	for _, seg := range strings.Split(strings.TrimPrefix(absPath, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: %s contains a traversal", ErrUnsafePath, safe)
		}
	}
	return nil
}

// checkNoSymlink refuses a target that is a symlink, and refuses one
// reached through a symlinked directory.
//
// The whole ancestry has to be checked, not just the leaf: a link at
// /etc/nginx/sites-enabled pointing into /root would put every write
// "under /etc/nginx" somewhere else entirely, and the domain check
// above would have approved every one of them. This is the same escape
// the collector refuses on the way in — it must be refused on the way
// out too, and the way out is the direction that writes as root.
func checkNoSymlink(h Host, absPath string) error {
	for p := absPath; p != "/"; p = path.Dir(p) {
		info, err := h.Stat(p)
		if err != nil {
			if p == absPath && os.IsNotExist(unwrapPathErr(err)) {
				// The leaf being absent is normal: this is how
				// restoring a deleted file starts.
				continue
			}
			if os.IsNotExist(unwrapPathErr(err)) {
				return fmt.Errorf("%w: %s does not exist, so rewind cannot safely place a file under it",
					ErrUnsafePath, redact.SanitizeText(p))
			}
			return err
		}
		if info.Mode&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s is a symbolic link, and rewind never writes through one",
				ErrUnsafePath, redact.SanitizeText(p))
		}
		if p != absPath && !info.Mode.IsDir() {
			return fmt.Errorf("%w: %s is not a directory, so %s cannot exist as written",
				ErrUnsafePath, redact.SanitizeText(p), redact.SanitizeText(absPath))
		}
	}
	return nil
}
