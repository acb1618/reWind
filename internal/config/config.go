// Package config loads rewind's on-disk configuration.
//
// The file is /etc/rewind/config.toml, mode 0644, root-owned, and
// contains no secrets: it is safe to read, safe to back up, and safe
// to paste into a bug report. A missing file is not an error — it
// means the defaults — but an unreadable or malformed one is, and it
// is one of the few conditions rewind exits non-zero for. A boundary
// that silently ignores the deny rule an operator wrote is worse than
// one that refuses to start.
//
// This package reads exactly one file and writes nothing.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/rewind-project/rewind/internal/redact"
)

// DefaultPath is where rewind looks for its configuration.
const DefaultPath = "/etc/rewind/config.toml"

// Config is the whole of rewind's configuration. Later steps add
// sections; Step 5 needs only the configs collector's.
type Config struct {
	Configs Configs `toml:"configs"`
	Daemon  Daemon  `toml:"daemon"`
	Revert  Revert  `toml:"revert"`
}

// Revert controls the revert engine's confirmation window.
//
// Nothing else about revert is configurable, and that is deliberate:
// dry-run-by-default, selective-by-default, the reversibility gate,
// validation before reload, and per-change transactionality are safety
// rails, not preferences. There is no setting that turns one off.
type Revert struct {
	// ConfirmWindow is how long an operator has to run `rewind confirm`
	// after a change that could lock them out of the machine — an SSH
	// configuration, an authorized_keys file, a firewall rule. When the
	// window closes without a confirmation, the change is rolled back
	// automatically.
	//
	// It may be lengthened for a slow link or a machine reached through
	// a bastion. It may not be set to zero: a guard that can be turned
	// off is not a guard, and the one thing worse than a locked-out
	// operator is one who believed they were protected.
	ConfirmWindow time.Duration `toml:"confirm_window"`
}

// Daemon controls the persistent daemon's filesystem-event trigger.
//
// The interval trigger's period and jitter are deliberately not here:
// they are realized by the shipped systemd timer unit
// (OnUnitActiveSec=, RandomizedDelaySec=), the idiomatic mechanism for
// a periodic, jittered activation, and an operator changes them with
// `systemctl edit rewind.timer` rather than a config field with no
// live effect on a timer-driven trigger.
type Daemon struct {
	// FSEventDebounce is the quiet period a burst of filesystem
	// events must go silent for before it coalesces into one
	// snapshot. Reset by every new event in the burst.
	FSEventDebounce time.Duration `toml:"fsevent_debounce"`
	// FSEventCeiling is the hard cap on how long a continuously
	// active burst can suppress a snapshot. It may be tuned but
	// never disabled: a process that writes forever must not defer
	// capture forever.
	FSEventCeiling time.Duration `toml:"fsevent_ceiling"`
}

// Configs controls which files the configs collector watches and how
// much of them it may store.
type Configs struct {
	// Watch adds absolute paths or ** globs to the built-in watched
	// set. It never removes anything; Deny is how you subtract.
	Watch []string `toml:"watch"`
	// Deny excludes paths from collection entirely. Deny wins over
	// everything, including Watch and including the built-in set: a
	// denied path is never opened, never read, and never stored.
	Deny []string `toml:"deny"`
	// AppRoots are directories searched for docker-compose files.
	//
	// There is deliberately no default. Guessing at /home/* would
	// mean walking user home directories full of .env files, which is
	// both a privacy problem and a performance one. Until an operator
	// names a root, compose files are simply not watched — and
	// `rewind doctor --show-redactions` says so out loud rather than
	// letting the gap pass unnoticed.
	AppRoots []string `toml:"app_roots"`

	// MaxFileBytes caps a single file. Larger files are recorded as
	// metadata only, the same treatment a secret gets.
	MaxFileBytes int64 `toml:"max_file_bytes"`
	// MaxTotalBytes caps the content one snapshot may store. Files
	// past the budget are demoted to metadata rather than dropped, so
	// a runaway config directory cannot fill the store and cannot
	// make the rest of the facet disappear either.
	MaxTotalBytes int64 `toml:"max_total_bytes"`
	// MaxDepth bounds directory recursion.
	MaxDepth int `toml:"max_depth"`
	// MaxFiles bounds how many paths one collection may record.
	MaxFiles int `toml:"max_files"`
}

// Default byte, depth, and count budgets. They exist to bound the
// worst case, not to be tuned: the collector buffers content in
// memory, and the daemon runs under a 128 MiB limit.
const (
	DefaultMaxFileBytes  int64 = 1 << 20 // 1 MiB
	DefaultMaxTotalBytes int64 = 8 << 20 // 8 MiB
	DefaultMaxDepth            = 12
	DefaultMaxFiles            = 5000
)

// Default debounce and ceiling for the fsevent trigger. See ADR-0001
// Decision 2: 30s quiet, 5min hard ceiling.
const (
	DefaultFSEventDebounce = 30 * time.Second
	DefaultFSEventCeiling  = 5 * time.Minute
)

// DefaultConfirmWindow is how long an operator has to confirm a change
// that could lock them out, and MinConfirmWindow is the floor below
// which the window stops being a meaningful chance to notice.
const (
	DefaultConfirmWindow = 60 * time.Second
	MinConfirmWindow     = 10 * time.Second
)

// Default returns the configuration rewind uses when no file exists.
func Default() Config {
	return Config{
		Configs: Configs{
			MaxFileBytes:  DefaultMaxFileBytes,
			MaxTotalBytes: DefaultMaxTotalBytes,
			MaxDepth:      DefaultMaxDepth,
			MaxFiles:      DefaultMaxFiles,
		},
		Daemon: Daemon{
			FSEventDebounce: DefaultFSEventDebounce,
			FSEventCeiling:  DefaultFSEventCeiling,
		},
		Revert: Revert{
			ConfirmWindow: DefaultConfirmWindow,
		},
	}
}

// Load reads the configuration at path, falling back to Default when
// the file does not exist.
//
// Every glob is validated here rather than at first use, so a
// mistyped deny rule fails at startup where an operator sees it,
// instead of quietly matching nothing for a year.
func Load(path string) (Config, error) {
	cfg := Default()

	data, err := os.ReadFile(path) //nolint:gosec // G304: the path is an operator-supplied config location, not attacker input, and the file is documented as world-readable.
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return cfg, nil
		}
		return Config{}, fmt.Errorf("config: read %s: %w", path, err)
	}

	if err := toml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("config: parse %s: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return Config{}, fmt.Errorf("config: %s: %w", path, err)
	}
	return cfg, nil
}

// validate rejects a configuration rewind cannot safely act on.
func (c *Config) validate() error {
	for _, group := range []struct {
		field    string
		patterns []string
	}{
		{"configs.watch", c.Configs.Watch},
		{"configs.deny", c.Configs.Deny},
	} {
		for _, p := range group.patterns {
			if err := redact.ValidatePattern(p); err != nil {
				return fmt.Errorf("%s: %w", group.field, err)
			}
		}
	}
	for _, root := range c.Configs.AppRoots {
		if err := redact.ValidatePattern(root); err != nil {
			return fmt.Errorf("configs.app_roots: %w", err)
		}
	}

	if c.Configs.MaxFileBytes <= 0 {
		return errors.New("configs.max_file_bytes must be positive")
	}
	if c.Configs.MaxTotalBytes <= 0 {
		return errors.New("configs.max_total_bytes must be positive")
	}
	if c.Configs.MaxDepth <= 0 {
		return errors.New("configs.max_depth must be positive")
	}
	if c.Configs.MaxFiles <= 0 {
		return errors.New("configs.max_files must be positive")
	}

	if c.Daemon.FSEventDebounce <= 0 {
		return errors.New("daemon.fsevent_debounce must be positive")
	}
	if c.Daemon.FSEventCeiling <= 0 {
		return errors.New("daemon.fsevent_ceiling must be positive")
	}
	if c.Daemon.FSEventCeiling < c.Daemon.FSEventDebounce {
		return errors.New("daemon.fsevent_ceiling must be at least daemon.fsevent_debounce")
	}

	if c.Revert.ConfirmWindow < MinConfirmWindow {
		return fmt.Errorf("revert.confirm_window must be at least %s: a shorter window is not enough time to notice that you have been locked out, and it cannot be switched off", MinConfirmWindow)
	}
	return nil
}
