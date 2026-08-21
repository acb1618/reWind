// Package daemon runs rewind's one persistent process: the fsevent
// trigger.
//
// The interval trigger is driven by the systemd timer unit exec'ing
// `rewind snapshot --trigger=interval`, and the apt trigger by the
// installed hook calling the same one-shot command — neither needs a
// resident process. This package's Daemon is only ever responsible
// for watching the configs allowlist and firing a snapshot on each
// debounced burst, so it is the only thing holding a fanotify/inotify
// file descriptor open for the life of the machine.
package daemon

import (
	"context"
	"log/slog"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/fsevent"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/snapshot"
	"github.com/rewind-project/rewind/internal/store"
)

type takeFunc func(ctx context.Context, st *store.Store, cfg config.Config, trigger model.Trigger, label string) (model.SnapshotID, error)
type newWatcherFunc func(roots []string) (fsevent.Watcher, error)

// Daemon holds what Run needs across its lifetime: one open store
// handle and the fsevent watcher it owns.
type Daemon struct {
	store *store.Store
	cfg   config.Config
	log   *slog.Logger

	// newWatcher and take are overridden in tests so Run's loop is
	// exercised without a real fanotify/inotify backend or a real
	// collector run.
	newWatcher newWatcherFunc
	take       takeFunc
}

// New returns a Daemon over an already-open store.
func New(st *store.Store, cfg config.Config, log *slog.Logger) *Daemon {
	return &Daemon{
		store:      st,
		cfg:        cfg,
		log:        log,
		newWatcher: fsevent.New,
		take:       snapshot.Take,
	}
}

// Run watches the configured allowlist for filesystem changes and
// takes a debounced snapshot on each coalesced burst, until ctx is
// canceled.
//
// It never returns a non-nil error for a condition that should take
// the daemon down. A watcher that cannot be started — fanotify and
// inotify both unavailable — is logged and Run returns nil: a
// persistent process with nothing left to watch has nothing to gain
// from systemd restarting it, and per the daemon's failure posture,
// "the fsevent trigger doesn't work here" must never read as "rewind
// is unhealthy."
func (d *Daemon) Run(ctx context.Context) error {
	roots := collect.NewConfigsCollector(d.cfg.Configs).WatchedRoots()

	w, err := d.newWatcher(roots)
	if err != nil {
		d.log.Warn("fsevent trigger disabled; nothing else for the daemon to do", "err", err)
		return nil
	}

	deb := fsevent.NewDebouncer(w, d.cfg.Daemon.FSEventDebounce, d.cfg.Daemon.FSEventCeiling)
	fire := make(chan struct{})
	go deb.Run(ctx, fire)

	d.log.Info("daemon started", "watched_roots", len(roots))
	for {
		select {
		case <-ctx.Done():
			d.log.Info("daemon shutting down")
			return nil
		case _, ok := <-fire:
			if !ok {
				return nil
			}
			id, err := d.take(ctx, d.store, d.cfg, model.TriggerFSEvent, "")
			if err != nil {
				d.log.Error("fsevent snapshot failed", "err", err)
				continue
			}
			d.log.Info("fsevent snapshot taken", "id", id)
		}
	}
}
