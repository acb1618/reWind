package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/fsevent"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeWatcher is an fsevent.Watcher the test drives directly.
type fakeWatcher struct {
	events chan string

	mu     sync.Mutex
	closed bool
}

func (w *fakeWatcher) Events() <-chan string { return w.events }

func (w *fakeWatcher) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

func (w *fakeWatcher) isClosed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}

func TestRun_WatcherUnavailableReturnsNilNotError(t *testing.T) {
	d := &Daemon{
		cfg: config.Default(),
		log: testLogger(),
		newWatcher: func([]string) (fsevent.Watcher, error) {
			return nil, errors.New("fanotify and inotify both unavailable")
		},
		take: func(context.Context, *store.Store, config.Config, model.Trigger, string) (model.SnapshotID, error) {
			t.Fatal("take should not be called when no watcher could be started")
			return "", nil
		},
	}

	if err := d.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v, want nil — a missing watcher must not fail the daemon", err)
	}
}

func TestRun_FireTakesAnFSEventSnapshot(t *testing.T) {
	fw := &fakeWatcher{events: make(chan string, 4)}
	cfg := config.Default()
	cfg.Daemon.FSEventDebounce = time.Millisecond
	cfg.Daemon.FSEventCeiling = time.Second

	taken := make(chan model.Trigger, 1)
	d := &Daemon{
		cfg:        cfg,
		log:        testLogger(),
		newWatcher: func([]string) (fsevent.Watcher, error) { return fw, nil },
		take: func(_ context.Context, _ *store.Store, _ config.Config, trigger model.Trigger, label string) (model.SnapshotID, error) {
			if label != "" {
				t.Errorf("fsevent snapshot label = %q, want empty", label)
			}
			taken <- trigger
			return "deadbeef", nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	fw.events <- "/etc/nginx/nginx.conf"

	select {
	case trig := <-taken:
		if trig != model.TriggerFSEvent {
			t.Errorf("trigger = %q, want %q", trig, model.TriggerFSEvent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for take to be called")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Run to return after cancel")
	}

	// The Debouncer closes the watcher from its own goroutine on
	// cancellation, which is not guaranteed to have run yet just
	// because Daemon.Run has returned — poll rather than assert
	// immediately.
	deadline := time.After(2 * time.Second)
	for !fw.isClosed() {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for the watcher to be closed")
		case <-time.After(time.Millisecond):
		}
	}
}
