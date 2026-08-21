// Package fsevent detects that something changed under a set of
// watched directories and coalesces a burst of that activity into a
// single "fire" signal.
//
// It never reads a watched file's content and never decides what is
// safe to store — internal/collect does the actual, redaction-aware
// collection once fired. This package's only job is "wake up, roughly
// here, roughly now"; a Watcher's paths are best-effort and may be
// imprecise (a directory rather than the exact file, a rename
// reported as a create-then-delete). Debouncer does not care which
// path fired, only that one did.
package fsevent

import (
	"context"
	"time"
)

// Watcher reports that a change happened under one of its watched
// roots. Backends are free to coalesce or drop events under load —
// Debouncer only needs "at least one event happened," never a
// complete log of every one.
type Watcher interface {
	// Events yields a best-effort changed path per detected event.
	// Closed when the backend fails irrecoverably.
	Events() <-chan string
	Close() error
}

// Debouncer turns a Watcher's event bursts into single fire signals:
// a Debounce-long quiet period after the last event in a burst,
// capped by a Ceiling-long hard limit measured from the burst's first
// event, so a continuously active source cannot defer capture
// forever. Both are configurable; Ceiling cannot be disabled — see
// ADR-0001 Decision 2.
type Debouncer struct {
	w        Watcher
	Debounce time.Duration
	Ceiling  time.Duration

	// now and after are overridden in tests for determinism — no
	// unit test in this package waits on a real clock.
	now   func() time.Time
	after func(time.Duration) <-chan time.Time
}

// NewDebouncer wraps w with the given debounce and ceiling.
func NewDebouncer(w Watcher, debounce, ceiling time.Duration) *Debouncer {
	return &Debouncer{
		w:        w,
		Debounce: debounce,
		Ceiling:  ceiling,
		now:      time.Now,
		after:    func(d time.Duration) <-chan time.Time { return time.After(d) },
	}
}

// Run reads w's events until ctx is canceled or w's channel closes,
// sending one signal on fire per coalesced burst. Run owns w: it
// closes it before returning, on any exit path.
func (d *Debouncer) Run(ctx context.Context, fire chan<- struct{}) {
	defer func() { _ = d.w.Close() }()

	events := d.w.Events()
	var burstStart time.Time
	var timer <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-events:
			if !ok {
				return
			}
			now := d.now()
			if timer == nil {
				burstStart = now
			}
			timer = d.after(d.nextDelay(burstStart, now))
		case <-timer:
			select {
			case fire <- struct{}{}:
			case <-ctx.Done():
				return
			}
			timer = nil
		}
	}
}

// nextDelay is the debounce decision, isolated from the goroutine and
// the real clock so it can be tested as a pure function: how long
// from now until the debouncer should fire, given when the current
// burst started. It is a Debounce-long quiet wait from now, capped so
// the burst's total age never exceeds Ceiling.
func (d *Debouncer) nextDelay(burstStart, now time.Time) time.Duration {
	remaining := d.Ceiling - now.Sub(burstStart)
	if remaining < d.Debounce {
		if remaining < 0 {
			return 0
		}
		return remaining
	}
	return d.Debounce
}
