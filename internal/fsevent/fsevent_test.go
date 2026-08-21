package fsevent

import (
	"context"
	"sync"
	"testing"
	"time"
)

// fakeWatcher is a Watcher whose Events channel the test drives
// directly, so Debouncer.Run is tested without any real fanotify or
// inotify backend.
type fakeWatcher struct {
	events chan string
	closed bool
}

func newFakeWatcher() *fakeWatcher {
	return &fakeWatcher{events: make(chan string, 16)}
}

func (w *fakeWatcher) Events() <-chan string { return w.events }
func (w *fakeWatcher) Close() error          { w.closed = true; return nil }

func TestDebouncer_nextDelay(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := &Debouncer{Debounce: 30 * time.Second, Ceiling: 5 * time.Minute}

	tests := []struct {
		name       string
		burstStart time.Time
		now        time.Time
		want       time.Duration
	}{
		{
			name:       "fresh burst waits the full debounce",
			burstStart: base,
			now:        base,
			want:       30 * time.Second,
		},
		{
			name:       "burst near the ceiling is capped below the full debounce",
			burstStart: base,
			now:        base.Add(4*time.Minute + 45*time.Second), // 15s of ceiling left
			want:       15 * time.Second,
		},
		{
			name:       "burst already past the ceiling fires immediately",
			burstStart: base,
			now:        base.Add(6 * time.Minute),
			want:       0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := d.nextDelay(tt.burstStart, tt.now)
			if got != tt.want {
				t.Errorf("nextDelay(%v, %v) = %v, want %v", tt.burstStart, tt.now, got, tt.want)
			}
		})
	}
}

// fakeAfter records each requested delay and returns a channel the
// test controls, so Run's timer-driven behavior is exercised without
// waiting on a real clock.
type fakeAfter struct {
	mu      sync.Mutex
	delays  []time.Duration
	timers  []chan time.Time
	nowTime time.Time
}

func (f *fakeAfter) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nowTime
}

func (f *fakeAfter) setNow(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nowTime = t
}

func (f *fakeAfter) after(d time.Duration) <-chan time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delays = append(f.delays, d)
	ch := make(chan time.Time, 1)
	f.timers = append(f.timers, ch)
	return ch
}

func (f *fakeAfter) delayCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.delays)
}

func (f *fakeAfter) delayAt(i int) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.delays[i]
}

func (f *fakeAfter) fireLatest() {
	f.mu.Lock()
	ch := f.timers[len(f.timers)-1]
	now := f.nowTime
	f.mu.Unlock()
	ch <- now
}

func TestDebouncer_Run_singleEventFiresAfterDebounce(t *testing.T) {
	w := newFakeWatcher()
	fa := &fakeAfter{nowTime: time.Now()}
	d := &Debouncer{w: w, Debounce: 30 * time.Second, Ceiling: 5 * time.Minute, now: fa.now, after: fa.after}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fire := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { d.Run(ctx, fire); close(done) }()

	w.events <- "/etc/nginx/nginx.conf"
	waitForTimers(t, fa, 1)
	if got, want := fa.delayAt(0), 30*time.Second; got != want {
		t.Fatalf("delay = %v, want %v", got, want)
	}

	fa.fireLatest()
	select {
	case <-fire:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fire")
	}

	cancel()
	<-done
	if !w.closed {
		t.Error("Run did not close the Watcher")
	}
}

func TestDebouncer_Run_burstResetsTimerEachEvent(t *testing.T) {
	w := newFakeWatcher()
	fa := &fakeAfter{nowTime: time.Now()}
	d := &Debouncer{w: w, Debounce: 30 * time.Second, Ceiling: 5 * time.Minute, now: fa.now, after: fa.after}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fire := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { d.Run(ctx, fire); close(done) }()

	w.events <- "/etc/nginx/nginx.conf"
	waitForTimers(t, fa, 1)

	fa.setNow(fa.now().Add(10 * time.Second))
	w.events <- "/etc/nginx/nginx.conf"
	waitForTimers(t, fa, 2)

	if got, want := fa.delayAt(1), 30*time.Second; got != want {
		t.Fatalf("second delay = %v, want %v (a new event should reset the quiet timer)", got, want)
	}

	cancel()
	<-done
}

// waitForTimers polls until Run has requested n timers, so the test
// never races Run's goroutine without sleeping an arbitrary amount.
func waitForTimers(t *testing.T, fa *fakeAfter, n int) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		if fa.delayCount() >= n {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for %d timer(s), got %d", n, len(fa.timers))
		case <-time.After(time.Millisecond):
		}
	}
}
