//go:build !linux

package fsevent

import "fmt"

// New always fails on a non-Linux GOOS: fanotify and inotify are both
// Linux-only, and rewind is a Linux daemon. This file exists so the
// package still builds during local development on another OS; the
// fsevent trigger itself only ever runs on the target platform.
func New(roots []string) (Watcher, error) {
	return nil, fmt.Errorf("fsevent: not supported on this platform")
}
