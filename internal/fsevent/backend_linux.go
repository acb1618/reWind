//go:build linux

package fsevent

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// maxWatchedDirs bounds how many directories New will walk and place
// a watch on, so a misconfigured or very broad watch root cannot make
// startup walk the whole filesystem or exhaust the kernel's per-
// instance watch limits.
const maxWatchedDirs = 4096

// New returns a Watcher over roots, preferring fanotify and falling
// back to inotify when fanotify is unavailable — no CAP_SYS_ADMIN, an
// old kernel, or a container/sandbox that blocks it. roots are
// directories (typically Matcher.Roots() from the configs collector);
// a root that is a file watches its parent, and a root that does not
// exist yet is skipped rather than an error, since the watch set
// commonly names paths that only some boxes have installed.
func New(roots []string) (Watcher, error) {
	dirs, err := walkDirs(roots)
	if err != nil {
		return nil, err
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("fsevent: no watchable directories under %v", roots)
	}

	if w, ferr := newFanotifyWatcher(dirs); ferr == nil {
		return w, nil
	}
	return newInotifyWatcher(dirs)
}

// walkDirs resolves roots down to the set of real, existing
// directories to place a watch on.
func walkDirs(roots []string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string

	add := func(dir string) bool {
		if _, ok := seen[dir]; ok {
			return true
		}
		if len(out) >= maxWatchedDirs {
			return false
		}
		seen[dir] = struct{}{}
		out = append(out, dir)
		return true
	}

	for _, root := range roots {
		info, err := os.Lstat(root)
		if err != nil {
			continue // not present on this box; nothing to watch yet
		}
		dir := root
		if !info.IsDir() {
			dir = filepath.Dir(root)
			if _, err := os.Lstat(dir); err != nil {
				continue
			}
		}
		if !add(dir) {
			break
		}
		if info.IsDir() {
			_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if err != nil || !d.IsDir() || path == root {
					return nil
				}
				if !add(path) {
					return filepath.SkipAll
				}
				return nil
			})
		}
	}
	return out, nil
}

// fanotifyMask covers in-place content changes, the overwhelmingly
// common config-edit pattern, via the classic (non-FID) fanotify API.
// It deliberately does not ask for FAN_CREATE/FAN_DELETE/FAN_MOVED_*:
// those directory-entry events need FAN_REPORT_FID on many kernels,
// which changes the event format and adds a real-kernel-version
// dependency this package would rather not carry. A file created,
// deleted, or renamed under a watched tree is still caught the next
// time anything in that tree is written, and by the interval and apt
// triggers regardless.
const fanotifyMask = unix.FAN_MODIFY | unix.FAN_CLOSE_WRITE | unix.FAN_ATTRIB |
	unix.FAN_ONDIR | unix.FAN_EVENT_ON_CHILD

// fanotifyMetadataLen is sizeof(struct fanotify_event_metadata): a
// uint32, two uint8s, a uint16, a uint64, and two int32s — 24 bytes,
// naturally aligned with no padding.
const fanotifyMetadataLen = 24

type fanotifyWatcher struct {
	fd     int
	events chan string
}

func newFanotifyWatcher(dirs []string) (*fanotifyWatcher, error) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC, uint(unix.O_RDONLY|unix.O_LARGEFILE))
	if err != nil {
		return nil, fmt.Errorf("fsevent: fanotify_init: %w", err)
	}
	for _, dir := range dirs {
		if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD, uint64(fanotifyMask), unix.AT_FDCWD, dir); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("fsevent: fanotify_mark %s: %w", dir, err)
		}
	}

	w := &fanotifyWatcher{fd: fd, events: make(chan string, 64)}
	go w.read()
	return w, nil
}

func (w *fanotifyWatcher) Events() <-chan string { return w.events }

func (w *fanotifyWatcher) Close() error { return unix.Close(w.fd) }

// read parses the fixed-size fanotify_event_metadata records fanotify
// delivers and resolves each event's target path via the fd it
// carries — the classic API reports "what changed" as an open file
// descriptor to it, not a path, so /proc/self/fd is how every
// classic-mode fanotify consumer recovers one.
func (w *fanotifyWatcher) read() {
	defer close(w.events)
	buf := make([]byte, 4096)
	for {
		n, err := unix.Read(w.fd, buf)
		if err != nil || n <= 0 {
			return
		}
		offset := 0
		for offset+fanotifyMetadataLen <= n {
			eventLen := binary.LittleEndian.Uint32(buf[offset:])
			eventFD := int32(binary.LittleEndian.Uint32(buf[offset+16:])) //nolint:gosec // G115: reinterpreting the wire bytes as the kernel's own int32 Fd field, not a numeric conversion that can overflow.
			if eventLen < fanotifyMetadataLen || offset+int(eventLen) > n {
				return
			}
			if eventFD >= 0 {
				if path := resolveEventFD(int(eventFD)); path != "" {
					w.send(path)
				}
				_ = unix.Close(int(eventFD))
			}
			offset += int(eventLen)
		}
	}
}

func (w *fanotifyWatcher) send(path string) {
	select {
	case w.events <- path:
	default:
		// A full channel means a debounced burst is already pending
		// collection; dropping one more "something changed" signal
		// costs nothing.
	}
}

func resolveEventFD(fd int) string {
	link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return ""
	}
	return link
}

// inotifyMask mirrors fanotifyMask's intent plus the directory-entry
// events fanotify's classic mode cannot give us, since inotify's ABI
// has always carried them without any FID-style opt-in.
const inotifyMask = unix.IN_MODIFY | unix.IN_CREATE | unix.IN_DELETE |
	unix.IN_MOVED_FROM | unix.IN_MOVED_TO | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE

type inotifyWatcher struct {
	fd     int
	events chan string

	mu  sync.Mutex
	wds map[int32]string // watch descriptor -> directory path
}

func newInotifyWatcher(dirs []string) (*inotifyWatcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("fsevent: inotify_init1: %w", err)
	}
	w := &inotifyWatcher{fd: fd, events: make(chan string, 64), wds: make(map[int32]string)}
	for _, dir := range dirs {
		if err := w.addWatch(dir); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("fsevent: inotify_add_watch %s: %w", dir, err)
		}
	}
	go w.read()
	return w, nil
}

func (w *inotifyWatcher) addWatch(dir string) error {
	wd, err := unix.InotifyAddWatch(w.fd, dir, inotifyMask)
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.wds[int32(wd)] = dir //nolint:gosec // G115: a watch descriptor is a small kernel-assigned int, matched below by reading the same field width off the wire.
	w.mu.Unlock()
	return nil
}

func (w *inotifyWatcher) Events() <-chan string { return w.events }

func (w *inotifyWatcher) Close() error { return unix.Close(w.fd) }

// read parses inotify_event records: a fixed 16-byte header (wd,
// mask, cookie, name length) followed by a NUL-padded name. Unlike
// fanotify, inotify has no native recursive mark, so a directory
// created under an already-watched directory is watched reactively
// here — including anything already inside it, in case it was moved
// or renamed in rather than created empty.
func (w *inotifyWatcher) read() {
	defer close(w.events)
	buf := make([]byte, 8192)
	for {
		n, err := unix.Read(w.fd, buf)
		if err != nil || n <= 0 {
			return
		}
		offset := 0
		for offset+unix.SizeofInotifyEvent <= n {
			wd := int32(binary.LittleEndian.Uint32(buf[offset:])) //nolint:gosec // G115: reinterpreting the wire bytes as the kernel's own int32 wd field, not a numeric conversion that can overflow.
			mask := binary.LittleEndian.Uint32(buf[offset+4:])
			nameLen := int(binary.LittleEndian.Uint32(buf[offset+12:]))
			nameStart := offset + unix.SizeofInotifyEvent
			nameEnd := nameStart + nameLen
			if nameEnd > n {
				return
			}
			name := cString(buf[nameStart:nameEnd])
			offset = nameEnd

			w.mu.Lock()
			dir := w.wds[wd]
			w.mu.Unlock()
			if dir == "" {
				continue
			}
			full := dir
			if name != "" {
				full = filepath.Join(dir, name)
			}

			if mask&unix.IN_CREATE != 0 && mask&unix.IN_ISDIR != 0 && name != "" {
				if newDirs, err := walkDirs([]string{full}); err == nil {
					for _, d := range newDirs {
						_ = w.addWatch(d)
					}
				}
			}

			w.send(full)
		}
	}
}

func (w *inotifyWatcher) send(path string) {
	select {
	case w.events <- path:
	default:
	}
}

func cString(b []byte) string {
	i := 0
	for i < len(b) && b[i] != 0 {
		i++
	}
	return string(b[:i])
}
