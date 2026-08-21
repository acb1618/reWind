package revert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
)

// fakeFile is one file inside a fakeHost.
type fakeFile struct {
	data     []byte
	mode     os.FileMode
	uid, gid int
}

// fakeHost is an in-memory machine.
//
// Every unit test in this package runs against one, so none of them
// touches real disk — the same rule internal/collect follows. The one
// sanctioned exception is host_disk_test.go, which exercises the real
// implementation's syscall behaviour and cannot be written any other
// way.
type fakeHost struct {
	t *testing.T

	files map[string]fakeFile
	dirs  map[string]bool
	links map[string]bool
	// binaries names what LookPath finds. A binary that is not here is
	// not installed.
	binaries map[string]bool

	// run answers commands. A command with no answer succeeds silently,
	// which keeps a test from having to script every systemctl call it
	// does not care about.
	run map[string]runResult
	// writeErr fails writes to a path. writeOnce paths fail once and
	// then behave normally, which is how a real failure usually looks:
	// the write did not happen, and putting the file back afterwards
	// still works.
	writeErr  map[string]error
	writeOnce map[string]bool

	// ops is the ordered log of everything that changed the machine.
	// Rail tests assert on this: "nothing happened" is a claim about
	// this slice being empty, not about a return value.
	ops  []string
	runs []string
}

type runResult struct {
	out []byte
	err error
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	return &fakeHost{
		t:     t,
		files: map[string]fakeFile{},
		dirs: map[string]bool{
			"/": true, "/etc": true, "/etc/nginx": true, "/etc/ssh": true,
			"/etc/sudoers.d": true, "/etc/cron.d": true, "/var": true,
			"/var/lib": true, "/var/lib/rewind": true, "/root": true,
			"/root/.ssh": true, "/run": true, "/run/systemd": true,
			"/run/systemd/system": true,
		},
		links:     map[string]bool{},
		binaries:  map[string]bool{"systemctl": true, "systemd-run": true},
		run:       map[string]runResult{},
		writeErr:  map[string]error{},
		writeOnce: map[string]bool{},
	}
}

// withFile seeds a file and every directory above it.
func (h *fakeHost) withFile(path string, data string, mode os.FileMode) *fakeHost {
	h.files[path] = fakeFile{data: []byte(data), mode: mode, uid: 0, gid: 0}
	for d := parentDir(path); d != "/" && d != "."; d = parentDir(d) {
		h.dirs[d] = true
	}
	return h
}

func (h *fakeHost) withBinary(names ...string) *fakeHost {
	for _, n := range names {
		h.binaries[n] = true
	}
	return h
}

func (h *fakeHost) withoutBinary(names ...string) *fakeHost {
	for _, n := range names {
		delete(h.binaries, n)
	}
	return h
}

// answers scripts one command. The key is the command and its arguments
// joined by spaces, matched as a prefix.
func (h *fakeHost) answers(cmd string, out string, err error) *fakeHost {
	h.run[cmd] = runResult{out: []byte(out), err: err}
	return h
}

// failWrite makes every write to a path fail, for as long as the test
// runs. Use it for a machine that genuinely cannot be written to.
func (h *fakeHost) failWrite(path string, err error) *fakeHost {
	h.writeErr[path] = err
	return h
}

// failWriteOnce makes the next write to a path fail and every write
// after it succeed. This is the ordinary shape of a failed change: the
// write did not take, and putting the file back still works.
func (h *fakeHost) failWriteOnce(path string, err error) *fakeHost {
	h.writeErr[path] = err
	h.writeOnce[path] = true
	return h
}

func parentDir(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

func (h *fakeHost) record(format string, args ...any) {
	h.ops = append(h.ops, fmt.Sprintf(format, args...))
}

func (h *fakeHost) Stat(path string) (FileInfo, error) {
	if h.links[path] {
		return FileInfo{Mode: os.ModeSymlink | 0o777}, nil
	}
	if h.dirs[path] {
		return FileInfo{Mode: os.ModeDir | 0o755}, nil
	}
	f, ok := h.files[path]
	if !ok {
		return FileInfo{}, &os.PathError{Op: "stat", Path: path, Err: os.ErrNotExist}
	}
	return FileInfo{Mode: f.mode, UID: f.uid, GID: f.gid, Size: int64(len(f.data)), ModTime: time.Unix(0, 0)}, nil
}

func (h *fakeHost) ReadFile(path string) ([]byte, error) {
	f, ok := h.files[path]
	if !ok {
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
	}
	return append([]byte(nil), f.data...), nil
}

func (h *fakeHost) WriteFile(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if err, ok := h.writeErr[path]; ok {
		if h.writeOnce[path] {
			delete(h.writeErr, path)
			delete(h.writeOnce, path)
		}
		return err
	}
	h.record("write %s", path)
	h.files[path] = fakeFile{data: append([]byte(nil), data...), mode: mode, uid: uid, gid: gid}
	return nil
}

func (h *fakeHost) Remove(path string) error {
	if _, ok := h.files[path]; !ok {
		return &os.PathError{Op: "remove", Path: path, Err: os.ErrNotExist}
	}
	h.record("remove %s", path)
	delete(h.files, path)
	return nil
}

func (h *fakeHost) Chmod(path string, mode os.FileMode) error {
	f, ok := h.files[path]
	if !ok {
		return &os.PathError{Op: "chmod", Path: path, Err: os.ErrNotExist}
	}
	h.record("chmod %04o %s", mode.Perm(), path)
	f.mode = mode
	h.files[path] = f
	return nil
}

func (h *fakeHost) Chown(path string, uid, gid int) error {
	f, ok := h.files[path]
	if !ok {
		return &os.PathError{Op: "chown", Path: path, Err: os.ErrNotExist}
	}
	h.record("chown %d:%d %s", uid, gid, path)
	f.uid, f.gid = uid, gid
	h.files[path] = f
	return nil
}

func (h *fakeHost) MkdirAll(path string, _ os.FileMode) error {
	for d := path; d != "/" && d != "."; d = parentDir(d) {
		h.dirs[d] = true
	}
	return nil
}

func (h *fakeHost) ReadDir(path string) ([]string, error) {
	if !h.dirs[path] {
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
	}
	var names []string
	prefix := strings.TrimSuffix(path, "/") + "/"
	for p := range h.files {
		if rest, ok := strings.CutPrefix(p, prefix); ok && !strings.Contains(rest, "/") {
			names = append(names, rest)
		}
	}
	sort.Strings(names)
	return names, nil
}

func (h *fakeHost) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	h.runs = append(h.runs, line)
	if !isReadOnlyCommand(name, args) {
		h.record("run %s", line)
	}
	for key, res := range h.run {
		if strings.HasPrefix(line, key) {
			return res.out, res.err
		}
	}
	return nil, nil
}

// isReadOnlyCommand keeps the mutation log honest. A test that asserts
// "nothing changed" should not fail because rewind asked systemctl what
// a unit's load state is.
func isReadOnlyCommand(name string, args []string) bool {
	if name == "systemctl" && len(args) > 0 && args[0] == "show" {
		return true
	}
	if name == "ufw" && len(args) > 0 && args[0] == "status" {
		return true
	}
	joined := strings.Join(args, " ")
	switch {
	case name == "nginx" && joined == "-t",
		name == "sshd" && strings.HasPrefix(joined, "-t "),
		name == "visudo" && strings.HasPrefix(joined, "-c "),
		name == "systemd-analyze" && strings.HasPrefix(joined, "verify "),
		name == "caddy" && strings.HasPrefix(joined, "validate "),
		name == "crontab" && strings.HasSuffix(joined, "-l"):
		return true
	}
	return false
}

func (h *fakeHost) LookPath(name string) (string, error) {
	if !h.binaries[name] {
		return "", fmt.Errorf("%s: not found", name)
	}
	return "/usr/bin/" + name, nil
}

// mutations returns the ordered log of everything that changed the
// machine.
func (h *fakeHost) mutations() []string { return append([]string(nil), h.ops...) }

// ranCommand reports whether a command matching prefix was run.
func (h *fakeHost) ranCommand(prefix string) bool {
	for _, r := range h.runs {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	return false
}

// strictHost is a Host that fails the test if anything mutates.
//
// It is what makes rail 1 a proof rather than a claim: a dry run driven
// against one of these cannot quietly perform a write, because a write
// ends the test.
type strictHost struct {
	*fakeHost
}

func newStrictHost(t *testing.T) strictHost { return strictHost{newFakeHost(t)} }

func (h strictHost) WriteFile(path string, _ []byte, _ os.FileMode, _, _ int) error {
	h.t.Fatalf("planning wrote to %s; planning must never change the machine", path)
	return nil
}

func (h strictHost) Remove(path string) error {
	h.t.Fatalf("planning removed %s; planning must never change the machine", path)
	return nil
}

func (h strictHost) Chmod(path string, _ os.FileMode) error {
	h.t.Fatalf("planning changed permissions on %s; planning must never change the machine", path)
	return nil
}

func (h strictHost) Chown(path string, _, _ int) error {
	h.t.Fatalf("planning changed the owner of %s; planning must never change the machine", path)
	return nil
}

func (h strictHost) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if !isReadOnlyCommand(name, args) {
		h.t.Fatalf("planning ran %s %v; planning may only read", name, args)
	}
	return h.fakeHost.Run(ctx, name, args...)
}

// --- change builders ---

func attrs(kv ...string) model.Attrs {
	a := model.Attrs{}
	for i := 0; i+1 < len(kv); i += 2 {
		a[kv[i]] = kv[i+1]
	}
	return a
}

// change builds a Change with severity and reversibility resolved the
// same way the differ resolves them, so a test case cannot accidentally
// assert against a combination the real pipeline never produces.
func change(t *testing.T, id int, kind model.ChangeKind, facet model.FacetKind, subject string, before, after model.Attrs) model.Change {
	t.Helper()
	eff := after
	if eff == nil {
		eff = before
	}
	sev, rev, err := model.Resolve(kind, model.ItemKey(subject), eff)
	if err != nil {
		t.Fatalf("model.Resolve(%s): %v", kind, err)
	}
	display := strings.TrimPrefix(subject, model.ConfigFileItemPrefix)
	return model.Change{
		ID: id, Kind: kind, Facet: facet, Subject: model.ItemKey(subject),
		Display: display, Before: before, After: after,
		Severity: sev, Reversibility: rev,
	}
}

// fakeStore hands back stored file content without a real store.
type fakeStore struct {
	content map[string][]byte
	err     error
}

func newFakeStore() *fakeStore { return &fakeStore{content: map[string][]byte{}} }

func (f *fakeStore) with(path, data string) *fakeStore {
	f.content[path] = []byte(data)
	return f
}

func (f *fakeStore) GetConfigContent(_ context.Context, _ model.SnapshotID, path string) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	data, ok := f.content[path]
	if !ok {
		return nil, fmt.Errorf("no stored content for %q", path)
	}
	return append([]byte(nil), data...), nil
}

// fakeSnapshotter stands in for the pre-revert snapshot.
//
// It records how many things had already changed on the machine when it
// was called, which is what lets the rail-3 test assert ordering rather
// than merely asserting that both the snapshot and the changes happened.
type fakeSnapshotter struct {
	id     model.SnapshotID
	facets map[model.FacetKind]model.Facet
	err    error

	called        int
	takenAfterOps int
	host          *fakeHost
}

func (f *fakeSnapshotter) Take(context.Context) (model.SnapshotID, map[model.FacetKind]model.Facet, error) {
	f.called++
	if f.host != nil {
		f.takenAfterOps = len(f.host.ops)
	}
	if f.err != nil {
		return "", nil, f.err
	}
	return f.id, f.facets, nil
}

// testOptions builds Options wired to a fake machine, a fake store, and
// a snapshotter that records rather than collects.
func testOptions(h *fakeHost, changes []model.Change, sel ...int) (Options, *fakeSnapshotter, *fakeStore) {
	snap := &fakeSnapshotter{
		id:     "0000000000000000000000000000000000000001",
		facets: map[model.FacetKind]model.Facet{},
		host:   h,
	}
	st := newFakeStore()
	return Options{
		Config:      config.Default(),
		From:        "from-snapshot",
		To:          "to-snapshot",
		Changes:     changes,
		Select:      sel,
		Host:        h,
		Store:       st,
		Snapshotter: snap,
		PendingDir:  "/var/lib/rewind/pending",
		StagingDir:  "/var/lib/rewind/tmp",
		Now:         func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
	}, snap, st
}

// liveFacet builds a facet the drift check will read, holding items as
// the machine currently has them.
func liveFacet(kind model.FacetKind, items ...model.Item) model.Facet {
	return model.Facet{Kind: kind, Status: model.FacetOK, Items: items}
}

func item(key string, a model.Attrs) model.Item {
	return model.Item{Key: model.ItemKey(key), Attrs: a}
}

// noDrift fills the snapshotter's facets so that every selected change
// looks untouched, which is the ordinary case most rail tests want.
func noDrift(snap *fakeSnapshotter, changes ...model.Change) {
	byFacet := map[model.FacetKind][]model.Item{}
	for _, c := range changes {
		if c.After == nil {
			continue
		}
		byFacet[c.Facet] = append(byFacet[c.Facet], item(string(c.Subject), c.After))
	}
	for kind, items := range byFacet {
		snap.facets[kind] = liveFacet(kind, items...)
	}
}

// sha256Hex is what the configs collector records as a file's digest,
// so a test can point a change's recorded state at what the fake
// machine actually holds.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// authorizedKeyFingerprintForTest reaches the collector's fingerprint
// function through the same exported entry point the executor uses, so
// a fixture cannot be built against a second implementation.
func authorizedKeyFingerprintForTest(line string) (string, bool) {
	return collect.AuthorizedKeyFingerprint(line)
}
