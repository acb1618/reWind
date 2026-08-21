package collect

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// configsFixture builds a collector over an in-memory tree. Files
// present in byPath are regular files; anything in meta overrides the
// derived metadata, which is how symlinks, FIFOs, and oversized files
// are presented without touching real disk.
type configsFixture struct {
	files map[string]string
	dirs  map[string][]os.DirEntry
	meta  map[string]fileMeta
	cfg   config.Configs
}

func newConfigsCollector(t *testing.T, fx configsFixture) *ConfigsCollector {
	t.Helper()

	cfg := fx.cfg
	if cfg.MaxFileBytes == 0 {
		cfg.MaxFileBytes = config.DefaultMaxFileBytes
	}
	if cfg.MaxTotalBytes == 0 {
		cfg.MaxTotalBytes = config.DefaultMaxTotalBytes
	}
	if cfg.MaxDepth == 0 {
		cfg.MaxDepth = config.DefaultMaxDepth
	}
	if cfg.MaxFiles == 0 {
		cfg.MaxFiles = config.DefaultMaxFiles
	}

	c := NewConfigsCollector(cfg)
	if c.matcherErr != nil {
		t.Fatalf("NewConfigsCollector: %v", c.matcherErr)
	}

	byPath := make(map[string][]byte, len(fx.files))
	for p, body := range fx.files {
		byPath[p] = []byte(body)
	}
	c.readFile = fixtureReadFile(byPath)
	c.readDir = fixtureReadDir(fx.dirs)

	stats := make(map[string]fileMeta, len(fx.files)+len(fx.dirs))
	for p := range fx.dirs {
		stats[p] = fileMeta{Mode: os.ModeDir | 0o755, ModTime: fixedTime}
	}
	for p, body := range fx.files {
		stats[p] = fileMeta{Mode: 0o644, Size: int64(len(body)), ModTime: fixedTime}
	}
	for p, m := range fx.meta {
		stats[p] = m
	}
	c.stat = fixtureStat(stats)
	return c
}

var fixedTime = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func dirEntries(names ...string) []os.DirEntry {
	out := make([]os.DirEntry, 0, len(names))
	for _, n := range names {
		out = append(out, fixtureDirEntry{name: n})
	}
	return out
}

// nginxTree is the fixture most tests run against: a realistic slice
// of a watched set, carrying planted secrets in several shapes.
func nginxTree() configsFixture {
	return configsFixture{
		dirs: map[string][]os.DirEntry{
			"/etc/nginx":                 dirEntries("nginx.conf", "sites-available"),
			"/etc/nginx/sites-available": dirEntries("default"),
			"/etc/ssh":                   dirEntries("sshd_config"),
			"/etc/apt":                   dirEntries("sources.list"),
			"/etc/apt/sources.list.d":    {},
			"/etc/systemd/system":        dirEntries("app.service"),
			"/etc/docker":                dirEntries("daemon.json"),
		},
		files: map[string]string{
			"/etc/nginx/nginx.conf": "worker_processes auto;\nevents { worker_connections 1024; }\n",
			"/etc/nginx/sites-available/default": "server {\n  listen 80;\n  server_name app.example.com;\n" +
				"  proxy_set_header Authorization \"Bearer plantedbearertokenvalue\";\n}\n",
			"/etc/ssh/sshd_config":            "PermitRootLogin no\nPasswordAuthentication yes\nHostKey /etc/ssh/ssh_host_ed25519_key\n",
			"/etc/apt/sources.list":           "deb https://deb.debian.org/debian bookworm main\n",
			"/etc/systemd/system/app.service": "[Service]\nExecStart=/usr/bin/app\nEnvironment=API_KEY=plantedapikeyvalue\nRestart=always\n",
			"/etc/docker/daemon.json":         "{\n  \"log-driver\": \"json-file\"\n}\n",
			"/etc/hosts":                      "127.0.0.1 localhost\n",
			"/etc/fstab":                      "UUID=1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d / ext4 defaults 0 1\n",
			"/etc/resolv.conf":                "nameserver 1.1.1.1\n",
		},
	}
}

func collectFixture(t *testing.T, fx configsFixture) model.Facet {
	t.Helper()
	c := newConfigsCollector(t, fx)
	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect returned an error; a collector must degrade instead: %v", err)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}
	return f
}

func TestConfigsCollector_Collect(t *testing.T) {
	f := collectFixture(t, nginxTree())

	if f.Status != model.FacetOK {
		t.Fatalf("Status = %s (%s), want ok", f.Status, f.Err)
	}
	items := itemsByKey(f)

	nginx, ok := items["config:file:/etc/nginx/nginx.conf"]
	if !ok {
		t.Fatal("nginx.conf is missing from the facet")
	}
	if got := nginx.Attrs[model.AttrStorage]; got != model.StorageContent {
		t.Errorf("nginx.conf storage = %q, want %q", got, model.StorageContent)
	}
	if nginx.Attrs["mode"] != "0644" {
		t.Errorf("nginx.conf mode = %q, want 0644", nginx.Attrs["mode"])
	}
	if nginx.Attrs["type"] != "file" {
		t.Errorf("nginx.conf type = %q, want file", nginx.Attrs["type"])
	}
	if nginx.Attrs[model.AttrSHA256] == "" || nginx.Attrs[model.AttrStoredSHA256] == "" {
		t.Errorf("nginx.conf is missing a digest: %v", nginx.Attrs)
	}

	// mtime is volatile and must stay out of Attrs, or a bare touch
	// would invent a change and break dedup.
	if _, present := nginx.Attrs["mtime"]; present {
		t.Error("mtime must not be in Attrs (volatile)")
	}
	if nginx.Meta["mtime"] == "" {
		t.Error("mtime must be recorded in Meta")
	}

	for _, want := range []string{
		"config:file:/etc/hosts",
		"config:file:/etc/fstab",
		"config:file:/etc/resolv.conf",
		"config:file:/etc/ssh/sshd_config",
		"config:file:/etc/apt/sources.list",
		"config:file:/etc/docker/daemon.json",
		"config:file:/etc/nginx/sites-available/default",
		"config:file:/etc/systemd/system/app.service",
	} {
		if _, ok := items[model.ItemKey(want)]; !ok {
			t.Errorf("missing item %s", want)
		}
	}

	// Secret key names are reported; their values are not.
	if _, ok := items["config:secret:/etc/systemd/system/app.service:API_KEY"]; !ok {
		t.Error("expected an API_KEY secret item for the unit file")
	}
}

func TestConfigsCollector_Deterministic(t *testing.T) {
	c := newConfigsCollector(t, nginxTree())
	f1, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	f2, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f1.Digest != f2.Digest {
		t.Fatalf("two consecutive collections differ: %s vs %s", f1.Digest, f2.Digest)
	}
	if len(f1.Contents) != len(f2.Contents) {
		t.Fatalf("content count differs between runs: %d vs %d", len(f1.Contents), len(f2.Contents))
	}
}

func TestConfigsCollector_NonRegularFilesAreRecordedNeverOpened(t *testing.T) {
	fx := nginxTree()
	fx.dirs["/etc/nginx"] = dirEntries("nginx.conf", "sites-available", "escape.conf", "pipe.conf", "dev.conf")
	fx.meta = map[string]fileMeta{
		"/etc/nginx/escape.conf": {Mode: os.ModeSymlink | 0o777, LinkTarget: "/root/.ssh/id_rsa", ModTime: fixedTime},
		"/etc/nginx/pipe.conf":   {Mode: os.ModeNamedPipe | 0o644, ModTime: fixedTime},
		"/etc/nginx/dev.conf":    {Mode: os.ModeDevice | 0o644, ModTime: fixedTime},
	}
	// Deliberately absent from fx.files: fixtureReadFile fails the
	// lookup, so any attempt to open one of these shows up as an
	// unreadable item rather than passing silently.

	f := collectFixture(t, fx)
	items := itemsByKey(f)

	tests := []struct {
		key      string
		wantType string
	}{
		{"config:file:/etc/nginx/escape.conf", "symlink"},
		{"config:file:/etc/nginx/pipe.conf", "fifo"},
		{"config:file:/etc/nginx/dev.conf", "device"},
	}
	for _, tt := range tests {
		it, ok := items[model.ItemKey(tt.key)]
		if !ok {
			t.Errorf("missing item %s", tt.key)
			continue
		}
		if it.Attrs["type"] != tt.wantType {
			t.Errorf("%s type = %q, want %q", tt.key, it.Attrs["type"], tt.wantType)
		}
		if it.Attrs[model.AttrStorage] != model.StorageNone {
			t.Errorf("%s storage = %q, want %q", tt.key, it.Attrs[model.AttrStorage], model.StorageNone)
		}
		if it.Attrs[model.AttrSHA256] != "" {
			t.Errorf("%s was opened: it carries a content digest", tt.key)
		}
	}

	// The symlink's target is recorded as evidence — and never
	// followed out of the allowlist.
	if got := items["config:file:/etc/nginx/escape.conf"].Attrs["target"]; got != "/root/.ssh/id_rsa" {
		t.Errorf("symlink target = %q, want /root/.ssh/id_rsa", got)
	}
	for _, c := range f.Contents {
		if strings.Contains(c.Path, "escape.conf") || strings.Contains(c.Path, "pipe.conf") {
			t.Errorf("content was stored for a non-regular file: %s", c.Path)
		}
	}
}

func TestConfigsCollector_OversizeIsMetadataOnly(t *testing.T) {
	fx := nginxTree()
	fx.dirs["/etc/nginx"] = dirEntries("nginx.conf", "sites-available", "huge.conf")
	fx.files["/etc/nginx/huge.conf"] = "x"
	fx.meta = map[string]fileMeta{
		"/etc/nginx/huge.conf": {Mode: 0o644, Size: 4 << 20, ModTime: fixedTime},
	}

	f := collectFixture(t, fx)
	it := itemsByKey(f)["config:file:/etc/nginx/huge.conf"]

	if it.Attrs[model.AttrStorage] != model.StorageMetadata {
		t.Errorf("storage = %q, want %q", it.Attrs[model.AttrStorage], model.StorageMetadata)
	}
	if it.Attrs["reason"] != string(redact.ReasonOversize) {
		t.Errorf("reason = %q, want %q", it.Attrs["reason"], redact.ReasonOversize)
	}
}

func TestConfigsCollector_UnreadableFileDegradesButKeepsTheItem(t *testing.T) {
	fx := nginxTree()
	fx.dirs["/etc/nginx"] = dirEntries("nginx.conf", "sites-available", "locked.conf")
	fx.meta = map[string]fileMeta{
		"/etc/nginx/locked.conf": {Mode: 0o000, Size: 10, ModTime: fixedTime},
	}

	c := newConfigsCollector(t, fx)
	c.readFile = func(p string) ([]byte, error) {
		if p == "/etc/nginx/locked.conf" {
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}
		return []byte(fx.files[p]), nil
	}

	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetDegraded {
		t.Fatalf("Status = %s, want degraded: a file that was readable yesterday and is not today is signal", f.Status)
	}

	it := itemsByKey(f)["config:file:/etc/nginx/locked.conf"]
	if it.Attrs[model.AttrStorage] != model.StorageMetadata {
		t.Errorf("storage = %q, want %q", it.Attrs[model.AttrStorage], model.StorageMetadata)
	}
	if it.Attrs["reason"] != string(redact.ReasonUnreadable) {
		t.Errorf("reason = %q, want %q", it.Attrs["reason"], redact.ReasonUnreadable)
	}
	// The rest of the walk still produced its data.
	if _, ok := itemsByKey(f)["config:file:/etc/hosts"]; !ok {
		t.Error("one unreadable file discarded the rest of the facet")
	}
}

func TestConfigsCollector_DenyGlobsWinOverEverything(t *testing.T) {
	fx := nginxTree()
	fx.dirs["/etc/nginx"] = dirEntries("nginx.conf", "sites-available", "ssl")
	fx.dirs["/etc/nginx/ssl"] = dirEntries("private.conf")
	fx.files["/etc/nginx/ssl/private.conf"] = "ssl_certificate /etc/ssl/x.crt;\n"
	// A user watch entry cannot re-admit a denied path.
	fx.cfg.Watch = []string{"/etc/nginx/ssl/**"}
	fx.cfg.Deny = []string{"/etc/nginx/ssl/**", "/etc/hosts"}

	f := collectFixture(t, fx)
	items := itemsByKey(f)

	for _, denied := range []string{
		"config:file:/etc/nginx/ssl/private.conf",
		"config:file:/etc/hosts",
	} {
		if _, ok := items[model.ItemKey(denied)]; ok {
			t.Errorf("%s was collected despite a deny glob", denied)
		}
	}
	if _, ok := items["config:file:/etc/nginx/nginx.conf"]; !ok {
		t.Error("the deny glob removed more than it should have")
	}
}

func TestConfigsCollector_UserWatchPathsAreAdded(t *testing.T) {
	fx := nginxTree()
	fx.dirs["/opt/myapp/conf"] = dirEntries("app.conf")
	fx.files["/opt/myapp/conf/app.conf"] = "listen = 8080\nworkers = 4\n"
	fx.cfg.Watch = []string{"/opt/myapp/conf/**"}

	f := collectFixture(t, fx)
	if _, ok := itemsByKey(f)["config:file:/opt/myapp/conf/app.conf"]; !ok {
		t.Fatal("a user-configured watch path was not collected")
	}
}

func TestConfigsCollector_AppRootsFindComposeFiles(t *testing.T) {
	fx := nginxTree()
	fx.dirs["/srv"] = dirEntries("app", "node_modules")
	fx.dirs["/srv/app"] = dirEntries("docker-compose.yml")
	fx.dirs["/srv/node_modules"] = dirEntries("docker-compose.yml")
	fx.files["/srv/app/docker-compose.yml"] = "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: plantedcomposepassword\n"
	fx.files["/srv/node_modules/docker-compose.yml"] = "services: {}\n"
	fx.cfg.AppRoots = []string{"/srv"}

	f := collectFixture(t, fx)
	items := itemsByKey(f)

	if _, ok := items["config:file:/srv/app/docker-compose.yml"]; !ok {
		t.Fatal("the compose file under the app root was not collected")
	}
	if _, ok := items["config:file:/srv/node_modules/docker-compose.yml"]; ok {
		t.Error("node_modules was walked; the skip list is not being applied")
	}
	if _, ok := items["config:secret:/srv/app/docker-compose.yml:POSTGRES_PASSWORD"]; !ok {
		t.Error("expected a POSTGRES_PASSWORD secret item for the compose file")
	}
	for _, c := range f.Contents {
		if strings.Contains(string(c.Data), "plantedcomposepassword") {
			t.Fatal("the compose password was stored in content")
		}
	}
}

func TestConfigsCollector_NoAppRootsMeansNoComposeFiles(t *testing.T) {
	fx := nginxTree()
	fx.dirs["/srv/app"] = dirEntries("docker-compose.yml")
	fx.files["/srv/app/docker-compose.yml"] = "services: {}\n"
	// cfg.AppRoots is deliberately empty.

	f := collectFixture(t, fx)
	if _, ok := itemsByKey(f)["config:file:/srv/app/docker-compose.yml"]; ok {
		t.Fatal("compose files were collected without a configured app root")
	}
}

func TestConfigsCollector_ContentBudgetDemotesRatherThanDiscards(t *testing.T) {
	fx := nginxTree()
	fx.cfg.MaxTotalBytes = 60 // room for a file or two, not the tree

	f := collectFixture(t, fx)
	if f.Status != model.FacetDegraded {
		t.Fatalf("Status = %s, want degraded", f.Status)
	}
	if !strings.Contains(f.Err, "content budget") {
		t.Errorf("Err = %q, want it to mention the content budget", f.Err)
	}

	var content, metadata int
	for _, it := range f.Items {
		switch it.Attrs[model.AttrStorage] {
		case model.StorageContent:
			content++
		case model.StorageMetadata:
			metadata++
		}
	}
	if metadata == 0 {
		t.Error("no file was demoted despite an exhausted budget")
	}
	if len(f.Items) == 0 {
		t.Error("an exhausted budget discarded the whole facet instead of demoting the remainder")
	}

	var total int64
	for _, c := range f.Contents {
		total += int64(len(c.Data))
	}
	if total > fx.cfg.MaxTotalBytes {
		t.Errorf("stored %d content bytes, over the %d budget", total, fx.cfg.MaxTotalBytes)
	}
}

func TestConfigsCollector_FileCeilingStopsTheWalk(t *testing.T) {
	fx := nginxTree()
	fx.cfg.MaxFiles = 3

	f := collectFixture(t, fx)
	if f.Status != model.FacetDegraded {
		t.Fatalf("Status = %s, want degraded", f.Status)
	}

	var files int
	for _, it := range f.Items {
		if strings.HasPrefix(string(it.Key), model.ConfigFileItemPrefix) {
			files++
		}
	}
	if files > fx.cfg.MaxFiles {
		t.Errorf("recorded %d files, over the %d ceiling", files, fx.cfg.MaxFiles)
	}
}

func TestConfigsCollector_CancelledContextReturnsPartialNotError(t *testing.T) {
	c := newConfigsCollector(t, nginxTree())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	f, err := c.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect returned %v; it must degrade rather than error, or Run discards everything walked", err)
	}
	if f.Status != model.FacetDegraded {
		t.Fatalf("Status = %s, want degraded", f.Status)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}
}

func TestConfigsCollector_MissingTreeIsNotAFailure(t *testing.T) {
	// A box that runs none of the watched software: every root is
	// absent. That is "nothing here", not a degradation.
	f := collectFixture(t, configsFixture{})
	if f.Status != model.FacetOK {
		t.Fatalf("Status = %s (%s), want ok", f.Status, f.Err)
	}
	if len(f.Items) != 0 {
		t.Fatalf("got %d items from an empty box, want 0", len(f.Items))
	}
}

func TestConfigsCollector_HostileFilenamesAreSkipped(t *testing.T) {
	fx := nginxTree()
	fx.dirs["/etc/nginx"] = []os.DirEntry{
		fixtureDirEntry{name: "nginx.conf"},
		fixtureDirEntry{name: "sites-available"},
		fixtureDirEntry{name: "esc\x1b[2Kape.conf"},
		fixtureDirEntry{name: "bad\xffutf8.conf"},
		fixtureDirEntry{name: ".."},
	}
	fx.files["/etc/nginx/esc\x1b[2Kape.conf"] = "listen 80;\n"
	fx.files["/etc/nginx/bad\xffutf8.conf"] = "listen 80;\n"

	f := collectFixture(t, fx)
	for _, it := range f.Items {
		for _, r := range string(it.Key) {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("an ItemKey carries a control character: %q", it.Key)
			}
		}
	}
	// The rest of the directory was still collected.
	if _, ok := itemsByKey(f)["config:file:/etc/nginx/nginx.conf"]; !ok {
		t.Error("a hostile filename derailed the whole directory")
	}
}

func TestConfigsCollector_BadWatchPatternDegradesOneFacet(t *testing.T) {
	c := NewConfigsCollector(config.Configs{
		Watch:         []string{"/etc/ngin**x"},
		MaxFileBytes:  1024,
		MaxTotalBytes: 1024,
		MaxDepth:      4,
		MaxFiles:      10,
	})
	f, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if f.Status != model.FacetDegraded {
		t.Fatalf("Status = %s, want degraded", f.Status)
	}
	if err := model.ValidateFacet(f); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}
}

func TestConfigsCollector_NeverStoresSecretValues(t *testing.T) {
	planted := []string{
		"plantedbearertokenvalue",
		"plantedapikeyvalue",
	}
	fx := nginxTree()
	fx.dirs["/etc/nginx"] = dirEntries("nginx.conf", "sites-available", "app.env")
	fx.files["/etc/nginx/app.env"] = "DB_PASSWORD=plantedenvpassword\n"
	planted = append(planted, "plantedenvpassword")

	f := collectFixture(t, fx)

	encoded, err := model.EncodeFacetItems(f.Items)
	if err != nil {
		t.Fatalf("EncodeFacetItems: %v", err)
	}
	haystacks := []string{string(encoded), f.Err}
	for _, c := range f.Contents {
		haystacks = append(haystacks, c.Path, string(c.Data))
	}
	for _, it := range f.Items {
		haystacks = append(haystacks, string(it.Key))
		for _, v := range it.Meta {
			haystacks = append(haystacks, v)
		}
	}

	for _, secret := range planted {
		for _, hay := range haystacks {
			if strings.Contains(hay, secret) {
				t.Fatalf("planted secret %q leaked into the collected facet", secret)
			}
		}
	}

	// A .env file is metadata only, but still reports its key names.
	env := itemsByKey(f)["config:file:/etc/nginx/app.env"]
	if env.Attrs[model.AttrStorage] != model.StorageMetadata {
		t.Errorf("app.env storage = %q, want %q", env.Attrs[model.AttrStorage], model.StorageMetadata)
	}
	if _, ok := itemsByKey(f)["config:secret:/etc/nginx/app.env:DB_PASSWORD"]; !ok {
		t.Error("a metadata-only file must still report its key names")
	}
}

func TestReadFailureDisposition(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		wantStorage string
		wantReason  redact.Reason
	}{
		{"too large", ErrFileTooLarge, model.StorageMetadata, redact.ReasonOversize},
		{"not regular", ErrNotRegularFile, model.StorageNone, redact.ReasonNotRegular},
		{"permission denied", fs.ErrPermission, model.StorageMetadata, redact.ReasonUnreadable},
		{"wrapped too large", errors.New("open x: " + ErrFileTooLarge.Error()), model.StorageMetadata, redact.ReasonUnreadable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			storage, reason := readFailureDisposition(tt.err)
			if storage != tt.wantStorage || reason != string(tt.wantReason) {
				t.Fatalf("readFailureDisposition = (%q, %q), want (%q, %q)", storage, reason, tt.wantStorage, tt.wantReason)
			}
		})
	}
}
