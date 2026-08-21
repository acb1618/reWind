package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"

	"github.com/rewind-project/rewind/internal/model"
)

// configsFacet builds a configs facet carrying content for each path,
// wiring up the item/content accounting ValidateFacet enforces.
func configsFacet(t *testing.T, byPath map[string]string) model.Facet {
	t.Helper()

	paths := make([]string, 0, len(byPath))
	for p := range byPath {
		paths = append(paths, p)
	}
	sortStringsForTest(paths)

	items := make([]model.Item, 0, len(paths))
	contents := make([]model.FileContent, 0, len(paths))
	for _, p := range paths {
		data := []byte(byPath[p])
		sum := sha256.Sum256(data)
		items = append(items, model.Item{
			Key: model.ItemKey(model.ConfigFileItemPrefix + p),
			Attrs: model.Attrs{
				model.AttrStorage:      model.StorageContent,
				model.AttrStoredSHA256: hex.EncodeToString(sum[:]),
				model.AttrSHA256:       hex.EncodeToString(sum[:]),
			},
		})
		contents = append(contents, model.FileContent{Path: p, Data: data})
	}

	f := mustFacet(t, model.FacetConfigs, items)
	f.Contents = contents
	return f
}

func sortStringsForTest(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func TestPutStoresConfigContentAtMirroredPaths(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	files := map[string]string{
		"/etc/nginx/nginx.conf":                  "worker_processes auto;\n",
		"/etc/nginx/sites-available/default":     "server { listen 80; }\n",
		"/etc/ssh/sshd_config":                   "PermitRootLogin no\n",
		"/etc/hosts":                             "127.0.0.1 localhost\n",
		"/etc/systemd/system/deep/nested/x.conf": "[Unit]\n",
	}
	snap := testSnapshot(t, time.Now().UTC(), "", map[model.FacetKind]model.Facet{
		model.FacetConfigs: configsFacet(t, files),
	})

	id, err := s.Put(ctx, snap)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	for path, want := range files {
		got, err := s.GetConfigContent(ctx, id, path)
		if err != nil {
			t.Fatalf("GetConfigContent(%q): %v", path, err)
		}
		if string(got) != want {
			t.Errorf("GetConfigContent(%q) = %q, want %q", path, got, want)
		}
	}

	// The content must be reachable through plain git at its real
	// path, which is the disaster-recovery property the mirrored
	// layout exists for.
	commit, err := s.repo.CommitObject(plumbing.NewHash(string(id)))
	if err != nil {
		t.Fatalf("CommitObject: %v", err)
	}
	tree, err := commit.Tree()
	if err != nil {
		t.Fatalf("Tree: %v", err)
	}
	if _, err := tree.File("configs/etc/nginx/sites-available/default"); err != nil {
		t.Fatalf("expected configs/etc/nginx/sites-available/default in the tree: %v", err)
	}
}

func TestListConfigContents(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	snap := testSnapshot(t, time.Now().UTC(), "", map[model.FacetKind]model.Facet{
		model.FacetConfigs: configsFacet(t, map[string]string{
			"/etc/nginx/nginx.conf": "a\n",
			"/etc/hosts":            "b\n",
			"/etc/fstab":            "c\n",
		}),
	})
	id, err := s.Put(ctx, snap)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	got, err := s.ListConfigContents(ctx, id)
	if err != nil {
		t.Fatalf("ListConfigContents: %v", err)
	}
	want := []string{"/etc/fstab", "/etc/hosts", "/etc/nginx/nginx.conf"}
	if len(got) != len(want) {
		t.Fatalf("ListConfigContents = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ListConfigContents = %v, want %v", got, want)
		}
	}
}

func TestGetConfigContentNotFoundForMetadataOnlyFile(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	// A file recorded as metadata only carries no content, and asking
	// for it must be a clean ErrNotFound rather than a corruption
	// report — it is the normal case for every secret-bearing file.
	items := []model.Item{{
		Key: model.ItemKey(model.ConfigFileItemPrefix + "/etc/myapp/.env"),
		Attrs: model.Attrs{
			model.AttrStorage: model.StorageMetadata,
			"reason":          "secret_name",
		},
	}}
	snap := testSnapshot(t, time.Now().UTC(), "", map[model.FacetKind]model.Facet{
		model.FacetConfigs: mustFacet(t, model.FacetConfigs, items),
	})
	id, err := s.Put(ctx, snap)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	if _, err := s.GetConfigContent(ctx, id, "/etc/myapp/.env"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetConfigContent error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetConfigContent(ctx, id, "/etc/never/collected"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetConfigContent for an uncollected path = %v, want ErrNotFound", err)
	}
}

// TestUnchangedConfigContentIsDeduplicated is the property the
// mirrored-path layout is for: a second snapshot that changes one
// file must not rewrite the objects of the files that did not change.
func TestUnchangedConfigContentIsDeduplicated(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	v1 := map[string]string{
		"/etc/nginx/nginx.conf": "worker_processes auto;\n",
		"/etc/hosts":            "127.0.0.1 localhost\n",
	}
	v2 := map[string]string{
		"/etc/nginx/nginx.conf": "worker_processes 4;\n",
		"/etc/hosts":            "127.0.0.1 localhost\n",
	}

	id1, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", map[model.FacetKind]model.Facet{
		model.FacetConfigs: configsFacet(t, v1),
	}))
	if err != nil {
		t.Fatalf("Put v1: %v", err)
	}
	id2, err := s.Put(ctx, testSnapshot(t, time.Now().UTC().Add(time.Second), "", map[model.FacetKind]model.Facet{
		model.FacetConfigs: configsFacet(t, v2),
	}))
	if err != nil {
		t.Fatalf("Put v2: %v", err)
	}

	hostsV1, err := s.GetConfigContent(ctx, id1, "/etc/hosts")
	if err != nil {
		t.Fatalf("GetConfigContent v1: %v", err)
	}
	hostsV2, err := s.GetConfigContent(ctx, id2, "/etc/hosts")
	if err != nil {
		t.Fatalf("GetConfigContent v2: %v", err)
	}
	if string(hostsV1) != string(hostsV2) {
		t.Fatal("unchanged file differs between snapshots")
	}

	nginxV2, err := s.GetConfigContent(ctx, id2, "/etc/nginx/nginx.conf")
	if err != nil {
		t.Fatalf("GetConfigContent nginx v2: %v", err)
	}
	if string(nginxV2) != v2["/etc/nginx/nginx.conf"] {
		t.Fatalf("nginx.conf at v2 = %q, want %q", nginxV2, v2["/etc/nginx/nginx.conf"])
	}
}

// TestGetReturnsNoContents pins the documented contract: content is
// write-only through Put and read back one path at a time, so Get
// never buffers a whole config tree.
func TestGetReturnsNoContents(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	id, err := s.Put(ctx, testSnapshot(t, time.Now().UTC(), "", map[model.FacetKind]model.Facet{
		model.FacetConfigs: configsFacet(t, map[string]string{"/etc/hosts": "127.0.0.1 localhost\n"}),
	}))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	got, err := s.Get(ctx, id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if c := got.Facets[model.FacetConfigs].Contents; c != nil {
		t.Fatalf("Get returned %d Contents entries, want nil", len(c))
	}
}

func TestWriteNestedTree(t *testing.T) {
	s := openTestStore(t)

	blob, err := writeBlob(s.repo, []byte("x\n"))
	if err != nil {
		t.Fatalf("writeBlob: %v", err)
	}

	tests := []struct {
		name    string
		paths   []string
		wantErr bool
	}{
		{"empty", nil, false},
		{"single depth one", []string{"hosts"}, false},
		{"depth three", []string{"etc/nginx/nginx.conf"}, false},
		{"shared prefixes", []string{"etc/nginx/a.conf", "etc/nginx/b.conf", "etc/ssh/sshd_config"}, false},
		{"deep", []string{"a/b/c/d/e/f.conf"}, false},
		{"duplicate path", []string{"etc/hosts", "etc/hosts"}, true},
		{"dot dot segment", []string{"etc/../root/x"}, true},
		{"empty segment", []string{"etc//x"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := make([]nestedFile, 0, len(tt.paths))
			for _, p := range tt.paths {
				files = append(files, nestedFile{path: p, mode: 0o100644, hash: blob})
			}
			hash, err := writeNestedTree(s.repo, files)
			if (err != nil) != tt.wantErr {
				t.Fatalf("writeNestedTree error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if len(tt.paths) == 0 {
				if hash != plumbing.ZeroHash {
					t.Fatalf("empty input returned %s, want the zero hash", hash)
				}
				return
			}
			tree, err := s.repo.TreeObject(hash)
			if err != nil {
				t.Fatalf("TreeObject: %v", err)
			}
			for _, p := range tt.paths {
				if _, err := tree.File(p); err != nil {
					t.Errorf("File(%q): %v", p, err)
				}
			}
		})
	}
}

// TestWriteNestedTreeIsDeterministic guards dedup: the same content
// must produce the same tree hash no matter what order it arrives in.
func TestWriteNestedTreeIsDeterministic(t *testing.T) {
	s := openTestStore(t)
	blob, err := writeBlob(s.repo, []byte("x\n"))
	if err != nil {
		t.Fatalf("writeBlob: %v", err)
	}

	forward := []nestedFile{
		{path: "etc/hosts", mode: 0o100644, hash: blob},
		{path: "etc/nginx/a.conf", mode: 0o100644, hash: blob},
		{path: "etc/ssh/sshd_config", mode: 0o100644, hash: blob},
	}
	reversed := []nestedFile{forward[2], forward[1], forward[0]}

	h1, err := writeNestedTree(s.repo, forward)
	if err != nil {
		t.Fatalf("writeNestedTree forward: %v", err)
	}
	h2, err := writeNestedTree(s.repo, reversed)
	if err != nil {
		t.Fatalf("writeNestedTree reversed: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("tree hash depends on input order: %s vs %s", h1, h2)
	}
}
