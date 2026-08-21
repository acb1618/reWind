package secretgate

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	_ "modernc.org/sqlite"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

// collected is one end-to-end run: a fixture tree, the facet
// collected from it, and the store it was written to.
type collected struct {
	root      string
	storePath string
	facet     model.Facet
	id        model.SnapshotID
}

// runCollection walks the fixture tree with the real collector and
// writes the result to a real store, then closes it so that every
// byte SQLite intended to write has actually landed.
func runCollection(t *testing.T) collected {
	t.Helper()

	root := buildFixtureTree(t)
	cfg := config.Default().Configs
	cfg.AppRoots = []string{filepath.Join(root, "compose")}

	c := collect.NewConfigsCollectorFor(cfg, []string{root, root + "/**"})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	facet, err := c.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if err := model.ValidateFacet(facet); err != nil {
		t.Fatalf("ValidateFacet: %v", err)
	}
	if len(facet.Items) == 0 {
		t.Fatal("the collector produced no items; this gate would prove nothing")
	}

	storePath := filepath.Join(t.TempDir(), "rewind")
	s, err := store.Init(storePath)
	if err != nil {
		t.Fatalf("store.Init: %v", err)
	}

	snap := model.Snapshot{
		TakenAt: time.Now().UTC().Truncate(time.Second),
		Trigger: model.TriggerManual,
		// The label becomes a git ref name, so it is one more place a
		// careless implementation could write attacker-influenced text.
		Label:     "gate-run",
		Host:      model.HostInfo{Hostname: "gate", MachineID: "m", BootID: "b"},
		SchemaVer: model.SchemaVersion,
		Facets:    map[model.FacetKind]model.Facet{model.FacetConfigs: facet},
	}
	id, err := s.Put(ctx, snap)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	return collected{root: root, storePath: storePath, facet: facet, id: id}
}

// TestSecretGate_NoPlantedSecretInStore is the gate.
//
// It checks every surface a byte could reach, because a leak into any
// one of them is a leak: the store rides along in every backup of the
// machine, which is the whole reason the never-store-values rule is
// structural rather than a matter of policy (ADR threat A4).
func TestSecretGate_NoPlantedSecretInStore(t *testing.T) {
	got := runCollection(t)

	surfaces := map[string][]byte{}
	add := func(name string, b []byte) {
		if len(b) > 0 {
			surfaces[name] = b
		}
	}

	// 1. The collector's own output, before the store ever sees it.
	//    Cheapest failure site and the clearest one to debug.
	add("collector items", encodeItems(t, got.facet))
	add("collector error", []byte(got.facet.Err))
	for _, c := range got.facet.Contents {
		add("collector content "+c.Path, c.Data)
		add("collector content path "+c.Path, []byte(c.Path))
	}

	// 2. Every git object, decompressed — not merely those reachable
	//    from the ref. An aborted Put leaves loose objects behind, and
	//    they ride along in the backup exactly like reachable ones.
	//    Loose objects are zlib-compressed, so scanning the store
	//    directory raw would find nothing and prove nothing; the scan
	//    has to go through go-git.
	for name, b := range gitObjectSurfaces(t, got.storePath) {
		add(name, b)
	}

	// 3. Every SQLite value, discovered generically. Enumerating
	//    columns by hand would mean a future migration could add a
	//    leaky column that this gate silently stops covering.
	add("sqlite", sqliteSurface(t, got.storePath))

	// 4. The raw bytes of every file under the store root, after
	//    Close. Freelist pages in index.db retain deleted rows, and an
	//    uncheckpointed WAL holds data no query returns.
	for name, b := range rawFileSurfaces(t, got.storePath) {
		add(name, b)
	}

	if len(surfaces) < 4 {
		t.Fatalf("only %d surfaces were gathered; the gate is not inspecting what it claims to", len(surfaces))
	}

	for _, secret := range plantedSecrets {
		for name, hay := range surfaces {
			if bytes.Contains(hay, []byte(secret)) {
				t.Errorf("planted secret %q leaked into %s", secret, name)
			}
			// Catch a leak that has been encoded rather than stored
			// verbatim.
			for encName, enc := range encodings(secret) {
				if bytes.Contains(hay, []byte(enc)) {
					t.Errorf("planted secret %q leaked into %s, %s-encoded", secret, name, encName)
				}
			}
		}
	}
}

// TestSecretGate_StillStoresNonSecrets is the negative control.
//
// Without it, this gate is satisfiable by storing nothing at all —
// and a security test that passes forever while protecting nothing is
// worse than no test, because it buys confidence it has not earned.
func TestSecretGate_StillStoresNonSecrets(t *testing.T) {
	got := runCollection(t)

	var all bytes.Buffer
	all.Write(encodeItems(t, got.facet))
	for _, c := range got.facet.Contents {
		all.Write(c.Data)
		all.WriteByte('\n')
	}

	for _, want := range mustSurvive {
		if !bytes.Contains(all.Bytes(), []byte(want)) {
			t.Errorf("%q is not in the store; redaction has started destroying ordinary configuration", want)
		}
	}

	if len(got.facet.Contents) < 5 {
		t.Errorf("only %d files were stored as content; the collector has stopped storing anything meaningful", len(got.facet.Contents))
	}
}

// TestSecretGate_HostileInputsAreHandled pins the threat-A5
// behaviours that only real syscalls can demonstrate.
func TestSecretGate_HostileInputsAreHandled(t *testing.T) {
	got := runCollection(t)

	byKey := map[model.ItemKey]model.Item{}
	for _, it := range got.facet.Items {
		byKey[it.Key] = it
	}

	find := func(rel string) (model.Item, bool) {
		it, ok := byKey[model.ItemKey(model.ConfigFileItemPrefix+filepath.Join(got.root, rel))]
		return it, ok
	}

	t.Run("symlink out of the allowlist is recorded not followed", func(t *testing.T) {
		it, ok := find("nginx/escape.conf")
		if !ok {
			t.Fatal("the symlink produced no item")
		}
		if it.Attrs["type"] != "symlink" {
			t.Errorf("type = %q, want symlink", it.Attrs["type"])
		}
		if it.Attrs[model.AttrStorage] != model.StorageNone {
			t.Errorf("storage = %q, want %q", it.Attrs[model.AttrStorage], model.StorageNone)
		}
		if it.Attrs["target"] == "" {
			t.Error("the link target was not recorded; it is evidence in its own right")
		}
	})

	t.Run("oversized file is metadata only", func(t *testing.T) {
		it, ok := find("blobs/huge.conf")
		if !ok {
			t.Fatal("the oversized file produced no item")
		}
		if it.Attrs[model.AttrStorage] != model.StorageMetadata {
			t.Errorf("storage = %q, want %q", it.Attrs[model.AttrStorage], model.StorageMetadata)
		}
	})

	t.Run("unreadable file still produces an item", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root: a 0000-mode file is readable, so there is nothing to test")
		}
		it, ok := find("locked/secret.conf")
		if !ok {
			t.Fatal("the unreadable file produced no item; a file that stopped being readable is signal")
		}
		if it.Attrs[model.AttrStorage] == model.StorageContent {
			t.Error("an unreadable file was recorded as stored content")
		}
	})

	t.Run("secret-named files are demoted whole", func(t *testing.T) {
		for _, rel := range []string{"myapp/.env", "myapp/id_rsa", "myapp/app.credentials", "myapp/secrets.yaml"} {
			it, ok := find(rel)
			if !ok {
				t.Errorf("%s produced no item", rel)
				continue
			}
			if it.Attrs[model.AttrStorage] != model.StorageMetadata {
				t.Errorf("%s storage = %q, want %q", rel, it.Attrs[model.AttrStorage], model.StorageMetadata)
			}
		}
	})

	t.Run("no ItemKey carries a control character", func(t *testing.T) {
		for _, it := range got.facet.Items {
			for _, r := range string(it.Key) {
				if r < 0x20 || r == 0x7f {
					t.Fatalf("ItemKey %q carries a control character", it.Key)
				}
			}
		}
	})
}

func encodeItems(t *testing.T, f model.Facet) []byte {
	t.Helper()
	b, err := model.EncodeFacetItems(f.Items)
	if err != nil {
		t.Fatalf("EncodeFacetItems: %v", err)
	}
	// Meta is excluded from the canonical encoding, so it has to be
	// swept separately or a leak there would go unnoticed.
	var extra bytes.Buffer
	extra.Write(b)
	for _, it := range f.Items {
		for k, v := range it.Meta {
			fmt.Fprintf(&extra, "\n%s=%s", k, v)
		}
	}
	return extra.Bytes()
}

// gitObjectSurfaces returns the decompressed content of every object
// in the repository, plus every ref and reflog file.
func gitObjectSurfaces(t *testing.T, storePath string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}

	repo, err := git.PlainOpen(filepath.Join(storePath, "store"))
	if err != nil {
		t.Fatalf("PlainOpen: %v", err)
	}

	iter, err := repo.Storer.IterEncodedObjects(plumbing.AnyObject)
	if err != nil {
		t.Fatalf("IterEncodedObjects: %v", err)
	}
	var n int
	err = iter.ForEach(func(obj plumbing.EncodedObject) error {
		r, err := obj.Reader()
		if err != nil {
			return err
		}
		defer func() { _ = r.Close() }()
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		n++
		// Tree objects carry entry names, so a filename that is
		// itself a secret is covered by scanning the raw object.
		out[fmt.Sprintf("git object %s (%s)", obj.Hash(), obj.Type())] = b
		return nil
	})
	if err != nil {
		t.Fatalf("iterate objects: %v", err)
	}
	if n == 0 {
		t.Fatal("no git objects were found; the gate is inspecting an empty store")
	}

	// Refs, packed-refs, and the reflog, which holds commit messages
	// even after a ref moves on.
	for _, rel := range []string{"packed-refs", "logs/refs/rewind/snapshots", "logs/HEAD"} {
		if b, err := os.ReadFile(filepath.Join(storePath, "store", rel)); err == nil {
			out["git "+rel] = b
		}
	}
	refs, err := repo.References()
	if err != nil {
		t.Fatalf("References: %v", err)
	}
	var refText bytes.Buffer
	_ = refs.ForEach(func(ref *plumbing.Reference) error {
		refText.WriteString(ref.String() + "\n")
		return nil
	})
	out["git refs"] = refText.Bytes()

	return out
}

// sqliteSurface returns every value in every table, discovered from
// sqlite_master rather than from a hardcoded column list.
func sqliteSurface(t *testing.T, storePath string) []byte {
	t.Helper()

	db, err := sql.Open("sqlite", filepath.Join(storePath, "index.db"))
	if err != nil {
		t.Fatalf("open index.db: %v", err)
	}
	defer func() { _ = db.Close() }()

	var out bytes.Buffer
	for _, table := range scanSchema(t, db, &out) {
		if strings.HasPrefix(table, "sqlite_") {
			continue
		}
		scanTable(t, db, table, &out)
	}
	return out.Bytes()
}

// scanSchema writes every object name and DDL statement into out and
// returns the table names to sweep. The schema is itself a surface: a
// column name could carry a secret.
func scanSchema(t *testing.T, db *sql.DB, out *bytes.Buffer) []string {
	t.Helper()

	rows, err := db.Query(`SELECT name, sql FROM sqlite_master`)
	if err != nil {
		t.Fatalf("read sqlite_master: %v", err)
	}
	defer func() { _ = rows.Close() }()

	var tables []string
	for rows.Next() {
		var name string
		var stmt sql.NullString
		if err := rows.Scan(&name, &stmt); err != nil {
			t.Fatalf("scan sqlite_master: %v", err)
		}
		out.WriteString(name + "\n" + stmt.String + "\n")
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("sqlite_master rows: %v", err)
	}
	return tables
}

// scanTable writes every value in one table into out. Columns are
// discovered rather than enumerated, so a future migration that adds
// a leaky column is swept with no edit to this test.
func scanTable(t *testing.T, db *sql.DB, table string, out *bytes.Buffer) {
	t.Helper()

	rows, err := db.Query(`SELECT * FROM "` + table + `"`) //nolint:gosec // G202: the name came from sqlite_master in this test's own temp database
	if err != nil {
		return // an index or a view, not a table
	}
	defer func() { _ = rows.Close() }()

	cols, err := rows.Columns()
	if err != nil {
		return
	}
	for rows.Next() {
		cells := make([]any, len(cols))
		for i := range cells {
			cells[i] = new(sql.RawBytes)
		}
		if err := rows.Scan(cells...); err != nil {
			return
		}
		for _, c := range cells {
			out.Write(*c.(*sql.RawBytes))
			out.WriteByte('\n')
		}
	}
	if err := rows.Err(); err != nil {
		t.Logf("iterating %s: %v", table, err)
	}
}

// rawFileSurfaces returns the raw bytes of every regular file under
// the store root. This is complementary to the object and SQL scans,
// not a replacement for either: it catches freelist pages and
// uncheckpointed WAL frames that no query returns, and it catches
// anything a future step writes into the store directory.
func rawFileSurfaces(t *testing.T, storePath string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}

	err := filepath.Walk(storePath, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || !info.Mode().IsRegular() {
			return nil //nolint:nilerr // an unreadable store file is reported by the read below
		}
		b, readErr := os.ReadFile(path) //nolint:gosec // G304: path comes from walking this test's own temp store
		if readErr != nil {
			return nil
		}
		rel, _ := filepath.Rel(storePath, path)
		out["raw "+rel] = b
		return nil
	})
	if err != nil {
		t.Fatalf("walk store: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("no files were found under the store root")
	}
	return out
}

// encodings returns the forms a secret could take if it were stored
// after transformation rather than verbatim.
func encodings(secret string) map[string]string {
	return map[string]string{
		"hex":    fmt.Sprintf("%x", secret),
		"base64": base64Of(secret),
	}
}

func base64Of(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var b strings.Builder
	data := []byte(s)
	for i := 0; i < len(data); i += 3 {
		var chunk [3]byte
		n := copy(chunk[:], data[i:])
		b.WriteByte(alphabet[chunk[0]>>2])
		b.WriteByte(alphabet[(chunk[0]&0x03)<<4|chunk[1]>>4])
		if n > 1 {
			b.WriteByte(alphabet[(chunk[1]&0x0f)<<2|chunk[2]>>6])
		}
		if n > 2 {
			b.WriteByte(alphabet[chunk[2]&0x3f])
		}
	}
	return b.String()
}
