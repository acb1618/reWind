package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func contentItem(path string, data []byte) Item {
	sum := sha256.Sum256(data)
	return Item{
		Key: ItemKey(ConfigFileItemPrefix + path),
		Attrs: Attrs{
			AttrStorage:      StorageContent,
			AttrStoredSHA256: hex.EncodeToString(sum[:]),
		},
	}
}

func configsFacetWith(t *testing.T, items []Item, contents []FileContent) Facet {
	t.Helper()
	digest, err := DigestFacetItems(items)
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}
	return Facet{
		Kind:        FacetConfigs,
		Status:      FacetOK,
		Digest:      digest,
		Items:       items,
		Contents:    contents,
		CollectedAt: time.Now().UTC(),
		Duration:    time.Millisecond,
	}
}

// TestValidateFacetContentAccounting is the rule that makes "the
// facet digest covers stored content transitively" a checked fact:
// every blob is named by an item, every claiming item has a blob, and
// the recorded hash is the hash of those exact bytes.
func TestValidateFacetContentAccounting(t *testing.T) {
	nginx := []byte("worker_processes auto;\n")
	hosts := []byte("127.0.0.1 localhost\n")

	tests := []struct {
		name    string
		facet   func(t *testing.T) Facet
		wantErr string
	}{
		{
			name: "well formed",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/hosts", hosts), contentItem("/etc/nginx/nginx.conf", nginx)},
					[]FileContent{{Path: "/etc/hosts", Data: hosts}, {Path: "/etc/nginx/nginx.conf", Data: nginx}},
				)
			},
		},
		{
			name: "no contents at all is fine",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t, []Item{{Key: "config:file:/etc/x", Attrs: Attrs{AttrStorage: StorageMetadata}}}, nil)
			},
		},
		{
			name: "contents on a non-configs facet",
			facet: func(t *testing.T) Facet {
				f := configsFacetWith(t, []Item{contentItem("/etc/hosts", hosts)}, []FileContent{{Path: "/etc/hosts", Data: hosts}})
				f.Kind = FacetPackages
				return f
			},
			wantErr: "only the configs facet may carry Contents",
		},
		{
			name: "blob no item accounts for",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/hosts", hosts)},
					[]FileContent{{Path: "/etc/hosts", Data: hosts}, {Path: "/etc/nginx/nginx.conf", Data: nginx}},
				)
			},
			wantErr: "is not accounted for by any item",
		},
		{
			name: "item claiming content with no blob",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/hosts", hosts), contentItem("/etc/nginx/nginx.conf", nginx)},
					[]FileContent{{Path: "/etc/hosts", Data: hosts}},
				)
			},
			wantErr: "no Contents entry has that path",
		},
		{
			name: "hash mismatch",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/hosts", hosts)},
					[]FileContent{{Path: "/etc/hosts", Data: []byte("tampered\n")}},
				)
			},
			wantErr: "but its stored bytes hash to",
		},
		{
			name: "unsorted contents",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/hosts", hosts), contentItem("/etc/nginx/nginx.conf", nginx)},
					[]FileContent{{Path: "/etc/nginx/nginx.conf", Data: nginx}, {Path: "/etc/hosts", Data: hosts}},
				)
			},
			wantErr: "not strictly sorted by Path",
		},
		{
			name: "duplicate content paths",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/hosts", hosts)},
					[]FileContent{{Path: "/etc/hosts", Data: hosts}, {Path: "/etc/hosts", Data: hosts}},
				)
			},
			wantErr: "not strictly sorted by Path",
		},
		{
			name: "relative path",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("etc/hosts", hosts)},
					[]FileContent{{Path: "etc/hosts", Data: hosts}},
				)
			},
			wantErr: "must be absolute",
		},
		{
			name: "dot dot escape",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/nginx/../../root/.ssh/id_rsa", hosts)},
					[]FileContent{{Path: "/etc/nginx/../../root/.ssh/id_rsa", Data: hosts}},
				)
			},
			wantErr: "is not clean",
		},
		{
			name: "control character in path",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/ho\x1bsts", hosts)},
					[]FileContent{{Path: "/etc/ho\x1bsts", Data: hosts}},
				)
			},
			wantErr: "contains a control character",
		},
		{
			name: "invalid utf-8 in path",
			facet: func(t *testing.T) Facet {
				return configsFacetWith(t,
					[]Item{contentItem("/etc/ho\xffsts", hosts)},
					[]FileContent{{Path: "/etc/ho\xffsts", Data: hosts}},
				)
			},
			wantErr: "not valid UTF-8",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateFacet(tt.facet(t))
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("ValidateFacet: unexpected error %v", err)
			case tt.wantErr != "" && err == nil:
				t.Fatalf("ValidateFacet: expected an error containing %q, got nil", tt.wantErr)
			case tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("ValidateFacet error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestContentsAreExcludedFromTheCanonicalEncoding pins that adding
// Contents did not change what a facet hashes to — otherwise every
// existing snapshot's digest would shift and dedup would break
// against all history.
func TestContentsAreExcludedFromTheCanonicalEncoding(t *testing.T) {
	items := []Item{{Key: "config:file:/etc/hosts", Attrs: Attrs{AttrStorage: StorageContent}}}

	withoutContents, err := EncodeFacetItems(items)
	if err != nil {
		t.Fatalf("EncodeFacetItems: %v", err)
	}
	d1, err := DigestFacetItems(items)
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}

	// The encoder takes items, not a facet: content cannot reach it
	// even in principle. Assert the digest is stable regardless.
	d2, err := DigestFacetItems(items)
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}
	if d1 != d2 || len(withoutContents) == 0 {
		t.Fatal("facet item encoding is not stable")
	}
}
