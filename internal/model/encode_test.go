package model

import (
	"strings"
	"testing"
	"time"
)

func TestEncodeFacetItems_SortedKeysAtEveryLevel(t *testing.T) {
	items := []Item{
		{Key: "b", Attrs: Attrs{"z": "1", "a": "2"}},
		{Key: "a", Attrs: Attrs{"m": "1"}},
	}
	got, err := EncodeFacetItems(items)
	if err != nil {
		t.Fatalf("EncodeFacetItems: %v", err)
	}
	want := `[{"attrs":{"m":"1"},"key":"a"},{"attrs":{"a":"2","z":"1"},"key":"b"}]`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if strings.Contains(string(got), "\n") {
		t.Fatalf("encoded bytes must not contain a trailing newline: %q", got)
	}
}

func TestEncodeFacetItems_ItemOrderIndependence(t *testing.T) {
	forward := []Item{
		{Key: "a", Attrs: Attrs{"x": "1"}},
		{Key: "b", Attrs: Attrs{"x": "2"}},
		{Key: "c", Attrs: Attrs{"x": "3"}},
	}
	shuffled := []Item{forward[2], forward[0], forward[1]}

	got1, err := EncodeFacetItems(forward)
	if err != nil {
		t.Fatalf("EncodeFacetItems(forward): %v", err)
	}
	got2, err := EncodeFacetItems(shuffled)
	if err != nil {
		t.Fatalf("EncodeFacetItems(shuffled): %v", err)
	}
	if string(got1) != string(got2) {
		t.Fatalf("encoding depends on input order:\n%s\n%s", got1, got2)
	}
}

func TestDigestFacetItems_ExcludesMeta(t *testing.T) {
	base := Item{Key: "a", Attrs: Attrs{"x": "1"}}
	withMeta1 := base
	withMeta1.Meta = Meta{"pid": "111"}
	withMeta2 := base
	withMeta2.Meta = Meta{"pid": "222"}

	d1, err := DigestFacetItems([]Item{withMeta1})
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}
	d2, err := DigestFacetItems([]Item{withMeta2})
	if err != nil {
		t.Fatalf("DigestFacetItems: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("digest depends on Meta: %s != %s", d1, d2)
	}
	if len(d1) != 64 {
		t.Fatalf("digest length = %d, want 64", len(d1))
	}
}

func TestEncodeFacetItems_RejectsNilAttrs(t *testing.T) {
	_, err := EncodeFacetItems([]Item{{Key: "a"}})
	if err == nil {
		t.Fatalf("expected an error for nil Attrs, got nil")
	}
}

func TestFacetItemsRoundTrip(t *testing.T) {
	items := []Item{
		{Key: "a", Attrs: Attrs{"x": "1"}},
		{Key: "b", Attrs: Attrs{}},
	}
	encoded, err := EncodeFacetItems(items)
	if err != nil {
		t.Fatalf("EncodeFacetItems: %v", err)
	}
	decoded, err := DecodeFacetItems(encoded)
	if err != nil {
		t.Fatalf("DecodeFacetItems: %v", err)
	}
	if len(decoded) != len(items) {
		t.Fatalf("got %d items, want %d", len(decoded), len(items))
	}
	for i := range items {
		if decoded[i].Key != items[i].Key {
			t.Errorf("item %d: key = %q, want %q", i, decoded[i].Key, items[i].Key)
		}
		if len(decoded[i].Attrs) != len(items[i].Attrs) {
			t.Errorf("item %d: attrs = %v, want %v", i, decoded[i].Attrs, items[i].Attrs)
		}
	}
}

func TestManifestRoundTrip(t *testing.T) {
	m := Manifest{
		TakenAt:   time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC),
		Trigger:   TriggerManual,
		Label:     "test",
		SessionID: "sess1",
		Host: HostInfo{
			Hostname:  "box1",
			MachineID: "abc123",
			BootID:    "boot1",
			OSRelease: "Ubuntu 24.04",
			Kernel:    "6.8.0",
		},
		SchemaVer: SchemaVersion,
		Facets: map[FacetKind]ManifestFacet{
			FacetPackages: {Digest: strings64("a"), Status: FacetOK},
		},
	}
	encoded, err := EncodeManifest(m)
	if err != nil {
		t.Fatalf("EncodeManifest: %v", err)
	}
	if strings.Contains(string(encoded), "\n") {
		t.Fatalf("encoded manifest must not contain a trailing newline: %q", encoded)
	}
	decoded, err := DecodeManifest(encoded)
	if err != nil {
		t.Fatalf("DecodeManifest: %v", err)
	}
	if !decoded.TakenAt.Equal(m.TakenAt) {
		t.Errorf("TakenAt = %v, want %v", decoded.TakenAt, m.TakenAt)
	}
	if decoded.Trigger != m.Trigger || decoded.Label != m.Label || decoded.SessionID != m.SessionID {
		t.Errorf("decoded = %+v, want %+v", decoded, m)
	}
	if decoded.Host != m.Host {
		t.Errorf("Host = %+v, want %+v", decoded.Host, m.Host)
	}
	if decoded.Facets[FacetPackages] != m.Facets[FacetPackages] {
		t.Errorf("Facets[packages] = %+v, want %+v", decoded.Facets[FacetPackages], m.Facets[FacetPackages])
	}
}

func TestEncodeManifest_RejectsNonUTC(t *testing.T) {
	m := Manifest{TakenAt: time.Now()}
	if _, err := EncodeManifest(m); err == nil {
		t.Fatalf("expected an error for a non-UTC TakenAt, got nil")
	}
}

func strings64(seed string) string {
	s := strings.Repeat(seed, 64)
	return s[:64]
}
