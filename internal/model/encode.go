package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// EncodeFacetItems returns the canonical byte encoding of items: JSON
// with keys sorted lexicographically at every level, items sorted by
// ItemKey, LF line endings, no insignificant whitespace, and no
// trailing newline. This is the one function in the codebase permitted
// to serialize facet items for hashing or storage; Meta is never part
// of the input.
//
// encoding/json sorts map keys automatically but does not alphabetize
// Go struct fields, so the encoding is built from map[string]any
// rather than marshaling Item directly — that is what actually makes
// "sorted at every level" true.
func EncodeFacetItems(items []Item) ([]byte, error) {
	sorted := make([]Item, len(items))
	copy(sorted, items)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })

	rows := make([]map[string]any, 0, len(sorted))
	for _, it := range sorted {
		if it.Attrs == nil {
			return nil, fmt.Errorf("model: encode item %q: Attrs must not be nil", it.Key)
		}
		rows = append(rows, map[string]any{
			"key":   string(it.Key),
			"attrs": map[string]string(it.Attrs),
		})
	}

	return encodeCanonical(rows)
}

// DigestFacetItems returns the sha256 hex digest (lowercase, 64 chars)
// of EncodeFacetItems(items).
func DigestFacetItems(items []Item) (string, error) {
	b, err := EncodeFacetItems(items)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// facetItemRow mirrors the shape EncodeFacetItems produces, for decoding.
type facetItemRow struct {
	Key   string            `json:"key"`
	Attrs map[string]string `json:"attrs"`
}

// DecodeFacetItems is the inverse of EncodeFacetItems.
func DecodeFacetItems(data []byte) ([]Item, error) {
	var rows []facetItemRow
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("model: decode facet items: %w", err)
	}
	items := make([]Item, 0, len(rows))
	for _, r := range rows {
		attrs := r.Attrs
		if attrs == nil {
			attrs = Attrs{}
		}
		items = append(items, Item{Key: ItemKey(r.Key), Attrs: Attrs(attrs)})
	}
	return items, nil
}

// EncodeManifest returns the canonical byte encoding of a Manifest,
// under the same sorted-keys/LF/no-trailing-newline conventions as
// EncodeFacetItems.
func EncodeManifest(m Manifest) ([]byte, error) {
	if m.TakenAt.Location() != time.UTC {
		return nil, fmt.Errorf("model: encode manifest: TakenAt must be UTC")
	}

	facets := make(map[string]any, len(m.Facets))
	for kind, mf := range m.Facets {
		facets[string(kind)] = map[string]any{
			"digest": mf.Digest,
			"status": string(mf.Status),
		}
	}

	row := map[string]any{
		"taken_at":   m.TakenAt.Format(time.RFC3339),
		"trigger":    string(m.Trigger),
		"label":      m.Label,
		"session_id": string(m.SessionID),
		"host": map[string]any{
			"hostname":   m.Host.Hostname,
			"machine_id": m.Host.MachineID,
			"boot_id":    m.Host.BootID,
			"os_release": m.Host.OSRelease,
			"kernel":     m.Host.Kernel,
		},
		"schema_ver": m.SchemaVer,
		"facets":     facets,
	}

	return encodeCanonical(row)
}

// manifestRow mirrors the shape EncodeManifest produces, for decoding.
type manifestRow struct {
	TakenAt   string `json:"taken_at"`
	Trigger   string `json:"trigger"`
	Label     string `json:"label"`
	SessionID string `json:"session_id"`
	Host      struct {
		Hostname  string `json:"hostname"`
		MachineID string `json:"machine_id"`
		BootID    string `json:"boot_id"`
		OSRelease string `json:"os_release"`
		Kernel    string `json:"kernel"`
	} `json:"host"`
	SchemaVer int `json:"schema_ver"`
	Facets    map[string]struct {
		Digest string `json:"digest"`
		Status string `json:"status"`
	} `json:"facets"`
}

// DecodeManifest is the inverse of EncodeManifest.
func DecodeManifest(data []byte) (Manifest, error) {
	var row manifestRow
	if err := json.Unmarshal(data, &row); err != nil {
		return Manifest{}, fmt.Errorf("model: decode manifest: %w", err)
	}

	takenAt, err := time.Parse(time.RFC3339, row.TakenAt)
	if err != nil {
		return Manifest{}, fmt.Errorf("model: decode manifest: taken_at: %w", err)
	}

	facets := make(map[FacetKind]ManifestFacet, len(row.Facets))
	for kind, mf := range row.Facets {
		facets[FacetKind(kind)] = ManifestFacet{
			Digest: mf.Digest,
			Status: FacetStatus(mf.Status),
		}
	}

	return Manifest{
		TakenAt:   takenAt.UTC(),
		Trigger:   Trigger(row.Trigger),
		Label:     row.Label,
		SessionID: SessionID(row.SessionID),
		Host: HostInfo{
			Hostname:  row.Host.Hostname,
			MachineID: row.Host.MachineID,
			BootID:    row.Host.BootID,
			OSRelease: row.Host.OSRelease,
			Kernel:    row.Host.Kernel,
		},
		SchemaVer: row.SchemaVer,
		Facets:    facets,
	}, nil
}

// encodeCanonical marshals v as JSON with lexicographically sorted keys
// at every level (guaranteed by v being built from maps and slices of
// maps, never structs), no insignificant whitespace, no HTML escaping,
// and no trailing newline.
func encodeCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("model: canonical encode: %w", err)
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
