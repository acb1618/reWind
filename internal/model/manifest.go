package model

import "time"

// ManifestFacet is one facet's entry within a Manifest: just enough to
// know whether the facet changed (Digest) and how completely it was
// collected (Status). The item contents live in their own blob.
type ManifestFacet struct {
	Digest string
	Status FacetStatus
}

// Manifest is the canonical payload written to manifest.json at the
// root of every snapshot commit's tree. It mirrors Snapshot but
// deliberately omits ID and Parent: those are the git commit's own
// identity, not duplicated inside the tree it points to.
type Manifest struct {
	TakenAt   time.Time
	Trigger   Trigger
	Label     string
	SessionID SessionID
	Host      HostInfo
	SchemaVer int
	Facets    map[FacetKind]ManifestFacet
}
