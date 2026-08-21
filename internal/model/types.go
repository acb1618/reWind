package model

import "time"

// SchemaVersion is the current version of the canonical encoding and
// domain model shape. Bumping it is a compatibility break: it orphans
// dedup against all prior history and requires a superseding ADR.
const SchemaVersion = 1

// SnapshotID is the full git commit OID (hex) that the snapshot is
// stored as. There is no parallel id scheme; the UI abbreviates it to
// 12 characters and resolves by prefix like git.
type SnapshotID string

// SessionID identifies a derived or labelled session (a ULID).
type SessionID string

// FacetKind names one collector's slice of state.
type FacetKind string

// The complete set of facet kinds. A facet's Kind must be one of these.
const (
	FacetPackages FacetKind = "packages"
	FacetServices FacetKind = "services"
	FacetPorts    FacetKind = "ports"
	FacetFirewall FacetKind = "firewall"
	FacetCron     FacetKind = "cron"
	FacetIdentity FacetKind = "identity"
	FacetConfigs  FacetKind = "configs"
)

// Trigger names what caused a snapshot to be taken.
type Trigger string

// The complete set of triggers. A snapshot's Trigger must be one of these.
const (
	TriggerInterval  Trigger = "interval"
	TriggerAPT       Trigger = "apt"
	TriggerFSEvent   Trigger = "fsevent"
	TriggerManual    Trigger = "manual"
	TriggerWrapBegin Trigger = "wrap_begin"
	TriggerWrapEnd   Trigger = "wrap_end"
	TriggerPreRevert Trigger = "pre_revert"
	TriggerBoot      Trigger = "boot"
)

// FacetStatus reports how completely a facet was collected. This is the
// single most important field in the model for correctness: a degraded
// or unavailable facet must never produce deletion changes downstream.
type FacetStatus string

const (
	// FacetOK means the facet was collected completely.
	FacetOK FacetStatus = "ok"
	// FacetDegraded means collection was attempted but was incomplete
	// or failed. Whatever items were gathered are still reported.
	FacetDegraded FacetStatus = "degraded"
	// FacetUnavailable means the facet does not apply on this system
	// (Collector.Available() == false). This is not a fault.
	FacetUnavailable FacetStatus = "unavailable"
)

// ItemKey is a stable, collector-assigned identity for one observed
// thing. It must not change when the thing's state changes — only when
// it is a different thing. Examples: "port:tcp:0.0.0.0:6379",
// "pkg:nginx", "unit:sshd.service".
type ItemKey string

// Attrs is the compared state of an item. Values are strings, always.
// Two items with equal keys and equal Attrs are unchanged, by
// definition. Attrs must never be nil — an item with no attributes
// still carries an empty, non-nil map, so that "no attrs" always
// encodes to the same canonical bytes.
type Attrs map[string]string

// Meta is observed detail that is NOT part of an item's identity or
// comparison: pids, collection timing, inode numbers. It is excluded
// from the canonical encoding and therefore from the digest. It is
// available to narration, never to the differ.
type Meta map[string]string

// Item is one observed thing within a facet.
type Item struct {
	Key   ItemKey
	Attrs Attrs
	Meta  Meta
}

// Facet is one collector's output within a snapshot.
type Facet struct {
	Kind FacetKind
	// Status is FacetOK, FacetDegraded, or FacetUnavailable.
	Status FacetStatus
	// Digest is the sha256 hex digest of the canonical encoding of
	// Items, as produced by DigestFacetItems. Empty when Status is
	// not FacetOK and no items were gathered.
	Digest string
	// Items is sorted by Key. Empty is meaningful only when
	// Status == FacetOK: it means the facet was collected completely
	// and there is genuinely nothing there.
	Items []Item
	// CollectedAt and Duration are volatile metadata: excluded from
	// the digest, never part of what gets hashed or dedup'd on.
	CollectedAt time.Time
	Duration    time.Duration
	// Err is a human-readable, redaction-safe explanation, set only
	// when Status == FacetDegraded.
	Err string
	// Contents is out-of-band file content belonging to this facet,
	// stored as its own git blob at a mirrored path rather than
	// inside the canonical item encoding. Only the configs facet
	// populates it: editing one nginx vhost must not rewrite the
	// whole config tree's object.
	//
	// It is not hashed into Digest directly. Every entry is instead
	// accounted for by an item whose stored_sha256 attribute equals
	// sha256(Data) — an invariant ValidateFacet enforces — so the
	// facet digest covers this content transitively rather than by
	// convention.
	//
	// Contents is write-only through the store: Get returns a
	// snapshot whose facets have Contents nil, and stored bytes are
	// read back one path at a time. Loading a whole config tree on
	// every Get is exactly the buffering the daemon's memory limit
	// forbids, and no reader on the diff path wants the bytes.
	//
	// Sorted by Path.
	Contents []FileContent
}

// FileContent is one watched file's stored bytes, addressed by the
// absolute source path it was read from.
//
// Content is already redacted by the time it reaches this package.
// Nothing here inspects it, and nothing here may: the redaction
// boundary lives in internal/redact, and a second opinion in the
// domain model would be a second place for it to be wrong.
type FileContent struct {
	// Path is absolute and already cleaned, e.g. /etc/nginx/nginx.conf.
	Path string
	// Data is exactly the bytes to store — never the original file's
	// when redaction applied to it.
	Data []byte
}

// HostInfo identifies the machine a snapshot was taken on. Populating
// it from the running system is a collector/daemon concern outside
// this package; here it is only a data shape.
type HostInfo struct {
	Hostname  string
	MachineID string
	BootID    string
	OSRelease string
	Kernel    string
}

// Snapshot is a full capture of every facet at one point in time. It is
// never a delta against a parent.
type Snapshot struct {
	ID SnapshotID
	// Parent is empty for the first snapshot.
	Parent  SnapshotID
	TakenAt time.Time
	Trigger Trigger
	// Label is non-empty for snapshots taken by mark/wrap.
	Label string
	// SessionID is empty if the snapshot is not inside a window.
	SessionID SessionID
	Host      HostInfo
	SchemaVer int
	Facets    map[FacetKind]Facet
}
