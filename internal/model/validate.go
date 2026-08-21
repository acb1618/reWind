package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

var validFacetKinds = map[FacetKind]bool{
	FacetPackages: true,
	FacetServices: true,
	FacetPorts:    true,
	FacetFirewall: true,
	FacetCron:     true,
	FacetIdentity: true,
	FacetConfigs:  true,
}

var validFacetStatuses = map[FacetStatus]bool{
	FacetOK:          true,
	FacetDegraded:    true,
	FacetUnavailable: true,
}

var validTriggers = map[Trigger]bool{
	TriggerInterval:  true,
	TriggerAPT:       true,
	TriggerFSEvent:   true,
	TriggerManual:    true,
	TriggerWrapBegin: true,
	TriggerWrapEnd:   true,
	TriggerPreRevert: true,
	TriggerBoot:      true,
}

// ValidateItem checks that it satisfies the domain invariants required
// for the canonical encoder: a non-empty key and a non-nil Attrs map.
// Meta may be nil.
func ValidateItem(it Item) error {
	if it.Key == "" {
		return fmt.Errorf("model: item has empty Key")
	}
	if it.Attrs == nil {
		return fmt.Errorf("model: item %q: Attrs must not be nil", it.Key)
	}
	return nil
}

// ValidateFacet checks a facet's internal consistency: a known kind and
// status, items sorted by Key with no duplicates, a well-formed digest
// when the facet was collected completely, a UTC collection timestamp,
// a non-negative duration, and Err set if and only if the facet is
// degraded.
func ValidateFacet(f Facet) error {
	if !validFacetKinds[f.Kind] {
		return fmt.Errorf("model: facet has unknown Kind %q", f.Kind)
	}
	if !validFacetStatuses[f.Status] {
		return fmt.Errorf("model: facet %s: unknown Status %q", f.Kind, f.Status)
	}
	for i, it := range f.Items {
		if err := ValidateItem(it); err != nil {
			return fmt.Errorf("model: facet %s: %w", f.Kind, err)
		}
		if i > 0 && f.Items[i-1].Key >= it.Key {
			return fmt.Errorf("model: facet %s: items not strictly sorted by Key at index %d", f.Kind, i)
		}
	}
	// Digest is required and must be well-formed for an OK facet.
	// A degraded facet may still carry a Digest over whatever items it
	// did manage to gather (so they can be stored and content-
	// addressed like any other facet blob); if present, it must be
	// well-formed too. An unavailable facet has neither.
	if f.Status == FacetOK && f.Digest == "" {
		return fmt.Errorf("model: facet %s: Digest must be set when Status is ok", f.Kind)
	}
	if f.Digest != "" && !isHexDigest(f.Digest, 64) {
		return fmt.Errorf("model: facet %s: Digest must be a 64-char lowercase hex sha256", f.Kind)
	}
	if f.CollectedAt.Location() != time.UTC {
		return fmt.Errorf("model: facet %s: CollectedAt must be UTC", f.Kind)
	}
	if f.Duration < 0 {
		return fmt.Errorf("model: facet %s: Duration must not be negative", f.Kind)
	}
	switch {
	case f.Status == FacetDegraded && f.Err == "":
		return fmt.Errorf("model: facet %s: Err must be set when Status is degraded", f.Kind)
	case f.Status != FacetDegraded && f.Err != "":
		return fmt.Errorf("model: facet %s: Err must be empty when Status is not degraded", f.Kind)
	}
	if err := validateFacetContents(f); err != nil {
		return err
	}
	return nil
}

// The configs facet's item schema is named here rather than in the
// collector because ValidateFacet enforces the accounting rule
// between items and stored content, and the store reads content back
// through the same names. One definition, three consumers.
const (
	// AttrStorage names how a watched file's bytes were handled:
	// StorageContent, StorageMetadata, or StorageNone.
	AttrStorage = "storage"
	// AttrStoredSHA256 carries the digest of exactly the bytes stored
	// for a file, as opposed to AttrSHA256's digest of the original.
	AttrStoredSHA256 = "stored_sha256"
	// AttrSHA256 carries the digest of the file as found on disk,
	// before any redaction.
	AttrSHA256 = "sha256"
	// AttrRedactedLines counts the lines whose values the redactor
	// replaced. Non-zero means the stored bytes are not the file, so
	// the item cannot be written back faithfully.
	AttrRedactedLines = "redacted_lines"

	// StorageContent means the file's (redacted) bytes are stored.
	StorageContent = "content"
	// StorageMetadata means only metadata, key names, and value
	// hashes are stored.
	StorageMetadata = "metadata"
	// StorageNone means nothing beyond the path's own metadata was
	// stored, because the path was never opened.
	StorageNone = "none"

	// ConfigFileItemPrefix prefixes the ItemKey of every watched
	// path, followed by the absolute path itself.
	ConfigFileItemPrefix = "config:file:"
	// ConfigSecretItemPrefix prefixes the ItemKey of every detected
	// secret, followed by the absolute path, a colon, and the key
	// name.
	ConfigSecretItemPrefix = "config:secret:"
)

// validateFacetContents enforces the accounting rule between a
// facet's out-of-band file content and its items: every stored blob
// is named by an item, every item claiming stored content has a blob,
// and the item's recorded hash is the hash of those exact bytes.
//
// This is what makes "the facet digest covers the content
// transitively" a checked fact rather than a convention. Without it,
// a caller could write a blob into the snapshot that no digest
// accounts for — content nothing would ever notice changing, and
// content nothing would notice being planted.
func validateFacetContents(f Facet) error {
	if len(f.Contents) == 0 {
		return nil
	}
	if f.Kind != FacetConfigs {
		return fmt.Errorf("model: facet %s: only the configs facet may carry Contents", f.Kind)
	}

	byPath := make(map[string]FileContent, len(f.Contents))
	for i, c := range f.Contents {
		if err := validateContentPath(c.Path); err != nil {
			return fmt.Errorf("model: facet %s: %w", f.Kind, err)
		}
		if i > 0 && f.Contents[i-1].Path >= c.Path {
			return fmt.Errorf("model: facet %s: Contents not strictly sorted by Path at index %d", f.Kind, i)
		}
		byPath[c.Path] = c
	}

	claimed := make(map[string]struct{}, len(f.Contents))
	for _, it := range f.Items {
		if it.Attrs[AttrStorage] != StorageContent {
			continue
		}
		p, ok := strings.CutPrefix(string(it.Key), ConfigFileItemPrefix)
		if !ok {
			return fmt.Errorf("model: facet %s: item %s claims stored content but is not a %s item", f.Kind, it.Key, ConfigFileItemPrefix)
		}
		c, ok := byPath[p]
		if !ok {
			return fmt.Errorf("model: facet %s: item %s claims stored content but no Contents entry has that path", f.Kind, it.Key)
		}
		sum := sha256.Sum256(c.Data)
		if got := hex.EncodeToString(sum[:]); it.Attrs[AttrStoredSHA256] != got {
			return fmt.Errorf("model: facet %s: item %s records %s %q but its stored bytes hash to %q",
				f.Kind, it.Key, AttrStoredSHA256, it.Attrs[AttrStoredSHA256], got)
		}
		claimed[p] = struct{}{}
	}

	for _, c := range f.Contents {
		if _, ok := claimed[c.Path]; !ok {
			return fmt.Errorf("model: facet %s: content for %q is not accounted for by any item", f.Kind, c.Path)
		}
	}
	return nil
}

// validateContentPath rejects anything that could escape the mirrored
// tree the store writes content into, or that could collide with
// another path once encoded.
func validateContentPath(p string) error {
	if p == "" {
		return fmt.Errorf("a Contents entry has an empty Path")
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q in Contents must be absolute", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("path %q in Contents is not clean", p)
	}
	if !utf8.ValidString(p) {
		return fmt.Errorf("path %q in Contents is not valid UTF-8", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("path %q in Contents contains a control character", p)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q in Contents contains a .. segment", p)
		}
	}
	return nil
}

// ValidateSnapshot checks a snapshot's internal consistency: a UTC
// TakenAt, a known Trigger, the current SchemaVersion, well-formed
// ID/Parent when set, and every facet valid.
func ValidateSnapshot(s Snapshot) error {
	if s.TakenAt.Location() != time.UTC {
		return fmt.Errorf("model: snapshot: TakenAt must be UTC")
	}
	if !validTriggers[s.Trigger] {
		return fmt.Errorf("model: snapshot: unknown Trigger %q", s.Trigger)
	}
	if s.SchemaVer != SchemaVersion {
		return fmt.Errorf("model: snapshot: SchemaVer %d does not match SchemaVersion %d", s.SchemaVer, SchemaVersion)
	}
	if s.ID != "" && !isHexOID(string(s.ID)) {
		return fmt.Errorf("model: snapshot: ID %q is not a valid git OID", s.ID)
	}
	if s.Parent != "" && !isHexOID(string(s.Parent)) {
		return fmt.Errorf("model: snapshot: Parent %q is not a valid git OID", s.Parent)
	}
	if s.Facets == nil {
		return fmt.Errorf("model: snapshot: Facets must not be nil")
	}
	for kind, f := range s.Facets {
		if f.Kind != kind {
			return fmt.Errorf("model: snapshot: Facets map key %q does not match Facet.Kind %q", kind, f.Kind)
		}
		if err := ValidateFacet(f); err != nil {
			return err
		}
	}
	return nil
}

// ValidateChange checks the minimal invariants a Change must satisfy.
// No diff engine exists yet to give Before/After semantic meaning, so
// this deliberately does not attempt semantic checks on them.
func ValidateChange(c Change) error {
	if c.Kind == "" {
		return fmt.Errorf("model: change: Kind must not be empty")
	}
	if c.Severity > SeverityCritical {
		return fmt.Errorf("model: change: Severity %d out of range", c.Severity)
	}
	if c.Reversibility > ReversibilityRefused {
		return fmt.Errorf("model: change: Reversibility %d out of range", c.Reversibility)
	}
	return nil
}

func isHexDigest(s string, length int) bool {
	if len(s) != length {
		return false
	}
	return isLowerHex(s)
}

// isHexOID accepts either a SHA-1 (40 hex chars) or SHA-256 (64 hex
// chars) git object id, since go-git can be configured for either.
func isHexOID(s string) bool {
	return (len(s) == 40 || len(s) == 64) && isLowerHex(s)
}

func isLowerHex(s string) bool {
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return true
}
