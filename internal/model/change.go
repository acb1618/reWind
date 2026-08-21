package model

import (
	"encoding/json"
	"fmt"
)

// ChangeKind names a specific kind of semantic change (e.g.
// "port.opened.public"). The set of kinds is append-only: a kind is
// never renamed, renumbered, or repurposed, only deprecated in place.
// The full taxonomy is defined in a later step; this package only
// fixes the type and the completeness mechanism that will enforce it.
type ChangeKind string

// Severity ranks how urgently a change deserves attention. It is an
// ordered integer so that sorting CRITICAL-first is a plain
// sort.Slice on the field, and it marshals to and from a lowercase
// string so the --json surface and stored rows are stable across any
// future reordering of the constants.
type Severity uint8

const (
	SeverityLow Severity = iota
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// String returns the lowercase form used in --json output and storage.
func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return fmt.Sprintf("severity(%d)", uint8(s))
	}
}

// MarshalJSON encodes the severity as its lowercase string form.
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON decodes a lowercase string form back into a Severity.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return fmt.Errorf("model: unmarshal severity: %w", err)
	}
	switch str {
	case "low":
		*s = SeverityLow
	case "medium":
		*s = SeverityMedium
	case "high":
		*s = SeverityHigh
	case "critical":
		*s = SeverityCritical
	default:
		return fmt.Errorf("model: unknown severity %q", str)
	}
	return nil
}

// Reversibility classifies how safely a change can be undone.
type Reversibility uint8

const (
	// ReversibilitySafe covers a deterministic file rewrite, a ufw
	// rule — anything revert can apply with confidence.
	ReversibilitySafe Reversibility = iota
	// ReversibilityRisky covers service state, cron — revert can
	// apply it, but the operator should think first.
	ReversibilityRisky
	// ReversibilityRefused covers a package downgrade, user
	// deletion, /etc/passwd edits — revert refuses these entirely
	// and reports manual instructions instead.
	ReversibilityRefused
)

// String returns the lowercase form used in --json output and storage.
func (r Reversibility) String() string {
	switch r {
	case ReversibilitySafe:
		return "safe"
	case ReversibilityRisky:
		return "risky"
	case ReversibilityRefused:
		return "refused"
	default:
		return fmt.Sprintf("reversibility(%d)", uint8(r))
	}
}

// MarshalJSON encodes the reversibility as its lowercase string form.
func (r Reversibility) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.String())
}

// UnmarshalJSON decodes a lowercase string form back into a Reversibility.
func (r *Reversibility) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return fmt.Errorf("model: unmarshal reversibility: %w", err)
	}
	switch str {
	case "safe":
		*r = ReversibilitySafe
	case "risky":
		*r = ReversibilityRisky
	case "refused":
		*r = ReversibilityRefused
	default:
		return fmt.Errorf("model: unknown reversibility %q", str)
	}
	return nil
}

// Evidence is what makes a change auditable and the revert engine's
// drift check possible: the two snapshots and two facet digests the
// change was derived from.
type Evidence struct {
	FromSnapshot SnapshotID
	ToSnapshot   SnapshotID
	FromDigest   string
	ToDigest     string
}

// Change is one typed, semantic difference between two snapshots of
// the same facet. Never a text diff.
type Change struct {
	// ID is 1-based and stable within one diff result, e.g. for
	// `revert --change 3`.
	ID      int
	Kind    ChangeKind
	Facet   FacetKind
	Subject ItemKey
	// Display is the human-readable subject, e.g.
	// "redis-server on tcp/6379".
	Display string
	// Before is nil on creation. After is nil on deletion.
	Before        Attrs
	After         Attrs
	Severity      Severity
	Reversibility Reversibility
	Evidence      Evidence
}

// Condition is a declarative predicate over one change, used by both
// Escalator and Demotion. Every set field must hold; unset fields are
// ignored. A zero Condition matches everything.
//
// Attr, Equals and NotEquals read the change's effective attributes:
// After when it is non-nil, otherwise Before. SubjectGlob matches the
// change's Subject, which is how severity reaches facts that live in
// the ItemKey rather than in an attribute — a config file's path, a
// group's name.
type Condition struct {
	// Attr names the attribute Equals and NotEquals apply to. Without
	// it neither is evaluated.
	Attr string
	// Equals holds when the attribute is exactly this value.
	Equals string
	// NotEquals holds when the attribute is anything but this value.
	NotEquals string
	// SubjectGlob holds when the Subject matches this pattern, where
	// '*' matches any run of characters. Deliberately not path.Match:
	// an ItemKey is not a filesystem path, and path.Match's rule that
	// '*' never crosses a '/' would make a pattern like
	// "config:file:*authorized_keys" silently never match.
	SubjectGlob string
	// SubjectGlobNot holds when the Subject does NOT match this
	// pattern. It exists so a rule can be written in the fail-safe
	// direction: "anything that is not a ufw rule is riskier to
	// revert" keeps its meaning when a backend nobody anticipated
	// shows up, where enumerating the known-risky backends positively
	// would silently treat the newcomer as safe.
	SubjectGlobNot string
}

// Escalator raises a change's severity above its kind's base severity
// when its condition holds. Declarative, evaluated in order, so
// severity logic is inspectable by a reviewer rather than buried in
// conditionals.
type Escalator struct {
	Condition
	To Severity
}

// Demotion lowers a change's reversibility below its kind's declared
// value when its condition holds. The exact mirror of Escalator, and
// it exists because reversibility is genuinely item-dependent: per
// .claude/rules/secrets.md, a config item with redacted_lines > 0 or
// storage != content is REFUSED for revert no matter how safe its
// kind normally is. Without this the alternative is either refusing
// every config revert or letting Change.Reversibility lie in --json.
type Demotion struct {
	Condition
	To Reversibility
}

// KindSpec is the one place a ChangeKind's severity and reversibility
// are declared. internal/diff classifies a transition into a kind;
// this table assigns the rest. No code outside this package computes a
// severity or a reversibility.
type KindSpec struct {
	Kind          ChangeKind
	BaseSeverity  Severity
	Reversibility Reversibility
	Escalators    []Escalator
	Demotions     []Demotion
}
