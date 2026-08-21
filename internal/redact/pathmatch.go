package redact

import (
	"fmt"
	"path"
	"strings"
)

// doubleStar is the only multi-segment wildcard this package
// understands, and it is legal only as a whole path segment.
const doubleStar = "**"

// maxPatternSegments bounds a pattern's depth so a hostile or
// mistyped config cannot drive the matcher's recursion arbitrarily
// deep.
const maxPatternSegments = 64

// Matcher evaluates a set of allow and deny path globs. Deny always
// wins: a path matched by any deny pattern is never read and never
// stored, whatever the allow set says.
//
// The grammar is deliberately small, because this is a security
// boundary and every construct in it has to be reviewable. Within a
// segment, patterns are path.Match patterns ("*", "?", "[a-z]"), so
// "*" never crosses a "/". Across segments, "**" matches zero or more
// segments and is legal only as an entire segment: "/etc/nginx/**"
// matches /etc/nginx and everything beneath it, "/srv/**/compose.yml"
// matches at any depth, and "/etc/ngin**x" is a configuration error.
type Matcher struct {
	allow []pattern
	deny  []pattern
}

// pattern is one validated glob, split into segments once at
// construction so matching never re-parses it.
type pattern struct {
	raw  string
	segs []string
}

// hasTrailingDoubleStar reports whether the pattern ends in "**", so
// that matching a directory against it means the entire subtree
// matches.
func (p pattern) hasTrailingDoubleStar() bool {
	return len(p.segs) > 0 && p.segs[len(p.segs)-1] == doubleStar
}

// ValidatePattern reports whether raw is a legal glob for a Matcher.
// Patterns are validated once, at configuration load, so that a
// mistyped deny rule is a startup failure the operator sees rather
// than a silent hole in the boundary they were relying on.
func ValidatePattern(raw string) error {
	if raw == "" {
		return fmt.Errorf("redact: empty path pattern")
	}
	if !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("redact: path pattern %q must be absolute", raw)
	}
	if strings.ContainsRune(raw, 0) {
		return fmt.Errorf("redact: path pattern %q contains a NUL byte", raw)
	}
	for _, r := range raw {
		if isUnsafeRune(r) {
			return fmt.Errorf("redact: path pattern %q contains a control character", raw)
		}
	}

	segs := splitSegments(raw)
	if len(segs) == 0 {
		return fmt.Errorf("redact: path pattern %q selects nothing", raw)
	}
	if len(segs) > maxPatternSegments {
		return fmt.Errorf("redact: path pattern %q exceeds %d segments", raw, maxPatternSegments)
	}
	for _, seg := range segs {
		if seg == "." || seg == ".." {
			return fmt.Errorf("redact: path pattern %q must not contain %q", raw, seg)
		}
		if seg != doubleStar && strings.Contains(seg, doubleStar) {
			return fmt.Errorf("redact: path pattern %q uses ** inside a segment; ** is only legal as a whole segment", raw)
		}
		if _, err := path.Match(seg, "probe"); err != nil {
			return fmt.Errorf("redact: path pattern %q has a malformed segment %q: %w", raw, seg, err)
		}
	}
	return nil
}

// NewMatcher validates every pattern and returns a Matcher over them.
// A single malformed pattern fails the whole construction: a boundary
// that silently ignores the rule an operator wrote is worse than one
// that refuses to start.
func NewMatcher(allow, deny []string) (*Matcher, error) {
	m := &Matcher{}
	var err error
	if m.allow, err = compilePatterns(allow); err != nil {
		return nil, err
	}
	if m.deny, err = compilePatterns(deny); err != nil {
		return nil, err
	}
	return m, nil
}

func compilePatterns(raws []string) ([]pattern, error) {
	out := make([]pattern, 0, len(raws))
	for _, raw := range raws {
		if err := ValidatePattern(raw); err != nil {
			return nil, err
		}
		out = append(out, pattern{raw: raw, segs: splitSegments(raw)})
	}
	return out, nil
}

// Allows reports whether absPath is inside the watched set: matched
// by at least one allow pattern and by no deny pattern.
func (m *Matcher) Allows(absPath string) bool {
	if m.Denies(absPath) {
		return false
	}
	segs := splitSegments(absPath)
	for _, p := range m.allow {
		if matchSegments(p.segs, segs, false) {
			return true
		}
	}
	return false
}

// Denies reports whether absPath is excluded by an explicit deny
// pattern. Deny is checked before anything else, including before the
// file is opened.
func (m *Matcher) Denies(absPath string) bool {
	segs := splitSegments(absPath)
	for _, p := range m.deny {
		if matchSegments(p.segs, segs, false) {
			return true
		}
	}
	return false
}

// DeniesDir reports whether every path beneath absDir is denied, so a
// walk can prune the directory instead of descending it. It is
// deliberately conservative: only a deny pattern ending in "**" can
// claim a whole subtree, and every individual file is still tested
// against the full deny set regardless of what this returns.
func (m *Matcher) DeniesDir(absDir string) bool {
	segs := splitSegments(absDir)
	for _, p := range m.deny {
		if p.hasTrailingDoubleStar() && matchSegments(p.segs, segs, false) {
			return true
		}
	}
	return false
}

// MayContain reports whether any allowed path could exist beneath
// absDir, so a walk can prune a directory that no allow pattern can
// ever reach. This is what keeps a pattern like /opt/*/conf/** from
// walking all of /opt's unrelated subtrees.
func (m *Matcher) MayContain(absDir string) bool {
	if m.DeniesDir(absDir) {
		return false
	}
	segs := splitSegments(absDir)
	for _, p := range m.allow {
		if matchSegments(p.segs, segs, true) {
			return true
		}
	}
	return false
}

// Roots returns the deepest literal directory prefix of each allow
// pattern, deduplicated and sorted, with any root that is already
// contained in another dropped. These are the points a walk starts
// from; everything below is filtered by Allows, so a root is only
// ever an optimisation, never the policy.
func (m *Matcher) Roots() []string {
	seen := make(map[string]struct{}, len(m.allow))
	for _, p := range m.allow {
		literal := make([]string, 0, len(p.segs))
		for _, seg := range p.segs {
			if seg == doubleStar || strings.ContainsAny(seg, "*?[") {
				break
			}
			literal = append(literal, seg)
		}
		seen["/"+strings.Join(literal, "/")] = struct{}{}
	}

	roots := make([]string, 0, len(seen))
	for r := range seen {
		roots = append(roots, r)
	}
	sortStrings(roots)

	// Drop any root already covered by a shallower one, so a walk
	// never visits the same subtree twice.
	out := make([]string, 0, len(roots))
	for _, r := range roots {
		covered := false
		for _, kept := range out {
			if r == kept || strings.HasPrefix(r, strings.TrimSuffix(kept, "/")+"/") {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, r)
		}
	}
	return out
}

// matchSegments reports whether name matches pat.
//
// When prefix is true, running out of name segments while pattern
// segments remain counts as a match: that answers "could something
// under this directory match?" rather than "does this path match?".
func matchSegments(pat, name []string, prefix bool) bool {
	for len(pat) > 0 {
		if pat[0] == doubleStar {
			// "**" matches zero or more segments, so "/etc/nginx/**"
			// covers /etc/nginx itself as well as everything under it.
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(name); i++ {
				if matchSegments(pat[1:], name[i:], prefix) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return prefix
		}
		ok, err := path.Match(pat[0], name[0])
		if err != nil || !ok {
			return false
		}
		pat, name = pat[1:], name[1:]
	}
	return len(name) == 0
}

// splitSegments splits an absolute path or pattern into its
// non-empty segments. It does not clean the input: callers validate
// patterns up front, and a path carrying "." or ".." is rejected by
// the caller rather than silently normalised into something that
// matches a rule it should not.
func splitSegments(p string) []string {
	parts := strings.Split(p, "/")
	segs := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			segs = append(segs, part)
		}
	}
	return segs
}

// sortStrings sorts in place. It exists so this file does not import
// sort for a single call in a package that is otherwise deliberately
// tiny.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
