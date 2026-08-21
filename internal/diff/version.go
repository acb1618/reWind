package diff

import (
	"strconv"
	"strings"
)

// compareVersions orders two package versions for the given source.
// The bool reports whether an ordering could be established at all; a
// false result becomes package.version_changed rather than a guess.
//
// Guessing here would be the worst kind of wrong: telling an operator
// a package was downgraded when it was upgraded turns a LOW change
// into a HIGH one and sends them chasing an attack that did not happen.
func compareVersions(source, before, after string) (int, bool) {
	switch source {
	case "dpkg":
		return compareDebianVersion(before, after), true
	case "snap":
		// Snap versions are upstream strings with no ordering
		// guarantee, but the revision is a monotonic integer.
		return 0, false
	default:
		// flatpak and rpm: no ordering available without
		// libsolv-grade logic, and rewind does not ship one.
		return 0, false
	}
}

// compareRevisions orders two snap revisions numerically.
func compareRevisions(before, after string) (int, bool) {
	b, errB := strconv.Atoi(before)
	a, errA := strconv.Atoi(after)
	if errB != nil || errA != nil {
		return 0, false
	}
	switch {
	case b < a:
		return -1, true
	case b > a:
		return 1, true
	default:
		return 0, true
	}
}

// compareDebianVersion implements dpkg's version ordering: an optional
// numeric epoch, an upstream version, and an optional debian revision,
// each compared by alternating runs of digits and non-digits. Debian
// Policy 5.6.12 is the specification.
//
// Returns -1 if a sorts before b, +1 if after, 0 if equal.
func compareDebianVersion(a, b string) int {
	ae, au, ar := splitDebianVersion(a)
	be, bu, br := splitDebianVersion(b)

	if ae != be {
		if ae < be {
			return -1
		}
		return 1
	}
	if c := compareDebianPart(au, bu); c != 0 {
		return c
	}
	return compareDebianPart(ar, br)
}

// splitDebianVersion splits "[epoch:]upstream[-revision]". An absent
// epoch is 0 and an absent revision is empty, matching dpkg.
func splitDebianVersion(v string) (epoch int, upstream, revision string) {
	if i := strings.Index(v, ":"); i >= 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil {
			epoch, v = n, v[i+1:]
		}
	}
	if i := strings.LastIndex(v, "-"); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// compareDebianPart compares one upstream or revision string by
// alternating non-digit and digit runs.
func compareDebianPart(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		// Non-digit run, compared by dpkg's modified character order.
		var i, j int
		for i < len(a) && !isDigit(a[i]) {
			i++
		}
		for j < len(b) && !isDigit(b[j]) {
			j++
		}
		if c := compareNonDigit(a[:i], b[:j]); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]

		// Digit run, compared numerically with leading zeros ignored.
		i, j = 0, 0
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if c := compareDigits(a[:i], b[:j]); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]
	}
	return 0
}

// compareNonDigit compares two non-digit runs using dpkg's order:
// '~' sorts before everything including the end of a string (so
// 1.0~rc1 < 1.0), then letters, then everything else.
func compareNonDigit(a, b string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var ac, bc int
		if i < len(a) {
			ac = debianCharOrder(a[i])
		} else {
			ac = debianCharOrder(0)
		}
		if i < len(b) {
			bc = debianCharOrder(b[i])
		} else {
			bc = debianCharOrder(0)
		}
		if ac != bc {
			if ac < bc {
				return -1
			}
			return 1
		}
	}
	return 0
}

// debianCharOrder maps a byte onto dpkg's collation order. The end of
// a string is passed as 0 and ranks above '~' but below everything
// else, which is precisely what makes a tilde a pre-release marker.
func debianCharOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c == 0:
		return 0
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	default:
		return int(c) + 256
	}
}

// compareDigits compares two digit runs numerically. An empty run is
// zero, so "1.0" and "1.0.0" order sensibly.
func compareDigits(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
