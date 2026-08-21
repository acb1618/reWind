package redact

import (
	"strings"
	"unicode/utf8"
)

// sanitizeReplacement stands in for every rune SanitizeText removes.
// U+FFFD is deliberate: dropping the rune outright would let
// "a\x1b[2Jb" collapse into a plausible-looking "a[2Jb", hiding that
// anything was there at all.
const sanitizeReplacement = '�'

// SanitizeText strips control and escape sequences out of text that
// originated outside rewind — a filename under a watched path, a unit
// name, a config key — before it reaches a terminal or a --json
// consumer.
//
// This is a security control, not formatting. Rendered text is
// attacker-influenceable (threat A6: an attacker who controls a
// filename under a watched directory controls bytes we print), and a
// terminal that interprets an escape sequence can be made to rewrite
// its own scrollback, hiding the very change rewind exists to report.
//
// Every C0 control, DEL, C1 control, Unicode line/paragraph
// separator, and invalid UTF-8 byte is replaced by U+FFFD. Tabs and
// newlines are replaced too: callers render single-line fields, and a
// field that can inject a newline can forge a row of output.
func SanitizeText(s string) string {
	if isCleanText(s) {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size <= 1 {
			b.WriteRune(sanitizeReplacement)
			i++
			continue
		}
		if isUnsafeRune(r) {
			b.WriteRune(sanitizeReplacement)
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// isCleanText reports whether s needs no sanitizing, so the
// overwhelmingly common case allocates nothing.
func isCleanText(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size <= 1 {
			return false
		}
		if isUnsafeRune(r) {
			return false
		}
		i += size
	}
	return true
}

// isUnsafeRune reports whether r must never reach a terminal or a
// JSON consumer unaltered.
func isUnsafeRune(r rune) bool {
	switch {
	case r < 0x20: // C0 controls, including tab, LF, CR, and ESC
		return true
	case r == 0x7f: // DEL
		return true
	case r >= 0x80 && r <= 0x9f: // C1 controls
		return true
	case r == 0x2028 || r == 0x2029: // line and paragraph separators
		return true
	default:
		return false
	}
}
