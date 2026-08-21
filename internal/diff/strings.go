package diff

import (
	"strconv"
	"strings"
)

// trimPrefix removes prefix from s if present. A named helper rather
// than an inline call so display code reads as intent.
func trimPrefix(s, prefix string) string { return strings.TrimPrefix(s, prefix) }

// itoa is strconv.Itoa behind a name, used where a count becomes an
// attribute value.
func itoa(n int) string { return strconv.Itoa(n) }
