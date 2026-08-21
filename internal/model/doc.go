// Package model defines rewind's shared domain types: Snapshot, Facet,
// Change, Severity, Reversibility, and the canonical encoding used to
// content-address a facet's items.
//
// This package has no I/O and imports nothing outside the standard
// library. Nothing else in the codebase serializes a facet — the
// canonical encoder in encode.go is the one place that happens.
package model
