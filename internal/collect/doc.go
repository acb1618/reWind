// Package collect implements state collectors: each one shells out to
// a system tool and turns its output into model.Facet items. Every
// collector is bounded by a timeout and run in parallel by Run; a
// collector that is unavailable, errors, panics, or times out yields a
// degraded (or unavailable) facet in its place, never an aborted
// snapshot.
package collect
