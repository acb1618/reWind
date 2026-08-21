// Package revert selectively puts back changes rewind detected, behind
// eight safety rails that are not configurable and not optional.
//
// The rails, and the failure each one prevents, are argued in full in
// docs/adr/0002-revert-safety.md and restated as hard rules in
// .claude/rules/revert.md. In short:
//
//  1. Nothing happens without an explicit apply. Prepare computes a
//     plan and reaches no write path at all; only Apply changes the
//     machine.
//  2. Changes are named individually. There is no value of
//     Options.Select that means "everything".
//  3. A snapshot is taken immediately before anything changes, so a
//     revert is itself an event that can be undone. If it cannot be
//     taken, the revert does not start.
//  4. If the machine no longer looks the way the changes left it,
//     rewind refuses and says which subject moved. Force skips this
//     check and nothing else.
//  5. Kinds the taxonomy marks REFUSED are never performed, and the
//     reversibility is re-derived from model.Kinds rather than read off
//     the change — a record from the store is untrusted input.
//  6. A restored configuration passes the service's own checker before
//     the service is told about it. A checker that is configured but
//     not installed aborts the change rather than being skipped.
//  7. A change that could cut off access to the machine applies behind
//     a confirmation window, undone automatically by a systemd
//     transient timer if nobody confirms — and by a boot-time reconcile
//     if the machine was restarted instead.
//  8. Each change applies fully or not at all, and the first failure
//     ends the run with a precise account of what did and did not
//     happen.
//
// This package and internal/store are the only two that write to disk,
// and this one writes only to targeted paths that pass guardPath —
// absolute, traversal-free, not reached through a symbolic link, and
// inside the set of files the executor handling the change declares.
package revert
