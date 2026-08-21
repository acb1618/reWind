// Package diff turns two snapshots into typed, severity-ranked,
// revertible changes.
//
// The contract, in five lines:
//
//   - Typed items in, typed changes out. No text is ever compared to
//     text; the firewall's raw fallback blob is the one sanctioned
//     low-fidelity exception and it says so in its own change kind.
//   - The differ classifies a transition into a model.ChangeKind and
//     nothing more. Severity and reversibility come from model.Resolve.
//   - A degraded facet on either side suppresses deletions. An
//     unavailable or absent facet on either side suppresses everything.
//   - Output is a pure function of the two snapshots: same inputs, same
//     bytes, regardless of item order or map iteration order.
//   - Apply replays a change set onto a facet in memory. It is the
//     definition of what a revert should produce, and the property
//     tests are what make that definition checkable.
package diff
