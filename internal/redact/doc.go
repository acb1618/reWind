// Package redact is the redaction boundary: the single place that
// decides, for one file, whether rewind may store its bytes at all
// and — if so — which lines must have their values replaced by a hash
// first.
//
// The package is pure. It performs no I/O, imports nothing outside
// the standard library and nothing else from this repository, and
// never sees a path it did not receive as an argument. Callers hand
// it a basename and a byte slice and get back a decision; every
// collector in this codebase that touches file contents routes
// through Apply. See .claude/rules/secrets.md.
//
// The guarantee this package makes is narrow and worth stating
// precisely. Line-level redaction of a stored config is defence in
// depth, not a promise that every secret is found. The load-bearing
// protections are, in order: the caller's allowlist, so we only ever
// look at named paths; the name, PEM, and binary rules, which demote
// whole files without inspecting them cleverly; and the residual
// verification pass in Apply, which re-scans its own output and
// refuses to return content that still carries a recognisable
// credential. Never claim this package detects all secrets.
package redact
