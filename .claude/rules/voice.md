# Voice rules

Every user-facing string in this project — every `internal/narrate` template,
every CLI message, every error message — must conform to these rules,
verbatim from BUILD-PLAN-rewind.md Step 8. Error messages are product
surface, not an exception.

- Lead with consequence, not mechanism. Not "port 6379 bound to 0.0.0.0".
  Instead: "Your Redis database is now reachable from the public internet.
  Anyone who finds it can read or delete everything in it."
- Never use the words "facet", "snapshot delta", or any other internal term.
- Never speculate about intent. We report what changed, not who changed it
  or why.
- Assume the reader has never opened a systemd unit file.

## Where this is enforced today

`internal/narrate` is the one package with a golden-file test per
`model.ChangeKind` (`internal/narrate/golden_test.go`,
`internal/narrate/testdata/golden/*.golden`) — a reviewer reads the golden
files directly and judges the writing against the rules above. Every
`Narrative` field also passes through `redact.SanitizeText` a second time at
render, independent of the sanitization `Change.Display` already received in
`internal/diff` — see `.claude/rules/diff.md`, "Rendering".

A full pass over every string in the binary, including error messages, is
Step 11's job (CLI polish). Until then, a new user-facing string anywhere in
the codebase should still follow these rules on the way in rather than being
fixed up later.
