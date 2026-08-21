# Storage rules

- `internal/store` is the only package that **writes** to disk in this codebase's
  current scope. Collectors return values; they never write. `internal/revert` is the
  only other package permitted to write, and only to validated, targeted paths outside
  the store — see `.claude/rules/architecture.md`. Reads are a different matter:
  collectors read watched files through `safeReadFile`, and `internal/config` reads
  exactly one file, `/etc/rewind/config.toml`, and writes nothing.
- Watched file **content** reaches the store through `Facet.Contents`, written by
  `Put` as one blob per file at its mirrored real path under `configs/` — so editing
  one nginx vhost does not rewrite the whole config tree's object, and
  `git show <snap>:configs/etc/nginx/nginx.conf` works for a human with no `rewind`
  binary to hand. `ValidateFacet` enforces the accounting rule in both directions:
  every stored blob is named by an item, every item claiming stored content has a
  blob, and the item's `stored_sha256` is the hash of exactly those bytes. That is
  what makes "the facet digest covers stored content transitively" a checked fact
  rather than a convention — do not relax it.
- `Contents` is write-only through `Put`. `Get` returns facets with `Contents` nil and
  stored bytes are read back one path at a time via `GetConfigContent`, which
  re-verifies them against the recorded hash. Loading a whole config tree on every
  `Get` is exactly the buffering the daemon's 128 MiB limit forbids, and no reader on
  the diff path wants the bytes.
- Every write is atomic: git objects first, then the `refs/rewind/snapshots` ref
  update (this is what publishes a snapshot — nothing partial is ever readable), then
  the SQLite index row last. A crash before the ref update leaves only unreferenced
  git objects; a crash after it but before the index row is the benign direction,
  fixable by a future `doctor --reindex`.
- SQLite schema changes require a migration file under `internal/store/migrations/`,
  named `NNNN_description.sql`, applied once and recorded in `schema_version`. Never
  edit an already-shipped migration file — add a new one.
- `Store.Put`/`Store.Prune` take the single-writer flock (`acquireWriteLock`) around
  the write itself, never around collection or any long-running work. `Store.Get` and
  `Store.List` take no lock — readers rely on SQLite's WAL mode and git's immutable
  objects for a consistent view.
- `Prune` is index-only. It never touches git objects, refs, or history — see
  `docs/adr/0001-core-architecture.md` Decision 1 and the Step 2 plan note on the
  linear-chain/gc tension. Object-level reclamation is a future compaction mechanism,
  not this package's job today.
- `Store.Init`/`Store.Open` both enforce the store's permission, symlink, and format-
  version invariants — not deferred to a future `doctor` command. A looser-permissioned,
  symlinked, or newer-than-supported store must never be opened.
