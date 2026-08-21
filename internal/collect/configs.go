package collect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// DefaultWatchPaths is the built-in watched set: the files that
// actually decide how a server behaves, not all of /etc.
//
// The narrowness is the point. Collecting all of /etc would bury the
// signal in noise and would sweep in secret material we have no
// business storing — which is why an operator can add paths and can
// deny them, but the default is a short, defensible list.
var DefaultWatchPaths = []string{
	"/etc/nginx/**",
	"/etc/caddy/**",
	"/etc/apache2/**",
	"/etc/ssh/sshd_config",
	"/etc/ssh/sshd_config.d/**",
	"/etc/systemd/system/**",
	"/etc/systemd/network/**",
	"/etc/docker/daemon.json",
	"/etc/hosts",
	"/etc/fstab",
	"/etc/resolv.conf",
	"/etc/apt/sources.list",
	"/etc/apt/sources.list.d/**",
}

// composeBasenames are the docker-compose filenames looked for under
// each configured app root.
var composeBasenames = []string{
	"docker-compose.yml", "docker-compose.yaml",
	"compose.yml", "compose.yaml",
}

// composeSkipDirs are never descended while looking for compose
// files. This list is load-bearing rather than cosmetic: without it,
// the first box with a JavaScript app under /srv spends the entire
// collector budget walking node_modules.
var composeSkipDirs = map[string]struct{}{
	"node_modules": {}, ".git": {}, "vendor": {}, ".venv": {},
	"__pycache__": {}, "target": {}, "dist": {}, "build": {},
	".cache": {}, ".terraform": {},
}

// composeMaxDepth bounds the search under an app root. Compose files
// live near the top of a project, and a deeper search buys nothing
// but walk time.
const composeMaxDepth = 4

// softDeadlineFraction is the share of the collector's time budget
// the walk will use before it stops and reports what it has.
//
// Returning partial results matters: Run substitutes an item-less
// facet when a collector overruns, and an item-less configs facet
// would later read as "every config file was deleted".
const softDeadlineFraction = 0.8

// ConfigsCollector captures the watched config set: each file's
// metadata, its content where storing content is permitted, and the
// key names and value hashes of any secrets found in it.
//
// Every read goes through the package's safeReadFile and every
// decision about what may be stored goes through internal/redact.
// This collector never decides on its own that something is safe.
type ConfigsCollector struct {
	cfg     config.Configs
	matcher *redact.Matcher
	// matcherErr defers a bad-pattern failure to Collect, so
	// constructing a collector never panics and a misconfigured
	// watch set degrades one facet instead of taking down a snapshot.
	matcherErr error

	readFile readFileFunc
	readDir  readDirFunc
	stat     statFunc
}

// NewConfigsCollector returns a collector over the built-in watched
// set extended and restricted by cfg.
func NewConfigsCollector(cfg config.Configs) *ConfigsCollector {
	allow := make([]string, 0, len(DefaultWatchPaths)+len(cfg.Watch))
	allow = append(allow, DefaultWatchPaths...)
	allow = append(allow, cfg.Watch...)
	return NewConfigsCollectorFor(cfg, allow)
}

// NewConfigsCollectorFor returns a collector over exactly the given
// watch patterns, ignoring the built-in set.
//
// It exists for `rewind doctor --show-redactions --path`, which
// audits one tree an operator names. Driving that audit through the
// real collector rather than a parallel implementation is the point:
// an audit that could disagree with what a snapshot actually stores
// would be worse than no audit at all.
func NewConfigsCollectorFor(cfg config.Configs, watch []string) *ConfigsCollector {
	c := &ConfigsCollector{
		cfg:      cfg,
		readFile: safeReadFile,
		readDir:  realReadDir,
		stat:     realLstat,
	}
	c.matcher, c.matcherErr = redact.NewMatcher(watch, cfg.Deny)
	return c
}

// WatchedPaths returns the effective watch patterns, so an audit can
// show an operator the set it is actually working from.
func (c *ConfigsCollector) WatchedPaths() []string {
	allow := make([]string, 0, len(DefaultWatchPaths)+len(c.cfg.Watch))
	allow = append(allow, DefaultWatchPaths...)
	allow = append(allow, c.cfg.Watch...)
	return allow
}

// WatchedRoots returns the deepest literal directories the effective
// watch set can ever match, for callers that need real filesystem
// paths to set watches on rather than glob patterns to filter with —
// namely the fsevent watcher. It is empty when the matcher failed to
// compile; the caller degrades rather than watching a wrong set.
func (c *ConfigsCollector) WatchedRoots() []string {
	if c.matcher == nil {
		return nil
	}
	return c.matcher.Roots()
}

// Kind reports the facet this collector produces.
func (c *ConfigsCollector) Kind() model.FacetKind { return model.FacetConfigs }

// Available reports whether this collector applies. Config files are
// files; there is nothing to probe for.
func (c *ConfigsCollector) Available() bool { return true }

// Collect walks the watched set and returns the configs facet.
//
// It never returns a non-nil error: Run turns a returned error into
// an item-less degraded facet, throwing away everything already
// walked. Failures are reported through the facet's own degraded
// status instead, so partial data survives a partial failure.
func (c *ConfigsCollector) Collect(ctx context.Context) (model.Facet, error) {
	started := time.Now().UTC()

	if c.matcherErr != nil {
		return degradedFacet(model.FacetConfigs, started, fmt.Errorf("watched set is unusable: %w", c.matcherErr)), nil
	}

	w := &configWalk{
		c:        c,
		ctx:      ctx,
		deadline: softDeadline(ctx, started),
		budget:   c.cfg.MaxTotalBytes,
		seen:     make(map[string]struct{}),
	}
	w.run()

	return buildConfigsFacet(w.items, w.contents, w.errs, started)
}

// softDeadline returns the moment the walk should stop and report
// what it has, leaving the collector time to encode and return.
func softDeadline(ctx context.Context, started time.Time) time.Time {
	hard, ok := ctx.Deadline()
	if !ok {
		hard = started.Add(DefaultTimeout)
	}
	budget := time.Until(hard)
	if budget <= 0 {
		return started
	}
	return time.Now().Add(time.Duration(float64(budget) * softDeadlineFraction))
}

// buildConfigsFacet is buildFacet plus the out-of-band content the
// configs facet carries, re-validated so the item/content accounting
// rule is checked before the facet leaves this package rather than
// when store.Put rejects the whole snapshot.
func buildConfigsFacet(items []model.Item, contents []model.FileContent, errs []string, started time.Time) (model.Facet, error) {
	f := buildFacet(model.FacetConfigs, items, errs, started)
	if len(f.Items) == 0 {
		// buildFacet degraded the facet, or there is genuinely
		// nothing here. Either way there is nothing for content to be
		// accounted against.
		return f, nil
	}

	f.Contents = contents
	if err := model.ValidateFacet(f); err != nil {
		return degradedFacet(model.FacetConfigs, started, fmt.Errorf("configs content accounting failed: %w", err)), nil
	}
	return f, nil
}

// configWalk carries the state of one traversal of the watched set.
type configWalk struct {
	c        *ConfigsCollector
	ctx      context.Context
	deadline time.Time

	items    []model.Item
	contents []model.FileContent
	errs     []string

	// seen guards against visiting the same path twice when watch
	// patterns overlap.
	seen map[string]struct{}
	// budget is the content bytes still available to this snapshot.
	budget int64
	// files counts recorded paths against the configured ceiling.
	files int
	// stopped records that the walk ended early, so the reason is
	// reported once rather than once per remaining file.
	stopped string
}

// run walks every watched root and then every configured app root.
func (w *configWalk) run() {
	for _, root := range w.c.matcher.Roots() {
		w.visit(root, 0)
	}
	w.walkAppRoots()

	if w.stopped != "" {
		w.errs = append(w.errs, w.stopped)
	}
}

// visit records one path, descending into it when it is a directory.
func (w *configWalk) visit(p string, depth int) {
	if w.halted() {
		return
	}
	if _, dup := w.seen[p]; dup {
		return
	}
	w.seen[p] = struct{}{}

	// Deny is evaluated before anything else, including before the
	// path is stat'd: a denied path is never opened, never read,
	// never stored, and — when it is a directory — never descended.
	if w.c.matcher.Denies(p) {
		return
	}

	meta, err := w.c.stat(p)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			// A watched path that exists but cannot be stat'd is
			// signal, not noise: it was readable yesterday.
			w.errs = append(w.errs, sanitizedErr(p, err))
		}
		return
	}

	if meta.Mode.IsDir() {
		w.descend(p, depth)
		return
	}
	if !w.c.matcher.Allows(p) {
		return
	}
	w.record(p, meta)
}

// descend lists a directory and visits its entries in name order.
//
// Directories themselves get no item. The facet is about watched
// files; a directory's existence is implied by what is inside it, and
// an item per directory would add a row of noise to every diff for a
// signal that its files already carry.
func (w *configWalk) descend(dir string, depth int) {
	if w.c.matcher.DeniesDir(dir) || !w.c.matcher.MayContain(dir) {
		return
	}
	if depth >= w.c.cfg.MaxDepth {
		w.errs = append(w.errs, fmt.Sprintf("%s: not descended, depth limit %d reached", redact.SanitizeText(dir), w.c.cfg.MaxDepth))
		return
	}

	entries, err := w.c.readDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			w.errs = append(w.errs, sanitizedErr(dir, err))
		}
		return
	}

	names := entryNames(entries)
	for _, name := range names {
		child, ok := joinChild(dir, name)
		if !ok {
			w.errs = append(w.errs, fmt.Sprintf("%s: skipped an entry with an unusable name", redact.SanitizeText(dir)))
			continue
		}
		w.visit(child, depth+1)
	}
}

// record emits the item for one non-directory path, reading and
// redacting its content when that is permitted.
func (w *configWalk) record(p string, meta fileMeta) {
	if w.files >= w.c.cfg.MaxFiles {
		w.stop(fmt.Sprintf("stopped after %d files: the configured ceiling was reached", w.c.cfg.MaxFiles))
		return
	}
	w.files++

	attrs := model.Attrs{
		"type":           fileTypeName(meta.Mode),
		"mode":           fmt.Sprintf("%04o", meta.Mode.Perm()),
		"uid":            strconv.FormatUint(uint64(meta.UID), 10),
		"gid":            strconv.FormatUint(uint64(meta.GID), 10),
		"size":           strconv.FormatInt(meta.Size, 10),
		model.AttrSHA256: "",
	}
	item := model.Item{
		Key:   model.ItemKey(model.ConfigFileItemPrefix + p),
		Attrs: attrs,
		Meta:  model.Meta{"mtime": meta.ModTime.UTC().Format(time.RFC3339)},
	}

	// Anything that is not a regular file is recorded and never
	// opened. A symlink's target is evidence in its own right: a link
	// from a watched directory to /root/.ssh/id_rsa is exactly the
	// change an operator needs to see, and following it would be how
	// an attacker escapes the allowlist.
	if !meta.Mode.IsRegular() {
		attrs[model.AttrStorage] = model.StorageNone
		attrs["reason"] = string(redact.ReasonNotRegular)
		if meta.LinkTarget != "" {
			attrs["target"] = redact.SanitizeText(meta.LinkTarget)
		}
		w.items = append(w.items, item)
		return
	}

	if meta.Size > w.c.cfg.MaxFileBytes {
		attrs[model.AttrStorage] = model.StorageMetadata
		attrs["reason"] = string(redact.ReasonOversize)
		w.items = append(w.items, item)
		return
	}

	data, err := w.c.readFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// The file went away between listing and opening. That is
			// a benign race, not a collection failure, and recording
			// a phantom item would invent a deletion next snapshot.
			w.files--
			return
		}
		attrs[model.AttrStorage], attrs["reason"] = readFailureDisposition(err)
		w.errs = append(w.errs, sanitizedErr(p, err))
		w.items = append(w.items, item)
		return
	}

	attrs[model.AttrSHA256] = redact.HashContent(data)
	res := redact.Apply(path.Base(p), data)
	attrs["redacted_lines"] = strconv.Itoa(res.RedactedLines)

	switch {
	case res.Disposition == redact.StoreMetadata:
		attrs[model.AttrStorage] = model.StorageMetadata
		attrs["reason"] = string(res.Reason)
	case int64(len(res.Content)) > w.budget:
		// Demote the remainder rather than discard the facet: partial
		// data has to survive a partial failure, and a degraded facet
		// produces no deletions downstream.
		attrs[model.AttrStorage] = model.StorageMetadata
		attrs["reason"] = string(redact.ReasonBudget)
		w.noteBudgetExhausted()
	default:
		w.budget -= int64(len(res.Content))
		attrs[model.AttrStorage] = model.StorageContent
		attrs[model.AttrStoredSHA256] = redact.HashContent(res.Content)
		w.contents = append(w.contents, model.FileContent{Path: p, Data: res.Content})
	}

	w.items = append(w.items, item)
	w.recordSecrets(p, res.Secrets)
}

// recordSecrets emits one item per detected key name.
//
// These are emitted for both dispositions. The diff engine only ever
// sees a facet's items: a redacted content file's marker hash lives
// inside a git blob no change record can reach, so without these
// items "this key's value changed" would be unreportable for exactly
// the files where it matters most.
func (w *configWalk) recordSecrets(p string, secrets []redact.Secret) {
	for _, s := range secrets {
		key := redact.SanitizeText(s.Key)
		if key == "" {
			continue
		}
		w.items = append(w.items, model.Item{
			Key: model.ItemKey(model.ConfigSecretItemPrefix + p + ":" + key),
			Attrs: model.Attrs{
				"path":         p,
				"key":          key,
				"value_sha256": s.ValueHash,
				"occurrences":  strconv.Itoa(s.Occurrences),
			},
		})
	}
}

// walkAppRoots looks for docker-compose files under each configured
// app root. There is no default root, so this does nothing until an
// operator names one — and doctor --show-redactions says so.
func (w *configWalk) walkAppRoots() {
	roots := append([]string(nil), w.c.cfg.AppRoots...)
	sort.Strings(roots)
	for _, root := range roots {
		w.findCompose(root, 0)
	}
}

// findCompose walks one app root to a shallow depth looking for
// compose files, skipping the directories that make such a walk
// expensive and never following a symlinked directory.
func (w *configWalk) findCompose(dir string, depth int) {
	if w.halted() || depth > composeMaxDepth {
		return
	}
	if w.c.matcher.DeniesDir(dir) {
		return
	}

	entries, err := w.c.readDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			w.errs = append(w.errs, sanitizedErr(dir, err))
		}
		return
	}

	for _, name := range entryNames(entries) {
		child, ok := joinChild(dir, name)
		if !ok {
			continue
		}
		if w.c.matcher.Denies(child) {
			continue
		}
		meta, err := w.c.stat(child)
		if err != nil {
			continue
		}
		switch {
		case meta.Mode.IsDir():
			if _, skip := composeSkipDirs[name]; skip {
				continue
			}
			w.findCompose(child, depth+1)
		case isComposeFile(name):
			if _, dup := w.seen[child]; dup {
				continue
			}
			w.seen[child] = struct{}{}
			w.record(child, meta)
		}
	}
}

func isComposeFile(name string) bool {
	lower := strings.ToLower(name)
	for _, want := range composeBasenames {
		if lower == want {
			return true
		}
	}
	// docker-compose.override.yml and friends.
	return strings.HasPrefix(lower, "docker-compose.") &&
		(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml"))
}

// halted reports whether the walk must stop, recording why the first
// time it does.
func (w *configWalk) halted() bool {
	if w.stopped != "" {
		return true
	}
	if err := w.ctx.Err(); err != nil {
		w.stopped = fmt.Sprintf("collection stopped early: %v", err)
		return true
	}
	if !time.Now().Before(w.deadline) {
		w.stopped = "collection stopped early: the time budget was reached, so this facet is incomplete"
		return true
	}
	return false
}

func (w *configWalk) stop(reason string) {
	if w.stopped == "" {
		w.stopped = reason
	}
}

// noteBudgetExhausted records the content-budget message once, no
// matter how many files it goes on to demote.
func (w *configWalk) noteBudgetExhausted() {
	const msg = "content budget exhausted: the remaining files are recorded as metadata only"
	for _, e := range w.errs {
		if e == msg {
			return
		}
	}
	w.errs = append(w.errs, msg)
}

// readFailureDisposition maps a read failure onto how the file is
// recorded. Only a genuinely unreadable file is a degradation; an
// oversized one or a device node is a routine, expected outcome.
func readFailureDisposition(err error) (storage, reason string) {
	switch {
	case errors.Is(err, ErrFileTooLarge):
		return model.StorageMetadata, string(redact.ReasonOversize)
	case errors.Is(err, ErrNotRegularFile):
		return model.StorageNone, string(redact.ReasonNotRegular)
	default:
		return model.StorageMetadata, string(redact.ReasonUnreadable)
	}
}

// fileTypeName names what a path is, from its lstat mode.
func fileTypeName(m os.FileMode) string {
	switch {
	case m&os.ModeSymlink != 0:
		return "symlink"
	case m&os.ModeNamedPipe != 0:
		return "fifo"
	case m&os.ModeSocket != 0:
		return "socket"
	case m&os.ModeDevice != 0:
		return "device"
	case m.IsDir():
		return "dir"
	case m.IsRegular():
		return "file"
	default:
		return "other"
	}
}

// entryNames returns a directory's entry names in sorted order.
// Determinism is load-bearing here, not tidiness: the content budget
// is consumed in walk order, so an unstable order would demote
// different files on each run and the facet digest would never
// settle.
func entryNames(entries []os.DirEntry) []string {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

// joinChild builds a child path, rejecting any name that cannot
// safely become part of an ItemKey.
//
// Invalid UTF-8 is rejected rather than substituted because Go's JSON
// encoder replaces it with U+FFFD: two distinct hostile filenames
// would encode to one ItemKey, and a facet with duplicate keys fails
// validation and loses the snapshot.
func joinChild(dir, name string) (string, bool) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return "", false
	}
	if !utf8.ValidString(name) {
		return "", false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	child := path.Join(dir, name)
	if path.Clean(child) != child {
		return "", false
	}
	return child, true
}

// sanitizedErr renders a path and its error for a facet's Err field,
// stripping control sequences out of both. A watched directory can
// contain an attacker-chosen filename, and that filename reaches a
// terminal through this string.
func sanitizedErr(p string, err error) string {
	return redact.SanitizeText(p) + ": " + redact.SanitizeText(err.Error())
}
