package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
	"github.com/rewind-project/rewind/internal/store"
)

// auditTimeout bounds a doctor run. It is far longer than a
// collector's budget because this command is interactive and may be
// pointed at a large tree on purpose.
const auditTimeout = 2 * time.Minute

// newDoctorCommand builds `rewind doctor`.
//
// It has two independent modes. --show-redactions deliberately has no
// store dependency: its whole purpose is to let an operator audit what
// rewind would record *before* trusting it with anything, and routing
// it through a store that refuses to open unless it is root-owned and
// 0700 would make the audit unavailable to exactly the person who
// needs it. --repair is the opposite case: it exists only to act on a
// store that is already suspected corrupt, so it opens one directly.
func newDoctorCommand() *cobra.Command {
	var (
		showRedactions bool
		repair         bool
		configPath     string
		storePath      string
		auditPath      string
		asJSON         bool
	)

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check rewind's health, configuration, and store",
		Long: "With no flags, doctor prints a one-screen verdict: disk space, store\n" +
			"integrity, which collectors work on this machine, and whether the apt\n" +
			"hook and systemd units are installed. --show-redactions instead reports\n" +
			"what a snapshot would and would not record from your config files, and\n" +
			"--repair checks the store for corruption and repairs it. Pass at most\n" +
			"one of --show-redactions or --repair.",
		RunE: func(cmd *cobra.Command, args []string) error {
			switch {
			case showRedactions && repair:
				return fmt.Errorf("doctor: pass exactly one of --show-redactions or --repair")
			case showRedactions:
				return runShowRedactions(cmd.Context(), cmd.OutOrStdout(), configPath, auditPath, asJSON)
			case repair:
				return runRepair(cmd.Context(), cmd.OutOrStdout(), storePath, asJSON)
			default:
				return runDoctorHealth(cmd.Context(), cmd.OutOrStdout(), configPath, storePath, asJSON)
			}
		},
	}

	cmd.Flags().BoolVar(&showRedactions, "show-redactions", false,
		"report, per file, whether its content would be stored and which key names were found")
	cmd.Flags().BoolVar(&repair, "repair", false,
		"if the store is corrupt, quarantine it to store.corrupt.<timestamp> and start a fresh, empty one")
	cmd.Flags().StringVar(&configPath, "config", config.DefaultPath, "path to rewind's configuration file")
	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store (only used by --repair)")
	cmd.Flags().StringVar(&auditPath, "path", "", "audit only this file or directory instead of the configured watch set")
	cmd.Flags().BoolVar(&asJSON, "json", false, "emit the report as JSON")

	return cmd
}

// fileReport is one path's decision, as rendered to an operator.
type fileReport struct {
	Path          string   `json:"path"`
	Type          string   `json:"type"`
	Storage       string   `json:"storage"`
	Reason        string   `json:"reason,omitempty"`
	Mode          string   `json:"mode"`
	UID           string   `json:"uid"`
	GID           string   `json:"gid"`
	Size          int64    `json:"size"`
	RedactedLines int      `json:"redacted_lines"`
	SecretKeys    []string `json:"secret_keys,omitempty"`
	LinkTarget    string   `json:"link_target,omitempty"`
}

// redactionReport is the whole audit.
type redactionReport struct {
	ConfigPath   string       `json:"config_path"`
	ConfigLoaded bool         `json:"config_loaded"`
	Watch        []string     `json:"watch"`
	Deny         []string     `json:"deny"`
	AppRoots     []string     `json:"app_roots"`
	Warnings     []string     `json:"warnings,omitempty"`
	Files        []fileReport `json:"files"`
	Summary      summary      `json:"summary"`
}

type summary struct {
	Content   int `json:"content"`
	Metadata  int `json:"metadata"`
	NotOpened int `json:"not_opened"`
	Secrets   int `json:"secret_keys_found"`
}

func runShowRedactions(ctx context.Context, out io.Writer, configPath, auditPath string, asJSON bool) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		// An unreadable or malformed config is misuse, and the one
		// class of thing rewind exits non-zero for.
		return err
	}
	_, statErr := os.Stat(configPath)
	loaded := statErr == nil

	collector, watch, err := auditCollector(cfg.Configs, auditPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, auditTimeout)
	defer cancel()

	facet, err := collector.Collect(ctx)
	if err != nil {
		return fmt.Errorf("doctor: collect: %w", err)
	}

	report := redactionReport{
		ConfigPath:   configPath,
		ConfigLoaded: loaded,
		Watch:        sanitizeAll(watch),
		Deny:         sanitizeAll(cfg.Configs.Deny),
		AppRoots:     sanitizeAll(cfg.Configs.AppRoots),
		Files:        buildFileReports(facet),
	}
	if len(cfg.Configs.AppRoots) == 0 && auditPath == "" {
		report.Warnings = append(report.Warnings,
			"app_roots: (none configured) — docker-compose files are not being watched. Set configs.app_roots to enable.")
	}
	if facet.Status == model.FacetDegraded {
		report.Warnings = append(report.Warnings, "collection was incomplete: "+redact.SanitizeText(facet.Err))
	}
	for _, f := range report.Files {
		switch f.Storage {
		case model.StorageContent:
			report.Summary.Content++
		case model.StorageMetadata:
			report.Summary.Metadata++
		default:
			report.Summary.NotOpened++
		}
		report.Summary.Secrets += len(f.SecretKeys)
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(report)
	}
	return renderRedactionReport(out, report)
}

// repairReport is the whole of a --repair run: whether the store
// opened, whether a scan found corruption, and what was done about it.
type repairReport struct {
	StorePath     string   `json:"store_path"`
	OpenedOK      bool     `json:"opened_ok"`
	Corrupt       bool     `json:"corrupt"`
	SnapshotCount int      `json:"snapshot_count,omitempty"`
	CorruptIDs    []string `json:"corrupt_snapshot_ids,omitempty"`
	Repaired      bool     `json:"repaired"`
	QuarantinedTo string   `json:"quarantined_to,omitempty"`
	Message       string   `json:"message"`
}

// runRepair is doctor --repair's whole implementation: detect whether
// the store at storePath is readable and, if it opens, whether every
// indexed snapshot reads back cleanly. A store that will not even open
// and a store that opens but fails that scan are both quarantined to
// "<path>.corrupt.<timestamp>" (never deleted, per architecture.md)
// and replaced with a fresh, empty store via the same store.Init every
// other command uses. No data-recovery logic is attempted — this is
// deliberately narrower than the future full-rebuild-from-git
// "--reindex" capability internal/store's own comments reserve that
// name for.
//
// A permission, symlink, or newer-store-format refusal from store.Open
// is left alone: those are configuration problems Init/Open already
// enforce, and quarantining a store to "fix" an operator's own mode
// bits would destroy history for no reason.
func runRepair(ctx context.Context, out io.Writer, storePath string, asJSON bool) error {
	ctx, cancel := context.WithTimeout(ctx, auditTimeout)
	defer cancel()

	report := repairReport{StorePath: storePath}

	st, err := store.Open(storePath)
	switch {
	case err == nil:
		report.OpenedOK = true
		cr, verr := st.Verify(ctx)
		if verr != nil {
			_ = st.Close()
			return fmt.Errorf("doctor: repair: verify: %w", verr)
		}
		report.SnapshotCount = cr.SnapshotCount
		for _, c := range cr.Corrupt {
			report.CorruptIDs = append(report.CorruptIDs, string(c.ID))
		}
		if len(cr.Corrupt) == 0 {
			report.Message = "store is healthy, nothing to repair"
			_ = st.Close()
			return emitRepairReport(out, report, asJSON)
		}
		report.Corrupt = true
		quarantined, qerr := st.Quarantine()
		if qerr != nil {
			return fmt.Errorf("doctor: repair: quarantine: %w", qerr)
		}
		report.QuarantinedTo = quarantined

	case errors.Is(err, fs.ErrNotExist):
		report.Message = "no store found at this path; nothing to repair"
		if _, ierr := store.Init(storePath); ierr != nil {
			return fmt.Errorf("doctor: repair: init: %w", ierr)
		}
		return emitRepairReport(out, report, asJSON)

	case errors.Is(err, store.ErrLooserPermissions), errors.Is(err, store.ErrSymlink), errors.Is(err, store.ErrNewerStore):
		return fmt.Errorf("doctor: repair: %w", err)

	default:
		report.Corrupt = true
		quarantined, qerr := store.QuarantinePath(storePath)
		if qerr != nil {
			return fmt.Errorf("doctor: repair: quarantine: %w", qerr)
		}
		report.QuarantinedTo = quarantined
	}

	if _, ierr := store.Init(storePath); ierr != nil {
		return fmt.Errorf("doctor: repair: reinit: %w", ierr)
	}
	report.Repaired = true
	report.Message = fmt.Sprintf("quarantined the corrupt store to %s and started a fresh one", report.QuarantinedTo)
	return emitRepairReport(out, report, asJSON)
}

func emitRepairReport(out io.Writer, report repairReport, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(report)
	}
	return renderRepairReport(out, report)
}

// renderRepairReport writes --repair's human-readable form.
func renderRepairReport(out io.Writer, r repairReport) error {
	w := &errWriter{w: out}
	w.printf("Store: %s", r.StorePath)
	if !r.Corrupt {
		w.printf(r.Message)
		return w.err
	}
	w.printf("%d snapshot(s), %d corrupt:", r.SnapshotCount, len(r.CorruptIDs))
	for _, id := range r.CorruptIDs {
		w.printf("  %s", id)
	}
	w.printf("Quarantined the old store to %s and started a fresh one.", r.QuarantinedTo)
	w.printf("The corrupt history was not deleted — it's on disk if you need to hand it to someone.")
	return w.err
}

// auditCollector builds the collector the audit runs through, over
// either the configured watch set or a single operator-named path.
func auditCollector(cfg config.Configs, auditPath string) (*collect.ConfigsCollector, []string, error) {
	if auditPath == "" {
		c := collect.NewConfigsCollector(cfg)
		return c, c.WatchedPaths(), nil
	}

	// Auditing a named path means auditing that path and everything
	// under it, and nothing else.
	pattern := strings.TrimRight(auditPath, "/")
	if pattern == "" {
		pattern = "/"
	}
	watch := []string{pattern, pattern + "/**"}
	if pattern == "/" {
		watch = []string{"/**"}
	}
	for _, p := range watch {
		if err := redact.ValidatePattern(p); err != nil {
			return nil, nil, fmt.Errorf("doctor: --path %q: %w", auditPath, err)
		}
	}
	return collect.NewConfigsCollectorFor(cfg, watch), watch, nil
}

// buildFileReports turns the collector's items into per-file rows,
// attaching each file's detected key names from its secret items.
func buildFileReports(facet model.Facet) []fileReport {
	byPath := map[string]*fileReport{}
	var order []string

	for _, it := range facet.Items {
		path, ok := strings.CutPrefix(string(it.Key), model.ConfigFileItemPrefix)
		if !ok {
			continue
		}
		size, _ := strconv.ParseInt(it.Attrs["size"], 10, 64)
		redacted, _ := strconv.Atoi(it.Attrs["redacted_lines"])
		r := &fileReport{
			Path:          redact.SanitizeText(path),
			Type:          it.Attrs["type"],
			Storage:       it.Attrs[model.AttrStorage],
			Reason:        it.Attrs["reason"],
			Mode:          it.Attrs["mode"],
			UID:           it.Attrs["uid"],
			GID:           it.Attrs["gid"],
			Size:          size,
			RedactedLines: redacted,
			LinkTarget:    redact.SanitizeText(it.Attrs["target"]),
		}
		byPath[path] = r
		order = append(order, path)
	}

	// Secret items carry their path and key as attributes; the key is
	// never parsed back out of the ItemKey.
	for _, it := range facet.Items {
		if !strings.HasPrefix(string(it.Key), model.ConfigSecretItemPrefix) {
			continue
		}
		r, ok := byPath[it.Attrs["path"]]
		if !ok {
			continue
		}
		r.SecretKeys = append(r.SecretKeys, redact.SanitizeText(it.Attrs["key"]))
	}

	sort.Strings(order)
	out := make([]fileReport, 0, len(order))
	for _, p := range order {
		sort.Strings(byPath[p].SecretKeys)
		out = append(out, *byPath[p])
	}
	return out
}

func sanitizeAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, redact.SanitizeText(s))
	}
	return out
}

// renderRedactionReport writes the human-readable form. Every string
// in it has already been through SanitizeText: a filename under a
// watched directory is attacker-influenceable, and it reaches a
// terminal through here.
func renderRedactionReport(out io.Writer, r redactionReport) error {
	w := &errWriter{w: out}

	w.printf("Configuration: %s", r.ConfigPath)
	if !r.ConfigLoaded {
		w.printf("  (not found — using built-in defaults)")
	}
	w.printf("")

	w.printf("Watched paths (%d):", len(r.Watch))
	for _, p := range r.Watch {
		w.printf("  %s", p)
	}
	w.printf("")

	w.printf("Denied paths (%d):", len(r.Deny))
	if len(r.Deny) == 0 {
		w.printf("  (none)")
	}
	for _, p := range r.Deny {
		w.printf("  %s", p)
	}
	w.printf("")

	for _, warning := range r.Warnings {
		w.printf("! %s", warning)
	}
	if len(r.Warnings) > 0 {
		w.printf("")
	}

	groups := []struct {
		title   string
		storage string
	}{
		{"STORED AS CONTENT", model.StorageContent},
		{"METADATA ONLY — no content is stored for these", model.StorageMetadata},
		{"NOT OPENED", model.StorageNone},
	}
	for _, g := range groups {
		files := filesWithStorage(r.Files, g.storage)
		w.printf("%s (%d)", g.title, len(files))
		if len(files) == 0 {
			w.printf("  (none)")
		}
		for _, f := range files {
			w.printf("  %s", describeFile(f))
			if len(f.SecretKeys) > 0 {
				w.printf("      key names found (values are never stored): %s", strings.Join(f.SecretKeys, ", "))
			}
		}
		w.printf("")
	}

	w.printf("Summary: %d stored as content, %d metadata only, %d never opened, %d key names recorded.",
		r.Summary.Content, r.Summary.Metadata, r.Summary.NotOpened, r.Summary.Secrets)
	w.printf("No value from any of these files is stored. Paths, modes, owners, sizes,")
	w.printf("key names, and value hashes — that is the whole list.")

	return w.err
}

func describeFile(f fileReport) string {
	var b strings.Builder
	b.WriteString(f.Path)
	b.WriteString("  (")
	b.WriteString(formatBytes(f.Size))
	if f.Mode != "" {
		b.WriteString(", mode " + f.Mode)
	}
	if f.RedactedLines > 0 {
		b.WriteString(", " + strconv.Itoa(f.RedactedLines) + " " + plural(f.RedactedLines, "line", "lines") + " redacted")
	}
	if f.Reason != "" {
		b.WriteString(", " + f.Reason)
	}
	if f.LinkTarget != "" {
		b.WriteString(", " + f.Type + " -> " + f.LinkTarget)
	}
	b.WriteString(")")
	return b.String()
}

func filesWithStorage(files []fileReport, storage string) []fileReport {
	var out []fileReport
	for _, f := range files {
		if f.Storage == storage {
			out = append(out, f)
		}
	}
	return out
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return strconv.FormatInt(n, 10) + " B"
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// errWriter collects the first write error so the renderer does not
// have to check every line.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintf(e.w, format+"\n", args...)
}
