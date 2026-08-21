package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/spf13/cobra"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

// newShowCommand builds `rewind show`.
func newShowCommand() *cobra.Command {
	var (
		storePath string
		asJSON    bool
	)

	cmd := &cobra.Command{
		Use:   "show <snapshot-id>",
		Short: "Show what one snapshot recorded",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runShow(cmd.Context(), cmd.OutOrStdout(), storePath, model.SnapshotID(args[0]), asJSON)
		},
	}

	cmd.Flags().StringVar(&storePath, "store", store.DefaultPath, "path to rewind's store")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print machine-readable JSON instead of a summary")

	return cmd
}

// showSummary is a human-scale view of one snapshot: enough to orient
// an operator without dumping every recorded item to a terminal.
type showSummary struct {
	ID      model.SnapshotID `json:"id"`
	Parent  model.SnapshotID `json:"parent,omitempty"`
	TakenAt string           `json:"taken_at"`
	Trigger model.Trigger    `json:"trigger"`
	Label   string           `json:"label,omitempty"`
	Facets  []facetSummary   `json:"facets"`
}

type facetSummary struct {
	Kind   model.FacetKind   `json:"kind"`
	Status model.FacetStatus `json:"status"`
	Items  int               `json:"items"`
}

func runShow(ctx context.Context, out io.Writer, storePath string, id model.SnapshotID, asJSON bool) error {
	st, err := store.Open(storePath)
	if err != nil {
		return fmt.Errorf("show: open store: %w", err)
	}
	defer func() { _ = st.Close() }()

	snap, err := st.Get(ctx, id)
	if err != nil {
		return fmt.Errorf("show: %w", err)
	}

	summary := showSummary{
		ID:      snap.ID,
		Parent:  snap.Parent,
		TakenAt: snap.TakenAt.Local().Format("2006-01-02 15:04:05"),
		Trigger: snap.Trigger,
		Label:   snap.Label,
	}
	var kinds []string
	for k := range snap.Facets {
		kinds = append(kinds, string(k))
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		f := snap.Facets[model.FacetKind(k)]
		summary.Facets = append(summary.Facets, facetSummary{Kind: f.Kind, Status: f.Status, Items: len(f.Items)})
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(summary)
	}

	w := &errWriter{w: out}
	w.printf("Snapshot %s", summary.ID)
	w.printf("Taken %s, trigger %s", summary.TakenAt, summary.Trigger)
	if summary.Label != "" {
		w.printf("Label: %s", summary.Label)
	}
	if summary.Parent != "" {
		w.printf("Previous snapshot: %s", summary.Parent)
	}
	w.printf("")
	for _, f := range summary.Facets {
		switch f.Status {
		case model.FacetOK:
			w.printf("  %-9s %d recorded", f.Kind, f.Items)
		case model.FacetDegraded:
			w.printf("  %-9s %d recorded (collection was incomplete)", f.Kind, f.Items)
		default:
			w.printf("  %-9s not available on this system", f.Kind)
		}
	}
	w.printf("")
	w.printf("Run `rewind diff --between %s,<other-id>` to see what changed against another snapshot.", summary.ID)
	return w.err
}
