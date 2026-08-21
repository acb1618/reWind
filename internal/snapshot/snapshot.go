// Package snapshot is the one place every trigger path shares: it
// turns "run the collectors" into a persisted model.Snapshot. Collect
// -> assemble -> store.Put, in that order, for interval, apt,
// fsevent, manual, and wrap triggers alike.
package snapshot

import (
	"context"
	"fmt"
	"time"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/hostinfo"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/store"
)

// hostBuilder is package-level rather than per-call: it holds no
// state of its own and every field it reads is a fixed system path,
// so there is nothing to gain from reconstructing it per Take.
var hostBuilder = hostinfo.New()

// Collectors returns the fixed set of collectors a full snapshot
// runs. It is exported so callers that need the same set for a
// narrower purpose (the daemon's fsevent watch roots, for instance)
// build it the same way Take does rather than drifting from it.
func Collectors(cfg config.Configs) []collect.Collector {
	return []collect.Collector{
		collect.NewDpkgPackagesCollector(),
		collect.NewRPMPackagesCollector(),
		collect.NewServicesCollector(),
		collect.NewPortsCollector(),
		collect.NewFirewallCollector(),
		collect.NewCronCollector(),
		collect.NewIdentityCollector(),
		collect.NewConfigsCollector(cfg),
	}
}

// Take runs every collector, assembles the result into a full
// model.Snapshot, and persists it via st.Put. It is the only place
// internal/store is called from a trigger path.
//
// Take itself does not decide what happens on failure — collectors
// degrade rather than fail per internal/collect's own contract, and
// any error Take returns is a store-level failure (lock timeout, a
// corrupt store) for the caller to log and swallow per the daemon's
// failure posture. Take never partially writes: store.Put is atomic.
func Take(ctx context.Context, st *store.Store, cfg config.Config, trigger model.Trigger, label string) (model.SnapshotID, error) {
	id, _, err := TakeAndReport(ctx, st, cfg, trigger, label)
	return id, err
}

// TakeAndReport is Take, additionally returning the facets it observed.
//
// It exists for internal/revert, whose drift check needs to compare the
// machine's current state against what a set of changes recorded. That
// state is exactly what the pre-revert snapshot just collected, and a
// revert has to take that snapshot anyway — so handing the facets back
// means an apply runs every collector once rather than twice, and
// compares against the same observation it recorded as recoverable.
func TakeAndReport(ctx context.Context, st *store.Store, cfg config.Config, trigger model.Trigger, label string) (model.SnapshotID, map[model.FacetKind]model.Facet, error) {
	facets := collect.Run(ctx, Collectors(cfg.Configs), collect.DefaultTimeout)

	snap := model.Snapshot{
		TakenAt:   time.Now().UTC(),
		Trigger:   trigger,
		Label:     label,
		Host:      hostBuilder.Collect(),
		SchemaVer: model.SchemaVersion,
		Facets:    facets,
	}

	id, err := st.Put(ctx, snap)
	if err != nil {
		return "", nil, fmt.Errorf("snapshot: take: %w", err)
	}
	return id, facets, nil
}
