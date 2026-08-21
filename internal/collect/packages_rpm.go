package collect

import (
	"context"
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

// RPMPackagesCollector is a stub for RPM-family systems (Fedora, RHEL,
// openSUSE, ...).
//
// TODO(rpm): implement via `rpm -qa --qf` for the installed inventory,
// mirroring DpkgPackagesCollector's item shape ("pkg:rpm:<name>" with
// version/status attrs), plus snap/flatpak detection reused as-is.
//
// Available always returns false, so Run never calls Collect on this
// system family; Collect still returns an explicit error rather than
// an empty facet, so a caller that does invoke it directly gets a
// clear "not implemented" signal instead of a silently-empty result.
type RPMPackagesCollector struct{}

// NewRPMPackagesCollector returns the not-yet-implemented RPM
// packages collector.
func NewRPMPackagesCollector() *RPMPackagesCollector {
	return &RPMPackagesCollector{}
}

// Kind identifies this collector's facet as packages.
func (c *RPMPackagesCollector) Kind() model.FacetKind { return model.FacetPackages }

// Available always returns false: RPM support is not implemented yet.
func (c *RPMPackagesCollector) Available() bool { return false }

// Collect is not implemented. See the TODO on RPMPackagesCollector.
func (c *RPMPackagesCollector) Collect(ctx context.Context) (model.Facet, error) {
	return model.Facet{}, fmt.Errorf("collect: rpm packages collector not implemented")
}
