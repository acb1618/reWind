package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// systemctlUnit is one row of `systemctl list-units --type=service
// --all -o json`.
type systemctlUnit struct {
	Unit   string `json:"unit"`
	Load   string `json:"load"`
	Active string `json:"active"`
	Sub    string `json:"sub"`
}

// systemctlUnitFile is one row of `systemctl list-unit-files
// --type=service -o json`.
type systemctlUnitFile struct {
	UnitFile string `json:"unit_file"`
	State    string `json:"state"`
}

// serviceAttrKeys are the attribute keys every services item carries,
// so that items merged from only one of the two systemctl sources
// still have a stable, complete Attrs shape.
var serviceAttrKeys = []string{"load", "active", "sub", "enabled"}

// ServicesCollector collects systemd service state: runtime state
// (active/sub/load) from `systemctl list-units`, merged with
// enablement (enabled/disabled/masked/static/...) from `systemctl
// list-unit-files`, keyed by unit name.
type ServicesCollector struct {
	exec     execFunc
	lookPath lookPathFunc
}

// NewServicesCollector returns a ServicesCollector that shells out to
// the real systemctl binary.
func NewServicesCollector() *ServicesCollector {
	return &ServicesCollector{exec: realExec, lookPath: exec.LookPath}
}

// Kind identifies this collector's facet as services.
func (c *ServicesCollector) Kind() model.FacetKind { return model.FacetServices }

// Available reports whether systemctl is on PATH.
func (c *ServicesCollector) Available() bool {
	_, err := c.lookPath("systemctl")
	return err == nil
}

// Collect merges systemd's runtime unit state with its unit-file
// enablement state into one services facet.
func (c *ServicesCollector) Collect(ctx context.Context) (model.Facet, error) {
	started := time.Now().UTC()
	var errs []string
	merged := make(map[string]model.Attrs)

	unitsOut, err := c.exec(ctx, "systemctl", "list-units", "--type=service", "--all", "-o", "json")
	if err != nil {
		errs = append(errs, fmt.Sprintf("systemctl list-units: %v", err))
	} else {
		var units []systemctlUnit
		if perr := json.Unmarshal(unitsOut, &units); perr != nil {
			errs = append(errs, fmt.Sprintf("systemctl list-units: %v", perr))
		}
		for _, u := range units {
			attrs := attrsFor(merged, u.Unit)
			attrs["load"] = u.Load
			attrs["active"] = u.Active
			attrs["sub"] = u.Sub
		}
	}

	filesOut, err := c.exec(ctx, "systemctl", "list-unit-files", "--type=service", "-o", "json")
	if err != nil {
		errs = append(errs, fmt.Sprintf("systemctl list-unit-files: %v", err))
	} else {
		var files []systemctlUnitFile
		if perr := json.Unmarshal(filesOut, &files); perr != nil {
			errs = append(errs, fmt.Sprintf("systemctl list-unit-files: %v", perr))
		}
		for _, uf := range files {
			attrs := attrsFor(merged, uf.UnitFile)
			attrs["enabled"] = uf.State
		}
	}

	items := make([]model.Item, 0, len(merged))
	for name, attrs := range merged {
		for _, k := range serviceAttrKeys {
			if _, ok := attrs[k]; !ok {
				attrs[k] = ""
			}
		}
		items = append(items, model.Item{Key: model.ItemKey(fmt.Sprintf("unit:%s", name)), Attrs: attrs})
	}

	return buildFacet(model.FacetServices, items, errs, started), nil
}

// attrsFor returns the Attrs map for name, creating it if this is the
// first source to mention that unit.
func attrsFor(m map[string]model.Attrs, name string) model.Attrs {
	attrs, ok := m[name]
	if !ok {
		attrs = model.Attrs{}
		m[name] = attrs
	}
	return attrs
}
