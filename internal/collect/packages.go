package collect

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// dpkgQueryFormat asks dpkg-query for one tab-separated record per
// package: name, version, and the want/error/status triple.
const dpkgQueryFormat = "${Package}\t${Version}\t${Status}\n"

// DpkgPackagesCollector collects the installed-package inventory on
// Debian-family systems via dpkg-query, plus snap and flatpak
// inventories when those tools are present on PATH. Items are keyed
// "pkg:<source>:<name>" so the three namespaces never collide. See
// RPMPackagesCollector for the RPM-family counterpart.
type DpkgPackagesCollector struct {
	exec     execFunc
	lookPath lookPathFunc
}

// NewDpkgPackagesCollector returns a DpkgPackagesCollector that shells
// out to the real dpkg-query, snap, and flatpak binaries.
func NewDpkgPackagesCollector() *DpkgPackagesCollector {
	return &DpkgPackagesCollector{exec: realExec, lookPath: exec.LookPath}
}

// Kind identifies this collector's facet as packages.
func (c *DpkgPackagesCollector) Kind() model.FacetKind { return model.FacetPackages }

// Available reports whether dpkg-query is on PATH.
func (c *DpkgPackagesCollector) Available() bool {
	_, err := c.lookPath("dpkg-query")
	return err == nil
}

// Collect gathers dpkg, snap, and flatpak package inventories into one
// packages facet. snap and flatpak are optional: each is included only
// when found on PATH, and a failure in either does not prevent the
// other, or the dpkg inventory, from being reported.
func (c *DpkgPackagesCollector) Collect(ctx context.Context) (model.Facet, error) {
	started := time.Now().UTC()
	var items []model.Item
	var errs []string

	out, err := c.exec(ctx, "dpkg-query", "-W", "-f", dpkgQueryFormat)
	if err != nil {
		errs = append(errs, fmt.Sprintf("dpkg-query: %v", err))
	} else {
		dpkgItems, perr := parseDpkgQuery(out)
		items = append(items, dpkgItems...)
		if perr != nil {
			errs = append(errs, fmt.Sprintf("dpkg-query: %v", perr))
		}
	}

	if _, lerr := c.lookPath("snap"); lerr == nil {
		out, err := c.exec(ctx, "snap", "list")
		if err != nil {
			errs = append(errs, fmt.Sprintf("snap list: %v", err))
		} else {
			items = append(items, parseSnapList(out)...)
		}
	}

	if _, lerr := c.lookPath("flatpak"); lerr == nil {
		out, err := c.exec(ctx, "flatpak", "list", "--columns=application,version,branch,origin")
		if err != nil {
			errs = append(errs, fmt.Sprintf("flatpak list: %v", err))
		} else {
			items = append(items, parseFlatpakList(out)...)
		}
	}

	return buildFacet(model.FacetPackages, items, errs, started), nil
}

// parseDpkgQuery parses dpkgQueryFormat output into items. A line that
// doesn't split into exactly three tab-separated fields is skipped and
// reported back as an error, without discarding the lines already
// parsed.
func parseDpkgQuery(out []byte) ([]model.Item, error) {
	var items []model.Item
	var badLines int
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			badLines++
			continue
		}
		name, version, status := fields[0], fields[1], fields[2]
		items = append(items, model.Item{
			Key: model.ItemKey(fmt.Sprintf("pkg:dpkg:%s", name)),
			Attrs: model.Attrs{
				"source":  "dpkg",
				"version": version,
				"status":  status,
			},
		})
	}
	if err := sc.Err(); err != nil {
		return items, err
	}
	if badLines > 0 {
		return items, fmt.Errorf("%d unparseable dpkg-query line(s)", badLines)
	}
	return items, nil
}

// parseSnapList parses `snap list` output: a header row followed by
// fixed-column rows (Name, Version, Rev, Tracking, Publisher, Notes).
func parseSnapList(out []byte) []model.Item {
	var items []model.Item
	sc := bufio.NewScanner(bytes.NewReader(out))
	headerSkipped := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !headerSkipped {
			headerSkipped = true
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name, version, rev := fields[0], fields[1], fields[2]
		items = append(items, model.Item{
			Key: model.ItemKey(fmt.Sprintf("pkg:snap:%s", name)),
			Attrs: model.Attrs{
				"source":   "snap",
				"version":  version,
				"revision": rev,
			},
		})
	}
	return items
}

// parseFlatpakList parses `flatpak list
// --columns=application,version,branch,origin` output: one
// tab-separated row per app, no header.
func parseFlatpakList(out []byte) []model.Item {
	var items []model.Item
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 4 {
			continue
		}
		appID, version, branch, origin := fields[0], fields[1], fields[2], fields[3]
		items = append(items, model.Item{
			Key: model.ItemKey(fmt.Sprintf("pkg:flatpak:%s", appID)),
			Attrs: model.Attrs{
				"source":  "flatpak",
				"version": version,
				"branch":  branch,
				"origin":  origin,
			},
		})
	}
	return items
}
