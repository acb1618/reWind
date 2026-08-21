package collect

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// portProcessRE extracts the first process name and pid out of `ss`'s
// users:(("name",pid=123,fd=4)) column.
var portProcessRE = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)

// PortsCollector collects listening TCP/UDP sockets via `ss -tulpnH`,
// classifying each bind address as loopback, private, or public —
// that classification drives severity in the diff engine.
type PortsCollector struct {
	exec     execFunc
	lookPath lookPathFunc
}

// NewPortsCollector returns a PortsCollector that shells out to the
// real ss binary.
func NewPortsCollector() *PortsCollector {
	return &PortsCollector{exec: realExec, lookPath: exec.LookPath}
}

// Kind identifies this collector's facet as ports.
func (c *PortsCollector) Kind() model.FacetKind { return model.FacetPorts }

// Available reports whether ss is on PATH.
func (c *PortsCollector) Available() bool {
	_, err := c.lookPath("ss")
	return err == nil
}

// Collect gathers listening sockets into one ports facet.
func (c *PortsCollector) Collect(ctx context.Context) (model.Facet, error) {
	started := time.Now().UTC()
	var errs []string

	out, err := c.exec(ctx, "ss", "-tulpnH")
	if err != nil {
		errs = append(errs, fmt.Sprintf("ss: %v", err))
		return buildFacet(model.FacetPorts, nil, errs, started), nil
	}

	items, perr := parseSSOutput(out)
	if perr != nil {
		errs = append(errs, fmt.Sprintf("ss: %v", perr))
	}

	return buildFacet(model.FacetPorts, items, errs, started), nil
}

// parseSSOutput parses `ss -tulpnH` output (header-less because of
// -H) into port items. A line that doesn't have at least the
// Netid/State/Recv-Q/Send-Q/Local/Peer columns is skipped and
// reported back as an error, without discarding lines already
// parsed.
func parseSSOutput(out []byte) ([]model.Item, error) {
	var items []model.Item
	var badLines int

	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			badLines++
			continue
		}
		proto := strings.ToLower(fields[0])
		localAddr := fields[4]

		addr, port, err := splitAddrPort(localAddr)
		if err != nil {
			badLines++
			continue
		}

		process, pid := "", ""
		if m := portProcessRE.FindStringSubmatch(line); m != nil {
			process, pid = m[1], m[2]
		}

		item := model.Item{
			Key: model.ItemKey(fmt.Sprintf("port:%s:%s:%s", proto, addr, port)),
			Attrs: model.Attrs{
				"proto":      proto,
				"address":    addr,
				"port":       port,
				"bind_class": classifyBindAddr(addr),
				"process":    process,
			},
		}
		if pid != "" {
			item.Meta = model.Meta{"pid": pid}
		}
		items = append(items, item)
	}
	if err := sc.Err(); err != nil {
		return items, err
	}
	if badLines > 0 {
		return items, fmt.Errorf("%d unparseable ss line(s)", badLines)
	}
	return items, nil
}

// splitAddrPort splits ss's "address:port" column, unwrapping the
// brackets ss puts around IPv6 addresses (e.g. "[::]:22").
func splitAddrPort(s string) (addr, port string, err error) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", "", fmt.Errorf("no port separator in %q", s)
	}
	addr, port = s[:i], s[i+1:]
	addr = strings.TrimPrefix(addr, "[")
	addr = strings.TrimSuffix(addr, "]")
	if addr == "" || port == "" {
		return "", "", fmt.Errorf("empty address or port in %q", s)
	}
	return addr, port, nil
}

// classifyBindAddr classifies a bind address as "loopback",
// "public" (the 0.0.0.0/::/* wildcard binds that expose a socket on
// every interface), or "private" (bound to one specific,
// non-loopback address).
func classifyBindAddr(addr string) string {
	switch addr {
	case "0.0.0.0", "::", "*":
		return "public"
	}
	if addr == "127.0.0.1" || addr == "::1" || strings.HasPrefix(addr, "127.") {
		return "loopback"
	}
	return "private"
}
