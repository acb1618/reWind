// Package hostinfo builds the model.HostInfo attached to every
// snapshot.
//
// Every field is best-effort. A missing or unreadable source (a
// container with no /etc/machine-id, a kernel without the boot_id
// sysctl) yields an empty string for that field, never an error:
// host identity is context for a snapshot, not something worth
// refusing to take one over.
package hostinfo

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/rewind-project/rewind/internal/model"
)

const (
	machineIDPath = "/etc/machine-id"
	bootIDPath    = "/proc/sys/kernel/random/boot_id"
	osReleasePath = "/etc/os-release"
)

type readFileFunc func(path string) ([]byte, error)
type hostnameFunc func() (string, error)
type unameFunc func() (release string, err error)

// Builder collects host metadata through injectable reads, so tests
// never touch the real filesystem or kernel.
type Builder struct {
	readFile readFileFunc
	hostname hostnameFunc
	uname    unameFunc
}

// New returns a Builder backed by the real filesystem, os.Hostname,
// and uname(2).
func New() *Builder {
	return &Builder{readFile: os.ReadFile, hostname: os.Hostname, uname: realUname}
}

// Collect gathers the running host's identity for a snapshot.
func (b *Builder) Collect() model.HostInfo {
	hostname, _ := b.hostname()
	kernel, _ := b.uname()
	return model.HostInfo{
		Hostname:  hostname,
		MachineID: b.readTrimmed(machineIDPath),
		BootID:    b.readTrimmed(bootIDPath),
		OSRelease: b.osReleasePrettyName(),
		Kernel:    kernel,
	}
}

func (b *Builder) readTrimmed(path string) string {
	data, err := b.readFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// osReleasePrettyName extracts PRETTY_NAME from an /etc/os-release-
// shaped file. It is a narrow, purpose-built reader rather than a
// full shell-variable parser: this field is display metadata, not
// something anything downstream branches on.
func (b *Builder) osReleasePrettyName() string {
	data, err := b.readFile(osReleasePath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, value, ok := strings.Cut(line, "=")
		if !ok || name != "PRETTY_NAME" {
			continue
		}
		return strings.Trim(strings.TrimSpace(value), `"`)
	}
	return ""
}

func realUname() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	return charsToString(u.Release[:]), nil
}

func charsToString(b []byte) string {
	i := 0
	for i < len(b) && b[i] != 0 {
		i++
	}
	return string(b[:i])
}
