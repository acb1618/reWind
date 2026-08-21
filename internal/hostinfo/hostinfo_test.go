package hostinfo

import (
	"errors"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

func TestCollect(t *testing.T) {
	tests := []struct {
		name     string
		readFile readFileFunc
		hostname hostnameFunc
		uname    unameFunc
		want     model.HostInfo
	}{
		{
			name: "all sources present",
			readFile: func(path string) ([]byte, error) {
				switch path {
				case machineIDPath:
					return []byte("abc123\n"), nil
				case bootIDPath:
					return []byte("def456\n"), nil
				case osReleasePath:
					return []byte("NAME=Ubuntu\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\nVERSION_ID=\"24.04\"\n"), nil
				default:
					return nil, errors.New("unexpected path")
				}
			},
			hostname: func() (string, error) { return "web1", nil },
			uname:    func() (string, error) { return "6.8.0-generic", nil },
			want: model.HostInfo{
				Hostname:  "web1",
				MachineID: "abc123",
				BootID:    "def456",
				OSRelease: "Ubuntu 24.04 LTS",
				Kernel:    "6.8.0-generic",
			},
		},
		{
			name: "every source missing degrades to empty fields, never an error",
			readFile: func(string) ([]byte, error) {
				return nil, errors.New("not found")
			},
			hostname: func() (string, error) { return "", errors.New("no hostname") },
			uname:    func() (string, error) { return "", errors.New("uname unavailable") },
			want:     model.HostInfo{},
		},
		{
			name: "os-release without PRETTY_NAME yields empty OSRelease",
			readFile: func(path string) ([]byte, error) {
				if path == osReleasePath {
					return []byte("NAME=Alpine\nVERSION_ID=3.20\n"), nil
				}
				return nil, errors.New("not found")
			},
			hostname: func() (string, error) { return "box", nil },
			uname:    func() (string, error) { return "", nil },
			want:     model.HostInfo{Hostname: "box"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &Builder{readFile: tt.readFile, hostname: tt.hostname, uname: tt.uname}
			got := b.Collect()
			if got != tt.want {
				t.Fatalf("Collect() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
