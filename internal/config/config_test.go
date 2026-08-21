package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestLoadMissingFileReturnsDefaults(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "absent.toml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Default()
	if got.Configs.MaxFileBytes != want.Configs.MaxFileBytes ||
		got.Configs.MaxTotalBytes != want.Configs.MaxTotalBytes ||
		got.Configs.MaxDepth != want.Configs.MaxDepth ||
		got.Configs.MaxFiles != want.Configs.MaxFiles {
		t.Fatalf("Load of a missing file = %+v, want defaults %+v", got.Configs, want.Configs)
	}
	if len(got.Configs.AppRoots) != 0 {
		t.Fatalf("AppRoots defaults to %v, want empty — guessing at app roots is a privacy problem", got.Configs.AppRoots)
	}
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
		check   func(t *testing.T, c Config)
	}{
		{
			name: "full config",
			body: `
[configs]
watch = ["/opt/myapp/conf/**"]
deny = ["/etc/nginx/ssl/**"]
app_roots = ["/srv"]
max_file_bytes = 2048
max_total_bytes = 4096
max_depth = 3
max_files = 10
`,
			check: func(t *testing.T, c Config) {
				if len(c.Configs.Watch) != 1 || c.Configs.Watch[0] != "/opt/myapp/conf/**" {
					t.Errorf("Watch = %v", c.Configs.Watch)
				}
				if len(c.Configs.Deny) != 1 || c.Configs.Deny[0] != "/etc/nginx/ssl/**" {
					t.Errorf("Deny = %v", c.Configs.Deny)
				}
				if c.Configs.MaxFileBytes != 2048 || c.Configs.MaxDepth != 3 {
					t.Errorf("caps = %+v", c.Configs)
				}
			},
		},
		{
			name: "partial config keeps defaults for the rest",
			body: "[configs]\ndeny = [\"/etc/nginx/ssl/**\"]\n",
			check: func(t *testing.T, c Config) {
				if c.Configs.MaxFileBytes != DefaultMaxFileBytes {
					t.Errorf("MaxFileBytes = %d, want the default %d", c.Configs.MaxFileBytes, DefaultMaxFileBytes)
				}
			},
		},
		{
			name: "empty file is the defaults",
			body: "",
			check: func(t *testing.T, c Config) {
				if c.Configs.MaxFiles != DefaultMaxFiles {
					t.Errorf("MaxFiles = %d, want %d", c.Configs.MaxFiles, DefaultMaxFiles)
				}
			},
		},

		{name: "malformed toml", body: "[configs\nwatch = ", wantErr: "parse"},
		{name: "relative watch glob", body: "[configs]\nwatch = [\"etc/nginx/**\"]\n", wantErr: "must be absolute"},
		{name: "double star inside a segment", body: "[configs]\ndeny = [\"/etc/ngin**x\"]\n", wantErr: "only legal as a whole segment"},
		{name: "dot dot in a deny glob", body: "[configs]\ndeny = [\"/etc/../root\"]\n", wantErr: "must not contain"},
		{name: "relative app root", body: "[configs]\napp_roots = [\"srv\"]\n", wantErr: "must be absolute"},
		{name: "zero file cap", body: "[configs]\nmax_file_bytes = 0\n", wantErr: "max_file_bytes must be positive"},
		{name: "negative depth", body: "[configs]\nmax_depth = -1\n", wantErr: "max_depth must be positive"},
		{name: "zero total cap", body: "[configs]\nmax_total_bytes = 0\n", wantErr: "max_total_bytes must be positive"},
		{name: "zero file count", body: "[configs]\nmax_files = 0\n", wantErr: "max_files must be positive"},
		{
			name: "daemon section overrides fsevent timings",
			body: "[daemon]\nfsevent_debounce = \"45s\"\nfsevent_ceiling = \"10m\"\n",
			check: func(t *testing.T, c Config) {
				if c.Daemon.FSEventDebounce != 45*time.Second {
					t.Errorf("FSEventDebounce = %s, want 45s", c.Daemon.FSEventDebounce)
				}
				if c.Daemon.FSEventCeiling != 10*time.Minute {
					t.Errorf("FSEventCeiling = %s, want 10m", c.Daemon.FSEventCeiling)
				}
			},
		},
		{name: "zero debounce", body: "[daemon]\nfsevent_debounce = \"0s\"\n", wantErr: "fsevent_debounce must be positive"},
		{name: "zero ceiling", body: "[daemon]\nfsevent_ceiling = \"0s\"\n", wantErr: "fsevent_ceiling must be positive"},
		{
			name:    "ceiling below debounce",
			body:    "[daemon]\nfsevent_debounce = \"1m\"\nfsevent_ceiling = \"30s\"\n",
			wantErr: "fsevent_ceiling must be at least daemon.fsevent_debounce",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Load(writeConfig(t, tt.body))
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("Load: expected an error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Load error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if tt.check != nil {
				tt.check(t, got)
			}
		})
	}
}
