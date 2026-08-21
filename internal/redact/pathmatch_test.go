package redact

import "testing"

func TestValidatePattern(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		wantErr bool
	}{
		{"plain path", "/etc/hosts", false},
		{"trailing double star", "/etc/nginx/**", false},
		{"interior double star", "/srv/**/docker-compose.yml", false},
		{"segment glob", "/etc/apt/sources.list.d/*.list", false},
		{"y star ml", "/srv/app/docker-compose.y*ml", false},
		{"character class", "/etc/rc[0-6].d", false},

		{"empty", "", true},
		{"relative", "etc/hosts", true},
		{"double star inside a segment", "/etc/ngin**x", true},
		{"double star glued to a name", "/etc/nginx/**conf", true},
		{"dot dot", "/etc/../root/.ssh", true},
		{"malformed class", "/etc/[a-", true},
		{"control character", "/etc/ho\x1bsts", true},
		{"nul byte", "/etc/ho\x00sts", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePattern(tt.pattern)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidatePattern(%q) error = %v, wantErr %v", tt.pattern, err, tt.wantErr)
			}
		})
	}
}

func TestMatcherAllows(t *testing.T) {
	m, err := NewMatcher(
		[]string{"/etc/nginx/**", "/etc/hosts", "/etc/apt/sources.list.d/*.list", "/srv/**/docker-compose.y*ml"},
		[]string{"/etc/nginx/ssl/**", "/etc/nginx/private.conf"},
	)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	tests := []struct {
		path string
		want bool
	}{
		{"/etc/nginx", true},
		{"/etc/nginx/nginx.conf", true},
		{"/etc/nginx/sites-available/default", true},
		{"/etc/nginx/sites-available/deep/nested/vhost.conf", true},
		{"/etc/hosts", true},
		{"/etc/apt/sources.list.d/docker.list", true},
		{"/srv/app/docker-compose.yml", true},
		{"/srv/app/docker-compose.yaml", true},
		{"/srv/a/b/c/docker-compose.yml", true},

		{"/etc/shadow", false},
		{"/etc/hostsfile", false},
		{"/etc/apt/sources.list.d/README", false},
		{"/etc/nginxx/nginx.conf", false},
		{"/srv/app/compose.yml", false},

		// Deny wins over everything.
		{"/etc/nginx/ssl/server.conf", false},
		{"/etc/nginx/ssl", false},
		{"/etc/nginx/private.conf", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := m.Allows(tt.path); got != tt.want {
				t.Fatalf("Allows(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestMatcherDeniesDir(t *testing.T) {
	m, err := NewMatcher(
		[]string{"/etc/nginx/**"},
		[]string{"/etc/nginx/ssl/**", "/etc/nginx/private.conf"},
	)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	tests := []struct {
		dir  string
		want bool
	}{
		{"/etc/nginx/ssl", true},
		{"/etc/nginx/ssl/nested", true},
		{"/etc/nginx", false},
		{"/etc/nginx/sites-available", false},
		// A deny on a single file never prunes a whole directory.
		{"/etc/nginx/private.conf", false},
	}

	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			if got := m.DeniesDir(tt.dir); got != tt.want {
				t.Fatalf("DeniesDir(%q) = %v, want %v", tt.dir, got, tt.want)
			}
		})
	}
}

func TestMatcherMayContain(t *testing.T) {
	m, err := NewMatcher([]string{"/opt/*/conf/**", "/etc/hosts"}, []string{"/opt/bad/**"})
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	tests := []struct {
		dir  string
		want bool
	}{
		{"/opt", true},
		{"/opt/myapp", true},
		{"/opt/myapp/conf", true},
		{"/opt/myapp/conf/sites", true},
		{"/etc", true},
		{"/opt/bad", false},
		{"/var", false},
		{"/opt/myapp/logs", false},
	}

	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			if got := m.MayContain(tt.dir); got != tt.want {
				t.Fatalf("MayContain(%q) = %v, want %v", tt.dir, got, tt.want)
			}
		})
	}
}

func TestMatcherRoots(t *testing.T) {
	m, err := NewMatcher([]string{
		"/etc/nginx/**",
		"/etc/nginx/sites-available/**", // already covered by the line above
		"/etc/hosts",
		"/opt/*/conf/**",
	}, nil)
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	want := []string{"/etc/hosts", "/etc/nginx", "/opt"}
	got := m.Roots()
	if len(got) != len(want) {
		t.Fatalf("Roots() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Roots() = %v, want %v", got, want)
		}
	}
}

func TestNewMatcherRejectsBadPattern(t *testing.T) {
	if _, err := NewMatcher([]string{"/etc/ngin**x"}, nil); err == nil {
		t.Fatal("NewMatcher accepted a pattern with ** inside a segment")
	}
	if _, err := NewMatcher(nil, []string{"relative/path"}); err == nil {
		t.Fatal("NewMatcher accepted a relative deny pattern")
	}
}
