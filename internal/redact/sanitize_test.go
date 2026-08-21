package redact

import "testing"

const repl = string(sanitizeReplacement)

func TestSanitizeText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain text is untouched", "nginx.conf", "nginx.conf"},
		{"unicode is untouched", "café-config.yml", "café-config.yml"},
		{"ansi colour", "a\x1b[31mred", "a" + repl + "[31mred"},
		{"osc sequence", "\x1b]0;title\x07", repl + "]0;title" + repl},
		{"nul", "a\x00b", "a" + repl + "b"},
		{"del", "a\x7fb", "a" + repl + "b"},
		{"c1 control", "a\u009bb", "a" + repl + "b"},
		{"newline cannot forge a row", "a\nb", "a" + repl + "b"},
		{"carriage return cannot rewrite a line", "real\rfake", "real" + repl + "fake"},
		{"tab", "a\tb", "a" + repl + "b"},
		{"line separator", "a\u2028b", "a" + repl + "b"},
		{"paragraph separator", "a\u2029b", "a" + repl + "b"},
		{"invalid utf-8", "a\xffb", "a" + repl + "b"},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SanitizeText(tt.in); got != tt.want {
				t.Fatalf("SanitizeText(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestShannonEntropy(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantMin float64
		wantMax float64
	}{
		{"empty", "", 0, 0},
		{"single repeated byte", "aaaaaaaa", 0, 0.001},
		{"english word", "password", 2.0, 3.0},
		{"random base64", "Zx9KqL2mNpR7vT4wY8bC3dF6gH1jS5aE", 4.5, 5.1},
		{"hex digest", "e3b0c44298fc1c149afbf4c8996fb924", 3.0, 4.01},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shannonEntropy(tt.in)
			if got < tt.wantMin || got > tt.wantMax {
				t.Fatalf("shannonEntropy(%q) = %v, want between %v and %v", tt.in, got, tt.wantMin, tt.wantMax)
			}
		})
	}
}
