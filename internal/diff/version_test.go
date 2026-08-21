package diff

import "testing"

// TestCompareDebianVersion covers the cases that decide whether a
// change reads as an upgrade or a downgrade. Getting the direction
// wrong turns a LOW change into a HIGH one and sends an operator
// chasing an attack that did not happen, so the tilde and epoch rules
// matter more here than their obscurity suggests.
func TestCompareDebianVersion(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want int
	}{
		{"equal", "1.0", "1.0", 0},
		{"simple ordering", "1.0", "1.1", -1},
		{"simple ordering reversed", "1.1", "1.0", 1},
		{"numeric not lexical", "1.9", "1.10", -1},
		{"leading zeros are ignored", "1.007", "1.7", 0},
		// The tilde rule: '~' sorts before everything, including the
		// end of a string, which is what makes it a pre-release marker.
		{"a tilde sorts before the release", "1.0~rc1", "1.0", -1},
		{"a tilde sorts before an empty remainder", "1.0~", "1.0", -1},
		{"tildes among themselves", "1.0~beta1", "1.0~rc1", -1},
		// An epoch outranks everything after it, which is the whole
		// reason epochs exist.
		{"an epoch outranks the upstream version", "1:1.0", "2.0", 1},
		{"equal epochs fall through", "1:1.0", "1:2.0", -1},
		{"an absent epoch is zero", "0:1.0", "1.0", 0},
		{"revisions are compared last", "1.0-1", "1.0-2", -1},
		{"upstream outranks revision", "1.1-1", "1.0-9", 1},
		{"a missing revision sorts first", "1.0", "1.0-1", -1},
		{"letters sort before other characters", "1.0a", "1.0+", -1},
		{"real debian versions", "2:9.0.1378-2", "2:9.0.1400-1", -1},
		{"a longer version with the same prefix", "1.0", "1.0.1", -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := compareDebianVersion(tt.a, tt.b); got != tt.want {
				t.Errorf("compareDebianVersion(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
			// Antisymmetry, which the classifier relies on to tell an
			// upgrade from a downgrade.
			if got := compareDebianVersion(tt.b, tt.a); got != -tt.want {
				t.Errorf("compareDebianVersion(%q, %q) = %d, want %d (not antisymmetric)", tt.b, tt.a, got, -tt.want)
			}
		})
	}
}

func TestCompareVersions_OnlyDpkgIsOrderable(t *testing.T) {
	tests := []struct {
		name   string
		source string
		wantOK bool
	}{
		{"dpkg versions follow debian policy", "dpkg", true},
		// A snap's version is an arbitrary upstream string; its
		// revision is the monotonic counter, handled separately.
		{"snap versions are not orderable", "snap", false},
		// flatpak and rpm need libsolv-grade logic rewind does not
		// ship. Saying "the version changed" is honest; guessing is not.
		{"flatpak versions are not orderable", "flatpak", false},
		{"an unknown source is not orderable", "rpm", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := compareVersions(tt.source, "1.0", "2.0"); ok != tt.wantOK {
				t.Errorf("compareVersions(%q, ...) orderable = %v, want %v", tt.source, ok, tt.wantOK)
			}
		})
	}
}

func TestCompareRevisions(t *testing.T) {
	tests := []struct {
		name   string
		a, b   string
		want   int
		wantOK bool
	}{
		{"forward", "1800", "1974", -1, true},
		{"backward", "1974", "1800", 1, true},
		{"equal", "1974", "1974", 0, true},
		{"numeric not lexical", "9", "10", -1, true},
		{"a non-numeric revision is not orderable", "x1", "x2", 0, false},
		{"an empty revision is not orderable", "", "1", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := compareRevisions(tt.a, tt.b)
			if ok != tt.wantOK {
				t.Fatalf("orderable = %v, want %v", ok, tt.wantOK)
			}
			if ok && got != tt.want {
				t.Errorf("compareRevisions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}
