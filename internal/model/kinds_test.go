package model

import (
	"strings"
	"testing"
)

// TestResolve_EveryKindResolvesAtItsBase walks the whole Kinds table
// and asserts the no-condition-matched branch for every entry. This is
// what "coverage of the severity table" actually means: `go tool cover`
// reports 100% of Resolve's statements after two test cases while
// leaving fifty-odd table rows untouched, so the gate has to iterate
// the table itself.
func TestResolve_EveryKindResolvesAtItsBase(t *testing.T) {
	for kind, spec := range Kinds {
		t.Run(string(kind), func(t *testing.T) {
			sev, rev, err := Resolve(kind, neutralSubject(t, spec), Attrs{})
			if err != nil {
				t.Fatalf("Resolve(%q): %v", kind, err)
			}
			if sev != spec.BaseSeverity {
				t.Errorf("severity = %v, want base %v", sev, spec.BaseSeverity)
			}
			if rev != spec.Reversibility {
				t.Errorf("reversibility = %v, want declared %v", rev, spec.Reversibility)
			}
		})
	}
}

// TestKinds_EveryEscalatorFires proves each declared escalator is
// reachable: a condition naming an attribute or subject shape that can
// never occur is a severity rule that fails silently and closed, which
// is the worst way for a security control to be wrong.
func TestKinds_EveryEscalatorFires(t *testing.T) {
	for kind, spec := range Kinds {
		for i, e := range spec.Escalators {
			t.Run(string(kind)+"/escalator", func(t *testing.T) {
				if e.To <= spec.BaseSeverity {
					t.Fatalf("escalator %d: To %v does not exceed base %v — it can never change the answer",
						i, e.To, spec.BaseSeverity)
				}
				subject, attrs := satisfy(t, e.Condition)
				sev, _, err := Resolve(kind, subject, attrs)
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				if sev < e.To {
					t.Errorf("escalator %d (%+v) did not fire: severity = %v, want >= %v",
						i, e.Condition, sev, e.To)
				}
			})
		}
	}
}

// TestKinds_EveryDemotionFires is the same check for reversibility.
func TestKinds_EveryDemotionFires(t *testing.T) {
	for kind, spec := range Kinds {
		for i, d := range spec.Demotions {
			t.Run(string(kind)+"/demotion", func(t *testing.T) {
				if d.To <= spec.Reversibility {
					t.Fatalf("demotion %d: To %v is not more restrictive than declared %v",
						i, d.To, spec.Reversibility)
				}
				subject, attrs := satisfy(t, d.Condition)
				_, rev, err := Resolve(kind, subject, attrs)
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				if rev < d.To {
					t.Errorf("demotion %d (%+v) did not fire: reversibility = %v, want >= %v",
						i, d.Condition, rev, d.To)
				}
			})
		}
	}
}

// neutralSubject returns a subject that fires none of the spec's
// conditions, so Resolve returns the declared base. That is not always
// a nonsense string: a condition written with SubjectGlobNot fires on
// everything *except* its pattern, so the neutral subject for such a
// kind is one that matches it. Getting this wrong is what the firewall
// rule kinds caught on the first run.
func neutralSubject(t *testing.T, spec KindSpec) ItemKey {
	t.Helper()

	subject := ItemKey("no:such:subject")
	for _, c := range conditionsOf(spec) {
		if c.SubjectGlobNot != "" {
			subject = ItemKey(strings.ReplaceAll(c.SubjectGlobNot, "*", "x"))
			break
		}
	}
	for _, c := range conditionsOf(spec) {
		if c.SubjectGlob != "" && matchGlob(c.SubjectGlob, string(subject)) {
			t.Fatalf("no neutral subject exists for this kind: %q matches both a positive and a negative glob", subject)
		}
	}
	return subject
}

// conditionsOf flattens a spec's escalator and demotion conditions.
func conditionsOf(spec KindSpec) []Condition {
	conds := make([]Condition, 0, len(spec.Escalators)+len(spec.Demotions))
	for _, e := range spec.Escalators {
		conds = append(conds, e.Condition)
	}
	for _, d := range spec.Demotions {
		conds = append(conds, d.Condition)
	}
	return conds
}

// satisfy builds the smallest subject and attribute set that makes c
// hold. It fails the test rather than returning something approximate:
// a condition this cannot satisfy is a condition nothing in production
// can satisfy either.
func satisfy(t *testing.T, c Condition) (ItemKey, Attrs) {
	t.Helper()

	subject := ItemKey("unmatched:subject")
	if c.SubjectGlob != "" {
		if strings.Count(c.SubjectGlob, "*") > 2 {
			t.Fatalf("condition %+v: glob is too complex for the fixture builder", c)
		}
		// Replace each '*' with a token that cannot collide with the
		// literal parts of the pattern.
		subject = ItemKey(strings.ReplaceAll(c.SubjectGlob, "*", "x"))
	}
	if c.SubjectGlobNot != "" && matchGlob(c.SubjectGlobNot, string(subject)) {
		t.Fatalf("condition %+v: SubjectGlob and SubjectGlobNot cannot both hold", c)
	}

	attrs := Attrs{}
	switch {
	case c.Attr != "" && c.Equals != "":
		attrs[c.Attr] = c.Equals
	case c.Attr != "" && c.NotEquals != "":
		attrs[c.Attr] = c.NotEquals + "-something-else"
	}
	return subject, attrs
}

// TestResolve_UnknownKind is the guard that keeps a typo in the differ
// from silently producing a zero-valued (low, safe) classification.
func TestResolve_UnknownKind(t *testing.T) {
	if _, _, err := Resolve("no.such.kind", "s", Attrs{}); err == nil {
		t.Fatal("Resolve of an unregistered kind returned no error")
	}
}

func TestMatchGlob(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		s       string
		want    bool
	}{
		{"exact", "fw:ufw:1", "fw:ufw:1", true},
		{"exact mismatch", "fw:ufw:1", "fw:ufw:2", false},
		{"trailing star", "fw:ufw:*", "fw:ufw:12", true},
		{"trailing star empty match", "fw:ufw:*", "fw:ufw:", true},
		{"star does not match a missing prefix", "fw:ufw:*", "fw:nft:1", false},
		// The reason this is not path.Match: '*' must cross '/'.
		{"star crosses slashes", "config:file:*authorized_keys", "config:file:/home/alice/.ssh/authorized_keys", true},
		{"star crosses colons", "identity:*:root", "identity:group:root", true},
		{"leading star", "*sshd_config", "config:file:/etc/ssh/sshd_config", true},
		{"two stars", "config:file:/etc/ssh/*", "config:file:/etc/ssh/sshd_config.d/50.conf", true},
		{"no star, longer subject", "cron:periodic:", "cron:periodic:daily:logrotate", false},
		{"star only", "*", "anything", true},
		{"empty pattern empty string", "", "", true},
		{"empty pattern nonempty string", "", "x", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchGlob(tt.pattern, tt.s); got != tt.want {
				t.Errorf("matchGlob(%q, %q) = %v, want %v", tt.pattern, tt.s, got, tt.want)
			}
		})
	}
}

func TestCondition_Matches(t *testing.T) {
	tests := []struct {
		name    string
		cond    Condition
		subject ItemKey
		attrs   Attrs
		want    bool
	}{
		{"zero condition matches everything", Condition{}, "any", Attrs{}, true},
		{"equals holds", Condition{Attr: "bind_class", Equals: "public"}, "s", Attrs{"bind_class": "public"}, true},
		{"equals fails", Condition{Attr: "bind_class", Equals: "public"}, "s", Attrs{"bind_class": "loopback"}, false},
		{"equals on absent attr fails", Condition{Attr: "bind_class", Equals: "public"}, "s", Attrs{}, false},
		{"not-equals holds", Condition{Attr: "storage", NotEquals: "content"}, "s", Attrs{"storage": "metadata"}, true},
		{"not-equals fails on match", Condition{Attr: "storage", NotEquals: "content"}, "s", Attrs{"storage": "content"}, false},
		// Absence is not evidence: refusing a revert because an
		// attribute is missing would be deciding on no information.
		{"not-equals on absent attr does not hold", Condition{Attr: "storage", NotEquals: "content"}, "s", Attrs{}, false},
		{"subject glob holds", Condition{SubjectGlob: "fw:ufw:*"}, "fw:ufw:3", Attrs{}, true},
		{"subject glob fails", Condition{SubjectGlob: "fw:ufw:*"}, "fw:nft:t:c:0", Attrs{}, false},
		{"negative glob holds when unmatched", Condition{SubjectGlobNot: "fw:ufw:*"}, "fw:nft:t:c:0", Attrs{}, true},
		{"negative glob fails when matched", Condition{SubjectGlobNot: "fw:ufw:*"}, "fw:ufw:3", Attrs{}, false},
		{
			"both fields must hold",
			Condition{Attr: "user", Equals: "root", SubjectGlob: "cron:*"},
			"cron:system:/etc/crontab:0", Attrs{"user": "www-data"}, false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cond.matches(tt.subject, tt.attrs); got != tt.want {
				t.Errorf("matches() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestResolve_HighestEscalatorWins pins the "escalators only ever raise"
// rule, so declaration order in the table cannot change the answer.
func TestResolve_HighestEscalatorWins(t *testing.T) {
	// port.process_changed on a public bind: base medium, escalator high.
	sev, _, err := Resolve(KindPortProcessChanged, "port:tcp:0.0.0.0:6379", Attrs{"bind_class": "public"})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if sev != SeverityHigh {
		t.Errorf("severity = %v, want high", sev)
	}
	sev, _, err = Resolve(KindPortProcessChanged, "port:tcp:127.0.0.1:6379", Attrs{"bind_class": "loopback"})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if sev != SeverityMedium {
		t.Errorf("severity = %v, want medium (base)", sev)
	}
}

// TestResolve_RedactedConfigIsRefused is the .claude/rules/secrets.md
// rule as an executable assertion: a config whose stored bytes are not
// the file's bytes can never be written back, whatever its kind says.
func TestResolve_RedactedConfigIsRefused(t *testing.T) {
	tests := []struct {
		name  string
		attrs Attrs
		want  Reversibility
	}{
		{
			"content stored, nothing redacted",
			Attrs{AttrStorage: StorageContent, AttrRedactedLines: "0"},
			ReversibilitySafe,
		},
		{
			"metadata only",
			Attrs{AttrStorage: StorageMetadata, AttrRedactedLines: "0"},
			ReversibilityRefused,
		},
		{
			"content stored but lines were redacted",
			Attrs{AttrStorage: StorageContent, AttrRedactedLines: "3"},
			ReversibilityRefused,
		},
		{
			"never opened",
			Attrs{AttrStorage: StorageNone},
			ReversibilityRefused,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, rev, err := Resolve(KindConfigModified, "config:file:/etc/nginx/nginx.conf", tt.attrs)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if rev != tt.want {
				t.Errorf("reversibility = %v, want %v", rev, tt.want)
			}
		})
	}
}
