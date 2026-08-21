package model

import (
	"encoding/json"
	"testing"
)

func TestSeverityJSONRoundTrip(t *testing.T) {
	tests := []struct {
		sev  Severity
		want string
	}{
		{SeverityLow, `"low"`},
		{SeverityMedium, `"medium"`},
		{SeverityHigh, `"high"`},
		{SeverityCritical, `"critical"`},
	}
	for _, tt := range tests {
		got, err := json.Marshal(tt.sev)
		if err != nil {
			t.Fatalf("Marshal(%v): %v", tt.sev, err)
		}
		if string(got) != tt.want {
			t.Errorf("Marshal(%v) = %s, want %s", tt.sev, got, tt.want)
		}
		var back Severity
		if err := json.Unmarshal(got, &back); err != nil {
			t.Fatalf("Unmarshal(%s): %v", got, err)
		}
		if back != tt.sev {
			t.Errorf("round trip: got %v, want %v", back, tt.sev)
		}
	}
}

func TestSeverityUnmarshal_Unknown(t *testing.T) {
	var s Severity
	if err := json.Unmarshal([]byte(`"bogus"`), &s); err == nil {
		t.Fatalf("expected an error for an unknown severity string")
	}
}

func TestReversibilityJSONRoundTrip(t *testing.T) {
	tests := []struct {
		rev  Reversibility
		want string
	}{
		{ReversibilitySafe, `"safe"`},
		{ReversibilityRisky, `"risky"`},
		{ReversibilityRefused, `"refused"`},
	}
	for _, tt := range tests {
		got, err := json.Marshal(tt.rev)
		if err != nil {
			t.Fatalf("Marshal(%v): %v", tt.rev, err)
		}
		if string(got) != tt.want {
			t.Errorf("Marshal(%v) = %s, want %s", tt.rev, got, tt.want)
		}
		var back Reversibility
		if err := json.Unmarshal(got, &back); err != nil {
			t.Fatalf("Unmarshal(%s): %v", got, err)
		}
		if back != tt.rev {
			t.Errorf("round trip: got %v, want %v", back, tt.rev)
		}
	}
}

func TestReversibilityUnmarshal_Unknown(t *testing.T) {
	var r Reversibility
	if err := json.Unmarshal([]byte(`"bogus"`), &r); err == nil {
		t.Fatalf("expected an error for an unknown reversibility string")
	}
}
