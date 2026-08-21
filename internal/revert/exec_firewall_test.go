package revert

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/rewind-project/rewind/internal/model"
)

// TestFirewallConversionRefusesAmbiguousRules is the test that matters
// most in this file.
//
// ufw's display format and its command syntax are different languages,
// and the mapping between them is only exact for a handful of shapes. A
// converter that guessed at the rest would emit a plausible command
// that opens or closes something other than what the operator saw — on
// a firewall, and behind a confirmation timer that would then dutifully
// keep it. Every case below must refuse rather than produce a command.
func TestFirewallConversionRefusesAmbiguousRules(t *testing.T) {
	cases := []struct {
		name string
		rule string
	}{
		{"the IPv6 half of a rule", "22/tcp (v6) ALLOW IN Anywhere (v6)"},
		{"a named application profile", "Nginx Full (Nginx Full) ALLOW IN Anywhere"},
		{"a rule bound to an interface", "22/tcp on eth0 ALLOW IN Anywhere"},
		{"an outgoing rule", "22/tcp ALLOW OUT Anywhere"},
		{"neither a port nor an address", "Anywhere ALLOW IN Anywhere"},
		{"a hostname rather than an address", "22/tcp ALLOW IN example.com"},
		{"a destination that is not a port", "some-service ALLOW IN Anywhere"},
		{"no action at all", "22/tcp Anywhere"},
		{"empty", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			argv, err := ufwAddArgv(tc.rule)
			if err == nil {
				t.Fatalf("converted an ambiguous rule into %v; it must refuse instead", argv)
			}
			if !errors.Is(err, ErrUnsupported) {
				t.Fatalf("got %v, want ErrUnsupported", err)
			}
			if !strings.Contains(err.Error(), "yourself") {
				t.Fatalf("the refusal does not tell the operator what to do: %q", err)
			}
		})
	}
}

// TestFirewallConversionHandlesTheShapesItClaims is the negative
// control for the test above: without it, a converter that refused
// everything would pass.
func TestFirewallConversionHandlesTheShapesItClaims(t *testing.T) {
	cases := []struct {
		rule string
		want string
	}{
		{"22/tcp ALLOW IN Anywhere", "ufw allow 22/tcp"},
		{"80,443/tcp DENY IN Anywhere", "ufw deny 80,443/tcp"},
		{"6000:6010/udp LIMIT IN Anywhere", "ufw limit 6000:6010/udp"},
		{"22 REJECT IN Anywhere", "ufw reject 22"},
		{"Anywhere DENY IN 10.0.0.0/8", "ufw deny from 10.0.0.0/8"},
		{"22/tcp ALLOW IN 10.0.0.0/8", "ufw allow from 10.0.0.0/8 to any port 22 proto tcp"},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			argv, err := ufwAddArgv(tc.rule)
			if err != nil {
				t.Fatalf("refused a rule it should handle: %v", err)
			}
			if got := strings.Join(argv, " "); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestFirewallDeleteFindsTheRuleByTextNotByNumber proves the safety
// property that makes a ufw delete usable at all.
//
// ufw numbers are positions. The rule this change added was number 2
// when the diff ran; by the time revert executes, an earlier rule has
// gone and it is number 1 — while number 2 is now the rule allowing
// SSH. Deleting by the recorded number would cut the operator off.
func TestFirewallDeleteFindsTheRuleByTextNotByNumber(t *testing.T) {
	h := newFakeHost(t).withBinary("ufw")
	h.answers("ufw status numbered", `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 8080/tcp                   ALLOW IN    Anywhere
[ 2] 22/tcp                     ALLOW IN    Anywhere
`, nil)

	env := &runEnv{host: h}
	if err := ufwDeleteRule(context.Background(), env, "8080/tcp ALLOW IN Anywhere"); err != nil {
		t.Fatalf("ufwDeleteRule: %v", err)
	}
	if !h.ranCommand("ufw --force delete 1") {
		t.Fatalf("deleted the wrong rule; commands run were %v", h.runs)
	}
}

// TestFirewallDeleteRefusesWhenTheRuleIsGone proves that a rule
// something else already removed is reported as drift rather than
// causing a delete of whatever now sits at that position.
func TestFirewallDeleteRefusesWhenTheRuleIsGone(t *testing.T) {
	h := newFakeHost(t).withBinary("ufw")
	h.answers("ufw status numbered", "[ 1] 22/tcp                     ALLOW IN    Anywhere\n", nil)

	err := ufwDeleteRule(context.Background(), &runEnv{host: h}, "8080/tcp ALLOW IN Anywhere")
	if !errors.Is(err, ErrDrift) {
		t.Fatalf("got %v, want ErrDrift", err)
	}
	if h.ranCommand("ufw --force delete") {
		t.Fatal("a rule was deleted even though the one being looked for was gone")
	}
}

// TestFirewallDeleteRefusesAmbiguousDuplicates proves rewind does not
// pick one when it cannot tell which rule its change added.
func TestFirewallDeleteRefusesAmbiguousDuplicates(t *testing.T) {
	h := newFakeHost(t).withBinary("ufw")
	h.answers("ufw status numbered", "[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 22/tcp ALLOW IN Anywhere\n", nil)

	err := ufwDeleteRule(context.Background(), &runEnv{host: h}, "22/tcp ALLOW IN Anywhere")
	if !errors.Is(err, ErrDrift) {
		t.Fatalf("got %v, want ErrDrift", err)
	}
	if h.ranCommand("ufw --force delete") {
		t.Fatal("one of two identical rules was deleted arbitrarily")
	}
}

// TestFirewallRefusesNonUfwBackends proves the kind table's
// ufw-only demotion becomes a real refusal rather than a label.
func TestFirewallRefusesNonUfwBackends(t *testing.T) {
	for _, subject := range []string{"fw:nft:filter:input:0", "fw:ip4:filter:INPUT:2", "fw:raw:iptables"} {
		t.Run(subject, func(t *testing.T) {
			h := newFakeHost(t).withBinary("ufw")
			c := change(t, 1, model.KindFirewallRuleAdded, model.FacetFirewall, subject,
				nil, attrs("rule", "-A INPUT -p tcp --dport 8080 -j ACCEPT"))
			opts, _, _ := testOptions(h, []model.Change{c}, 1)

			plan, err := Prepare(context.Background(), opts)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			if plan.Changes[0].Outcome != OutcomeUnsupported {
				t.Fatalf("outcome %s, want unsupported", plan.Changes[0].Outcome)
			}
		})
	}
}
