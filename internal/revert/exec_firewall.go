package revert

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// firewallExecutor undoes a ufw rule change.
//
// Only ufw. The kind table already says as much — a non-ufw firewall
// rule is demoted to risky by ufwOnlyDemotion because "its revert is a
// hand-built command" — and this executor is where that stops being a
// classification and becomes a refusal. An nft or iptables rule reaches
// the store as the text its own tool printed, and turning that back
// into the command that would recreate it is a guess that fails
// quietly on exactly the rules worth getting right.
type firewallExecutor struct{}

func (firewallExecutor) kinds() []model.ChangeKind {
	return []model.ChangeKind{model.KindFirewallRuleAdded, model.KindFirewallRuleRemoved}
}

func (firewallExecutor) prepare(_ context.Context, env *runEnv, c model.Change) (*preparation, error) {
	if !strings.HasPrefix(string(c.Subject), "fw:ufw:") {
		return nil, fmt.Errorf("%w: this rule belongs to %s, and rewind only edits ufw rules for you. The exact command to run by hand is below",
			ErrUnsupported, firewallBackendOf(c.Subject))
	}
	if _, err := env.host.LookPath("ufw"); err != nil {
		return nil, fmt.Errorf("revert: ufw is not installed on this machine: %w", err)
	}

	switch c.Kind {
	case model.KindFirewallRuleAdded:
		rule := attrOf(c.After, "rule")
		if rule == "" {
			return nil, fmt.Errorf("revert: this change does not record the firewall rule that was added")
		}
		safe := redact.SanitizeText(rule)
		// Deleting needs no conversion — the rule is found by its text
		// in ufw's own listing — but putting it back if the delete has
		// to be undone does. Resolving that now means a rule rewind
		// could not re-create is refused before anything is deleted,
		// rather than discovered when the undo is already needed.
		addArgv, err := ufwAddArgv(rule)
		if err != nil {
			return nil, err
		}
		prep := &preparation{steps: []Step{{
			Kind: StepCommand, Command: "ufw delete " + safe,
			Description: fmt.Sprintf("Delete the firewall rule %q, which was not there before this change.", safe),
		}}}
		prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
			if err := undo.push(undoOp{Op: undoRun, Argv: addArgv, Describe: "put the firewall rule " + safe + " back"}); err != nil {
				return err
			}
			return ufwDeleteRule(ctx, env, rule)
		}
		return prep, nil

	default: // KindFirewallRuleRemoved — put the rule back
		rule := attrOf(c.Before, "rule")
		if rule == "" {
			return nil, fmt.Errorf("revert: this change does not record the firewall rule that was removed")
		}
		safe := redact.SanitizeText(rule)
		addArgv, err := ufwAddArgv(rule)
		if err != nil {
			return nil, err
		}
		prep := &preparation{steps: []Step{{
			Kind: StepCommand, Command: strings.Join(addArgv, " "),
			Description: fmt.Sprintf("Put the firewall rule %q back, so the traffic it governs is treated the way it was before.", safe),
		}}}
		prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
			if err := undo.push(undoOp{Op: undoUfwDeleteRule, Rule: rule, Describe: "delete the firewall rule " + safe + " again"}); err != nil {
				return err
			}
			out, err := env.host.Run(ctx, addArgv[0], addArgv[1:]...)
			if err != nil {
				return fmt.Errorf("revert: adding the firewall rule back: %s: %w", redact.SanitizeText(trimOutput(out)), err)
			}
			return nil
		}
		return prep, nil
	}
}

// firewallBackendOf names the firewall a rule belongs to, for the
// refusal message.
func firewallBackendOf(subject model.ItemKey) string {
	parts := strings.Split(string(subject), ":")
	if len(parts) >= 2 && parts[0] == "fw" {
		return redact.SanitizeText(parts[1])
	}
	return "a firewall rewind does not edit"
}

func attrOf(attrs model.Attrs, key string) string {
	if attrs == nil {
		return ""
	}
	return attrs[key]
}

// ufwNumberedRE matches one line of `ufw status numbered`, the same
// shape internal/collect parses on the way in.
var ufwNumberedRE = regexp.MustCompile(`^\[\s*(\d+)\]\s+(.+)$`)

// ufwDeleteRule finds a rule by its text in ufw's current listing and
// deletes it by the number it has right now.
//
// Matching on text rather than on the number recorded in the item key
// is the safety property here. ufw numbers are positions: deleting one
// rule renumbers every rule below it, so a number captured when the
// diff was computed may now belong to a different rule entirely — quite
// possibly the one allowing the SSH session running this command.
func ufwDeleteRule(ctx context.Context, env *runEnv, rule string) error {
	out, err := env.host.Run(ctx, "ufw", "status", "numbered")
	if err != nil {
		return fmt.Errorf("revert: reading the current firewall rules: %s: %w", redact.SanitizeText(trimOutput(out)), err)
	}

	var matches []string
	for _, line := range strings.Split(string(out), "\n") {
		m := ufwNumberedRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		if normalizeRule(m[2]) == normalizeRule(rule) {
			matches = append(matches, m[1])
		}
	}

	switch len(matches) {
	case 0:
		return fmt.Errorf("%w: the firewall rule %q is no longer there, so something else has already changed it",
			ErrDrift, redact.SanitizeText(rule))
	case 1:
	default:
		return fmt.Errorf("%w: the firewall has %d identical copies of %q, and rewind cannot tell which one this change added",
			ErrDrift, len(matches), redact.SanitizeText(rule))
	}

	if _, err := strconv.Atoi(matches[0]); err != nil {
		return fmt.Errorf("revert: the firewall listing gave an unusable rule number")
	}
	out, err = env.host.Run(ctx, "ufw", "--force", "delete", matches[0])
	if err != nil {
		return fmt.Errorf("revert: deleting the firewall rule: %s: %w", redact.SanitizeText(trimOutput(out)), err)
	}
	return nil
}

func normalizeRule(s string) string { return strings.Join(strings.Fields(s), " ") }

// ufwAddArgv turns a rule as `ufw status` displays it into the command
// that would create it, and refuses anything it cannot convert exactly.
//
// The refusal is the point. ufw's display format and its command syntax
// are different languages, and the mapping is only unambiguous for a
// handful of common shapes. A converter that guessed at the rest would
// produce a plausible-looking command that opens or closes the wrong
// thing — so anything outside those shapes stops here and the operator
// gets the listing text and writes the rule themselves.
func ufwAddArgv(rule string) ([]string, error) {
	fields := strings.Fields(rule)
	refuse := func(why string) ([]string, error) {
		return nil, fmt.Errorf("%w: %s. Add it back yourself with the ufw command you originally used; the rule read %q",
			ErrUnsupported, why, redact.SanitizeText(rule))
	}

	if strings.Contains(rule, "(v6)") {
		return refuse("this is the IPv6 half of a rule, and ufw creates both halves from one command — putting the IPv4 rule back re-creates this one")
	}
	if strings.Contains(rule, "(") {
		return refuse("this rule came from a named application profile, and the profile's name is not something rewind can reconstruct from the listing")
	}
	if strings.Contains(strings.ToLower(rule), " on ") {
		return refuse("this rule is tied to a specific network interface, which the listing does not spell out well enough to rebuild")
	}

	// The listing is "<destination> <ACTION> <DIRECTION> <source>".
	idx := -1
	var action string
	for i, f := range fields {
		switch strings.ToUpper(f) {
		case "ALLOW", "DENY", "REJECT", "LIMIT":
			idx, action = i, strings.ToLower(f)
		}
		if idx >= 0 {
			break
		}
	}
	if idx < 1 || idx+1 >= len(fields) {
		return refuse("rewind cannot read this rule's shape from the listing")
	}
	if strings.ToUpper(fields[idx+1]) != "IN" {
		return refuse("this rule governs outgoing traffic, and rewind only rebuilds incoming rules")
	}

	dest := strings.Join(fields[:idx], " ")
	source := strings.Join(fields[idx+2:], " ")
	if dest == "" || source == "" {
		return refuse("rewind cannot read this rule's shape from the listing")
	}

	anywhereSource := strings.EqualFold(source, "Anywhere")
	switch {
	case anywhereSource && strings.EqualFold(dest, "Anywhere"):
		return refuse("this rule names neither a port nor an address, so rewind cannot tell what it was for")

	case anywhereSource:
		// "22/tcp ALLOW IN Anywhere" -> ufw allow 22/tcp
		if err := checkUfwPortSpec(dest); err != nil {
			return refuse(err.Error())
		}
		return []string{"ufw", action, dest}, nil

	case strings.EqualFold(dest, "Anywhere"):
		// "Anywhere DENY IN 10.0.0.0/8" -> ufw deny from 10.0.0.0/8
		if err := checkUfwAddress(source); err != nil {
			return refuse(err.Error())
		}
		return []string{"ufw", action, "from", source}, nil

	default:
		// "22/tcp ALLOW IN 10.0.0.0/8"
		//   -> ufw allow from 10.0.0.0/8 to any port 22 proto tcp
		if err := checkUfwAddress(source); err != nil {
			return refuse(err.Error())
		}
		port, proto, ok := strings.Cut(dest, "/")
		if !ok {
			return refuse("this rule's port does not say which protocol it covers")
		}
		if err := checkUfwPortSpec(dest); err != nil {
			return refuse(err.Error())
		}
		return []string{"ufw", action, "from", source, "to", "any", "port", port, "proto", proto}, nil
	}
}

// ufwPortRE matches a port or port range or comma list, optionally with
// a protocol: "22", "80,443/tcp", "6000:6010/udp".
var ufwPortRE = regexp.MustCompile(`^[0-9]+(([,:])[0-9]+)*(/(tcp|udp))?$`)

func checkUfwPortSpec(s string) error {
	if !ufwPortRE.MatchString(s) {
		return fmt.Errorf("%q is not a plain port or port range", redact.SanitizeText(s))
	}
	return nil
}

// ufwAddressRE matches an IPv4 or IPv6 address or network, and nothing
// else. A hostname is deliberately not accepted: resolving one would
// mean a name lookup, which this binary does not do.
var ufwAddressRE = regexp.MustCompile(`^[0-9a-fA-F:.]+(/[0-9]{1,3})?$`)

func checkUfwAddress(s string) error {
	if !ufwAddressRE.MatchString(s) {
		return fmt.Errorf("%q is not a plain address or network", redact.SanitizeText(s))
	}
	return nil
}
