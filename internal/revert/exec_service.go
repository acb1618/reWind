package revert

import (
	"context"
	"fmt"
	"strings"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// serviceExecutor undoes a change to whether a service is running or
// set to start at boot.
//
// Only the six kinds with an exact inverse are here. A service
// appearing, a service failing, and an enablement that moved between
// systemd's derived states are all in the unsupported table, each with
// its own reason — none of them is a command away from being undone,
// and inventing one would be the guesswork this engine exists to avoid.
type serviceExecutor struct{}

// serviceInverse maps each change kind to the systemctl verb that
// undoes it. This table is the executor: reading it is the whole
// specification of what a service revert does.
var serviceInverse = map[model.ChangeKind]struct {
	verb string
	// text describes the effect, not the command.
	text string
}{
	model.KindServiceStarted:  {"stop", "Stop %s, which was not running before this change."},
	model.KindServiceStopped:  {"start", "Start %s again, which was running before this change."},
	model.KindServiceEnabled:  {"disable", "Stop %s from starting automatically at boot, which it did not do before."},
	model.KindServiceDisabled: {"enable", "Set %s to start automatically at boot again, which it did before."},
	model.KindServiceMasked:   {"unmask", "Allow %s to be started again. Masking it made that impossible."},
	model.KindServiceUnmasked: {"mask", "Block %s from being started, as it was before this change."},
}

// serviceRedo maps a verb back to the verb that undoes it, so a failure
// partway through a set can be unwound.
var serviceRedo = map[string]string{
	"stop": "start", "start": "stop",
	"disable": "enable", "enable": "disable",
	"unmask": "mask", "mask": "unmask",
}

func (serviceExecutor) kinds() []model.ChangeKind {
	out := make([]model.ChangeKind, 0, len(serviceInverse))
	for k := range serviceInverse {
		out = append(out, k)
	}
	return out
}

func (serviceExecutor) prepare(_ context.Context, env *runEnv, c model.Change) (*preparation, error) {
	unit, ok := strings.CutPrefix(string(c.Subject), "unit:")
	if !ok || unit == "" {
		return nil, fmt.Errorf("revert: this change does not name a service")
	}
	if err := checkUnitName(unit); err != nil {
		return nil, err
	}
	inv, ok := serviceInverse[c.Kind]
	if !ok {
		return nil, fmt.Errorf("revert: internal error: no inverse recorded for %s", c.Kind)
	}
	if _, err := env.host.LookPath("systemctl"); err != nil {
		return nil, fmt.Errorf("revert: systemctl is not available on this machine, so rewind cannot change a service here: %w", err)
	}

	safeUnit := redact.SanitizeText(unit)
	prep := &preparation{
		steps: []Step{{
			Kind:        StepCommand,
			Command:     "systemctl " + inv.verb + " " + unit,
			Description: fmt.Sprintf(inv.text, safeUnit),
		}},
	}
	prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
		if err := undo.push(undoOp{
			Op: undoRun, Argv: []string{"systemctl", serviceRedo[inv.verb], unit},
			Describe: fmt.Sprintf("%s %s again", serviceRedo[inv.verb], safeUnit),
		}); err != nil {
			return err
		}
		out, err := env.host.Run(ctx, "systemctl", inv.verb, unit)
		if err != nil {
			return fmt.Errorf("revert: systemctl %s %s: %s: %w", inv.verb, safeUnit, redact.SanitizeText(trimOutput(out)), err)
		}
		return nil
	}
	return prep, nil
}

// checkUnitName refuses a unit name that could be read as something
// other than a unit name.
//
// The name comes off a change record, which under threat A2 is
// untrusted data. There is no shell anywhere in this package, so this
// is not about quoting — it is about a name beginning with a dash being
// read by systemctl as an option, which is how "stop this service"
// becomes something else entirely.
func checkUnitName(unit string) error {
	if strings.HasPrefix(unit, "-") {
		return fmt.Errorf("%w: %q is not a service name rewind will act on", ErrUnsafePath, redact.SanitizeText(unit))
	}
	for _, r := range unit {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == '@', r == '\\', r == ':':
		default:
			return fmt.Errorf("%w: %q is not a service name rewind will act on", ErrUnsafePath, redact.SanitizeText(unit))
		}
	}
	return nil
}
