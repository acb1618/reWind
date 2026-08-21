package revert

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// The paths and key prefixes whose change could cut an operator off
// from the machine they are changing.
//
// The set is deliberately generous. Over-guarding costs an operator one
// extra command; under-guarding costs them the box. Anything that
// decides who may log in, or whether a connection can reach the port
// they log in through, belongs here.
const (
	sshdConfigPath   = "/etc/ssh/sshd_config"
	sshdConfigDir    = "/etc/ssh/sshd_config.d/"
	sshKeyItemPrefix = "identity:sshkey:"
)

// isGuarded reports whether a change applies behind the confirmation
// window.
//
// Note what is guarded and what is not: this is about *reachability*,
// not severity. A sudoers edit is CRITICAL and is not guarded, because
// getting sudo wrong does not stop you logging in to fix it. A firewall
// rule may be MEDIUM and is guarded, because getting it wrong does.
func isGuarded(c model.Change) bool {
	if c.Facet == model.FacetFirewall {
		return true
	}
	subject := string(c.Subject)
	if strings.HasPrefix(subject, sshKeyItemPrefix) {
		return true
	}
	if strings.Contains(subject, "authorized_keys") {
		return true
	}
	if p, ok := strings.CutPrefix(subject, model.ConfigFileItemPrefix); ok {
		return p == sshdConfigPath || strings.HasPrefix(p, sshdConfigDir)
	}
	return false
}

// systemdMarker is the directory systemd creates when it is the init
// system. Its presence is the canonical check, and it is cheaper and
// more honest than parsing `systemctl is-system-running`, which reports
// success in several states and failure in several harmless ones.
const systemdMarker = "/run/systemd/system"

// confirmUnitPrefix names the transient units this package creates, so
// an operator reading `systemctl list-timers` can tell what they are.
const confirmUnitPrefix = "rewind-confirm-"

// checkTimerCanBeArmed establishes, before anything is changed, that
// the confirmation timer could be set up on this machine.
//
// This runs first and separately from arming, and that ordering is the
// whole rail. If the check ran after the change was applied, a machine
// without systemd would end up with an sshd_config it cannot log in
// through and no timer to undo it — which is precisely the failure the
// guard exists to prevent. Applying unguarded is never the fallback:
// the change simply does not happen.
func checkTimerCanBeArmed(h Host) error {
	if _, err := h.Stat(systemdMarker); err != nil {
		return fmt.Errorf("%w: this machine is not running systemd, so rewind cannot set a timer that would survive its own process being killed. Make this change by hand, from a session you can afford to lose", ErrNoConfirmTimer)
	}
	for _, bin := range []string{"systemd-run", "systemctl"} {
		if _, err := h.LookPath(bin); err != nil {
			return fmt.Errorf("%w: %s is not available, so rewind cannot arrange to undo this automatically if you lose access", ErrNoConfirmTimer, bin)
		}
	}
	return nil
}

// armConfirmTimer schedules the automatic rollback.
//
// The timer is a systemd transient unit rather than a goroutine or a
// forked child on purpose: the process that applied the change is the
// one whose SSH session is about to drop, and anything living inside it
// dies at exactly the moment it is needed. systemd outlives the shell
// that started it.
func armConfirmTimer(ctx context.Context, h Host, p *Pending) error {
	seconds := int(p.Deadline.Sub(p.CreatedAt).Round(1e9).Seconds())
	if seconds < 1 {
		seconds = 1
	}
	args := []string{
		"--unit=" + p.Unit,
		"--description=rewind: undo an unconfirmed change that could lock you out",
		"--on-active=" + strconv.Itoa(seconds),
		"--timer-property=AccuracySec=1s",
		p.Binary, "rollback", "--pending", p.Token,
	}
	out, err := h.Run(ctx, "systemd-run", args...)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrNoConfirmTimer, redact.SanitizeText(trimOutput(out)), err)
	}
	return nil
}

// cancelConfirmTimer stops the transient units armConfirmTimer created.
//
// Failures here are reported, never fatal. By the time this runs the
// operator has already confirmed, or the rollback has already happened;
// a leftover transient unit is untidy, and refusing to finish the job
// over it would be worse than untidy. The timer firing after its
// journal is gone is harmless — rollback finds nothing pending and
// exits cleanly.
func cancelConfirmTimer(ctx context.Context, h Host, unit string) error {
	var failures []string
	for _, u := range []string{unit + ".timer", unit + ".service"} {
		if out, err := h.Run(ctx, "systemctl", "stop", u); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %s", u, trimOutput(out)))
		}
		// A oneshot that already ran and failed stays in the failed
		// state and keeps the unit name occupied. Clearing it is what
		// lets the next revert reuse a name shape.
		_, _ = h.Run(ctx, "systemctl", "reset-failed", u)
	}
	if len(failures) > 0 {
		return fmt.Errorf("revert: the confirmation timer could not be stopped cleanly: %s", redact.SanitizeText(joinLines(failures)))
	}
	return nil
}

// resolveBinary returns the absolute path of the running rewind binary,
// which the transient timer will execute when the window closes.
//
// It is recorded in the journal rather than looked up at rollback time
// so that an upgrade or a PATH change between arming and firing cannot
// point the rollback at a different program.
func resolveBinary() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("revert: rewind cannot work out its own path, so it cannot schedule the automatic undo: %w", err)
	}
	return p, nil
}
