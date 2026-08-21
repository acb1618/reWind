package narrate

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

// serviceName strips systemd's unit suffix for the friendlier form a
// reader expects: "nginx" rather than "nginx.service". It only trims a
// suffix it recognises, so a timer or socket unit still reads
// correctly with its type visible.
func serviceName(display string) string {
	for _, suffix := range []string{".service"} {
		if len(display) > len(suffix) && display[len(display)-len(suffix):] == suffix {
			return display[:len(display)-len(suffix)]
		}
	}
	return display
}

var serviceTemplates = map[model.ChangeKind]template{
	model.KindServiceAdded: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		enabled := afterAttr(c, "enabled")
		blast := "It runs now but will not come back automatically after a reboot."
		if enabled == "enabled" || enabled == "enabled-runtime" {
			blast = "It is set to start automatically on every future boot, not just this once."
		}
		return Narrative{
			Headline: fmt.Sprintf("A new background service called %s appeared on this machine.", name),
			Detail:   fmt.Sprintf("%s: did not exist before, now present with state %s/%s.", c.Display, orUnknown(afterAttr(c, "active")), orUnknown(afterAttr(c, "enabled"))),
			Blast:    blast,
			FixHint:  fmt.Sprintf("systemctl disable --now %s", c.Display),
		}
	},

	model.KindServiceRemoved: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("The background service %s is gone.", name),
			Detail:   fmt.Sprintf("%s: was present with state %s/%s, no longer exists.", c.Display, orUnknown(beforeAttr(c, "active")), orUnknown(beforeAttr(c, "enabled"))),
			Blast:    "Whatever that service used to do is no longer running and cannot be started with systemctl until it is reinstalled.",
			FixHint:  "rewind cannot recreate a deleted unit file — reinstall the package or restore the unit file that provided it.",
		}
	},

	model.KindServiceStarted: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("%s is now running.", name),
			Detail:   fmt.Sprintf("%s: was %s, is now active.", c.Display, orUnknown(beforeAttr(c, "active"))),
			Blast:    "It is doing whatever it does now — listening on ports, processing jobs, holding files open — whatever was inactive before.",
			FixHint:  fmt.Sprintf("systemctl stop %s", c.Display),
		}
	},

	model.KindServiceStopped: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		blast := "Whatever depended on it is no longer being served."
		if afterAttr(c, "enabled") == "enabled" {
			blast = "It is still set to start on boot, so it will come back the next time this machine restarts, but it is not doing anything right now."
		}
		return Narrative{
			Headline: fmt.Sprintf("%s is no longer running.", name),
			Detail:   fmt.Sprintf("%s: was active, is now %s.", c.Display, orUnknown(afterAttr(c, "active"))),
			Blast:    blast,
			FixHint:  fmt.Sprintf("systemctl start %s", c.Display),
		}
	},

	model.KindServiceFailed: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("%s has crashed and systemd marked it failed.", name),
			Detail:   fmt.Sprintf("%s: was %s, is now failed.", c.Display, orUnknown(beforeAttr(c, "active"))),
			Blast:    "It stopped doing its job and will not restart on its own unless it is configured to.",
			FixHint:  fmt.Sprintf("journalctl -u %s to see why, then systemctl restart %s once the cause is fixed.", c.Display, c.Display),
		}
	},

	model.KindServiceEnabled: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("%s is now set to start automatically on every boot.", name),
			Detail:   fmt.Sprintf("%s: enablement changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "enabled")), orUnknown(afterAttr(c, "enabled"))),
			Blast:    "It will come back on its own after every future reboot, whether or not anyone starts it by hand.",
			FixHint:  fmt.Sprintf("systemctl disable %s", c.Display),
		}
	},

	model.KindServiceDisabled: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("%s will no longer start automatically on boot.", name),
			Detail:   fmt.Sprintf("%s: enablement changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "enabled")), orUnknown(afterAttr(c, "enabled"))),
			Blast:    "If this machine reboots, this service will stay down until someone starts it by hand.",
			FixHint:  fmt.Sprintf("systemctl enable %s", c.Display),
		}
	},

	model.KindServiceMasked: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("%s has been locked so it cannot be started at all.", name),
			Detail:   fmt.Sprintf("%s: is now masked (was %s).", c.Display, orUnknown(beforeAttr(c, "load"))),
			Blast:    "Even a manual `systemctl start` or another service depending on it will fail until it is unmasked.",
			FixHint:  fmt.Sprintf("systemctl unmask %s", c.Display),
		}
	},

	model.KindServiceUnmasked: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("%s can be started again.", name),
			Detail:   fmt.Sprintf("%s: was masked, is now %s.", c.Display, orUnknown(afterAttr(c, "load"))),
			Blast:    "It can now be started manually or by whatever normally triggers it, where a moment ago that was blocked outright.",
			FixHint:  fmt.Sprintf("systemctl mask %s", c.Display),
		}
	},

	model.KindServiceEnablementChanged: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("How %s starts on boot has changed.", name),
			Detail:   fmt.Sprintf("%s: boot behaviour changed from %s to %s.", c.Display, orUnknown(beforeAttr(c, "enabled")), orUnknown(afterAttr(c, "enabled"))),
			Blast:    "This affects whether and how it comes up on the next reboot, without changing whether it's running right now.",
			FixHint:  fmt.Sprintf("systemctl enable --now %s or systemctl disable --now %s, whichever restores the previous behaviour.", c.Display, c.Display),
		}
	},

	model.KindServiceUnitChanged: func(c model.Change) Narrative {
		name := serviceName(c.Display)
		return Narrative{
			Headline: fmt.Sprintf("The definition of %s changed.", name),
			Detail:   fmt.Sprintf("%s: unit file load state changed from %s to %s — what the service runs, or how, may be different now.", c.Display, orUnknown(beforeAttr(c, "load")), orUnknown(afterAttr(c, "load"))),
			Blast:    "The next time this service starts or restarts, it may behave differently than it did before.",
			FixHint:  "Restore the previous unit file (usually under /etc/systemd/system or /lib/systemd/system) and run systemctl daemon-reload.",
		}
	},
}
