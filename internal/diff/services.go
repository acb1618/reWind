package diff

import "github.com/rewind-project/rewind/internal/model"

// servicesClassifier turns systemd unit transitions into changes.
//
// Precedence, one change per unit: load, then enabled, then active. A
// unit that was both enabled and started in one window reports the
// enablement, because that is the durable change — the started state
// is visible in the change's own After attributes either way.
type servicesClassifier struct{}

func (servicesClassifier) facet() model.FacetKind { return model.FacetServices }

// transientActive are the states systemd passes through mid-transition.
// A change into or out of one of them is never reported: a
// Restart=always service caught by the 15-minute interval timer while
// it happens to be bouncing would otherwise report service.stopped
// every time, and a real crash settles into "failed", which is caught.
var transientActive = map[string]bool{
	"activating":   true,
	"deactivating": true,
	"reloading":    true,
	"refreshing":   true,
	"maintenance":  true,
}

func (servicesClassifier) classify(before, after *model.Item) (classification, bool) {
	switch {
	case before == nil:
		return classification{
			kind:    model.KindServiceAdded,
			subject: after.Key,
			display: unitDisplay(after.Key),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindServiceRemoved,
			subject: before.Key,
			display: unitDisplay(before.Key),
			before:  before.Attrs,
		}, true
	}

	kind, ok := serviceTransitionKind(after.Key, before.Attrs, after.Attrs)
	if !ok {
		return classification{}, false
	}
	return classification{
		kind:    kind,
		subject: after.Key,
		display: unitDisplay(after.Key),
		before:  before.Attrs,
		after:   after.Attrs,
	}, true
}

// serviceTransitionKind applies the precedence. Split out so the table
// test can drive it directly with attribute pairs.
func serviceTransitionKind(key model.ItemKey, before, after model.Attrs) (model.ChangeKind, bool) {
	if changed(key, before, after, "load") {
		// Masking shows up on this axis as well as on enabled, and
		// "the unit was masked" narrates far better than "the unit
		// file changed", so it wins here despite arriving first.
		switch {
		case after["load"] == "masked":
			return model.KindServiceMasked, true
		case before["load"] == "masked":
			return model.KindServiceUnmasked, true
		}
		return model.KindServiceUnitChanged, true
	}

	if changed(key, before, after, "enabled") {
		b, a := before["enabled"], after["enabled"]
		switch {
		case a == "masked":
			return model.KindServiceMasked, true
		case b == "masked":
			return model.KindServiceUnmasked, true
		case isEnabledState(a) && !isEnabledState(b):
			return model.KindServiceEnabled, true
		case isEnabledState(b) && a == "disabled":
			return model.KindServiceDisabled, true
		default:
			return model.KindServiceEnablementChanged, true
		}
	}

	if changed(key, before, after, "active") {
		b, a := before["active"], after["active"]
		if transientActive[b] || transientActive[a] {
			return "", false
		}
		switch {
		case a == "failed":
			return model.KindServiceFailed, true
		case a == "active":
			return model.KindServiceStarted, true
		case b == "active":
			return model.KindServiceStopped, true
		default:
			// Neither side was running: "failed -> inactive" is
			// `systemctl reset-failed` clearing a flag, not the
			// service's state changing. Reporting it would be noise.
			return "", false
		}
	}
	return "", false
}

func isEnabledState(s string) bool {
	return s == "enabled" || s == "enabled-runtime"
}

func unitDisplay(key model.ItemKey) string {
	return displayf("%s", trimPrefix(string(key), "unit:"))
}
