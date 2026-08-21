package diff

import "github.com/rewind-project/rewind/internal/model"

// portsClassifier turns listening-socket transitions into changes.
//
// For a fixed ports ItemKey, proto, address and port are parsed out of
// the key itself and bind_class is a pure function of address — so the
// only attribute that can differ between two observations of the same
// socket is the owning process. The modification branch here therefore
// has exactly one possible outcome, which is not a simplification but
// a property of the key.
type portsClassifier struct{}

func (portsClassifier) facet() model.FacetKind { return model.FacetPorts }

func (portsClassifier) classify(before, after *model.Item) (classification, bool) {
	switch {
	case before == nil:
		kind, ok := portOpenedKind(after.Attrs["bind_class"])
		if !ok {
			return classification{}, false
		}
		return classification{
			kind:    kind,
			subject: after.Key,
			display: portDisplay(after.Attrs),
			after:   after.Attrs,
		}, true

	case after == nil:
		return classification{
			kind:    model.KindPortClosed,
			subject: before.Key,
			display: portDisplay(before.Attrs),
			before:  before.Attrs,
		}, true

	default:
		if !changed(after.Key, before.Attrs, after.Attrs, "process") {
			return classification{}, false
		}
		return classification{
			kind:    model.KindPortProcessChanged,
			subject: after.Key,
			display: portDisplay(after.Attrs),
			before:  before.Attrs,
			after:   after.Attrs,
		}, true
	}
}

// portOpenedKind maps the collector's bind classification onto a kind.
// The three kinds are separate rather than one kind with an escalator
// because they need three genuinely different sentences from the
// narrator — "reachable from the internet", "reachable on your private
// network", "only reachable from this machine" — and one kind would
// force a hedging template.
func portOpenedKind(bindClass string) (model.ChangeKind, bool) {
	switch bindClass {
	case "public":
		return model.KindPortOpenedPublic, true
	case "private":
		return model.KindPortOpenedPrivate, true
	case "loopback":
		return model.KindPortOpenedLoopback, true
	default:
		return "", false
	}
}

func portDisplay(a model.Attrs) string {
	if p := a["process"]; p != "" {
		return displayf("%s on %s/%s (%s)", p, a["proto"], a["port"], a["address"])
	}
	return displayf("%s/%s (%s)", a["proto"], a["port"], a["address"])
}
