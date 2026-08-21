package revert

import (
	"context"
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

// preparation is one change's resolved work: everything rewind would
// do, decided and checked, but not yet done.
//
// The split between preparing and applying is what makes rail 1
// provable rather than promised. prepare reads the store, reads the
// machine, guards every path and resolves every command — and touches
// nothing. A dry run is not a flag threaded through the executors; it
// is the absence of a call to apply.
type preparation struct {
	steps     []Step
	validator string
	// apply performs the work, pushing a reversal onto undo after each
	// operation that succeeds so a failure halfway can be unwound.
	apply func(ctx context.Context, env *runEnv, undo *undoStack) error
}

// executor knows how to undo one family of changes.
type executor interface {
	// kinds lists the change kinds this executor handles.
	kinds() []model.ChangeKind
	// prepare checks that this change can be undone and describes what
	// undoing it would involve. It performs no mutation, ever.
	prepare(ctx context.Context, env *runEnv, c model.Change) (*preparation, error)
}

// executors is every executor rewind ships. Registration is by the
// kinds each one declares, so adding a kind to an executor is a
// one-line change and forgetting to register it fails the completeness
// test rather than silently producing a change nothing can undo.
var executors = []executor{
	configExecutor{},
	serviceExecutor{},
	cronExecutor{},
	firewallExecutor{},
	sudoersExecutor{},
	sshKeyExecutor{},
}

// unsupported maps a kind rewind could undo in principle to the reason
// it does not, in the words an operator reads.
//
// This table is the honest half of "we only ship what we can do
// safely". Without it a kind with no executor would fall through to a
// generic error, and the gap would stay invisible until someone hit it
// on a production box. With it every gap is named, carries a reason,
// and is enforced by TestRail5_EveryKindIsPlannable, which fails the
// build if a future kind is neither refused, executable, nor listed
// here.
//
// The three cron kinds are deliberately absent: the cron executor
// claims them and refuses the individual entries it cannot rewrite,
// with a reason specific to that entry. A kind is only listed here
// when no item of that kind can ever be undone.
var unsupported = map[model.ChangeKind]string{
	model.KindPackageInstalled:  "removing a package can take other packages with it, and rewind cannot know which of those you also wanted gone. Run the removal yourself so you see that list before anything happens.",
	model.KindPackageRemoved:    "putting a package back means downloading it again, and rewind never reaches the network on your behalf. The version you had may also no longer resolve to the same build.",
	model.KindPackageDowngraded: "moving a package back up a version means downloading it again, and rewind never reaches the network on your behalf.",

	model.KindServiceAdded:             "a service appearing means something installed it, so removing it again is a package operation rather than a service one.",
	model.KindServiceFailed:            "a service that failed has no earlier state to put back. What it needs is a look at why it failed.",
	model.KindServiceEnablementChanged: "this service's start-up setting moved between states that no single command sets — static, generated, or handed down by a preset. Setting it back by hand is one command; guessing at it is not.",

	model.KindFirewallRulesReordered: "rewind can tell that the order of your firewall rules changed, but not enough about each rule to put a specific one back in a specific place. Order decides which rule wins, so this is not something to guess at.",
	// A chain's default policy is what happens to a packet no rule
	// matched, so setting it is the single widest-reaching firewall
	// command there is — and each firewall spells it differently. Note
	// that rewind still reports the change, at CRITICAL when a chain
	// opened up; declining to set it back is about who types the
	// command, not about whether the change is worth knowing.
	model.KindFirewallPolicyChanged: "This is the rule that decides what happens to traffic nothing else matched, and every firewall sets it with a different command. Getting it wrong closes the machine to everything or opens it to everything, so rewind leaves this one to you.",
}

// byKind indexes the executors by the kinds they declare.
//
// Two executors claiming one kind is a wiring bug with no correct
// answer — the same condition internal/collect treats as a degraded
// facet when two collectors claim one facet kind. Here it is caught at
// package initialisation instead, which is start-up rather than
// runtime, so it can never reach a machine.
var byKind = buildRegistry(executors)

func buildRegistry(list []executor) map[model.ChangeKind]executor {
	m := make(map[model.ChangeKind]executor)
	for _, e := range list {
		for _, k := range e.kinds() {
			if prev, dup := m[k]; dup {
				panic(fmt.Sprintf("revert: %T and %T both claim change kind %s", prev, e, k))
			}
			m[k] = e
		}
	}
	return m
}

// executorFor returns the executor registered for a kind.
func executorFor(kind model.ChangeKind) (executor, bool) {
	e, ok := byKind[kind]
	return e, ok
}

// unsupportedReason returns why rewind does not perform this kind of
// undo, and whether the kind is listed as unsupported at all.
func unsupportedReason(kind model.ChangeKind) (string, bool) {
	r, ok := unsupported[kind]
	return r, ok
}
