package revert

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/config"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/snapshot"
	"github.com/rewind-project/rewind/internal/store"
)

// Outcome says what rewind would do about one selected change.
type Outcome uint8

const (
	// OutcomeApplicable means rewind knows how to undo this and will,
	// given --apply.
	OutcomeApplicable Outcome = iota
	// OutcomeRefused means the change's kind is one rewind will not
	// undo automatically — a package downgrade, a deleted user, an
	// edit to /etc/passwd. The plan carries the command to run by hand.
	OutcomeRefused
	// OutcomeUnsupported means undoing this is possible in principle
	// but rewind has no way to perform it in this version. The plan
	// carries the command to run by hand, and the reason.
	//
	// It is a separate outcome from refused because the two mean
	// genuinely different things to an operator: refused is "we decided
	// not to", unsupported is "we have not built it". Collapsing them
	// would hide which of rewind's gaps are permanent.
	OutcomeUnsupported
)

// String returns the lowercase form used in --json output.
func (o Outcome) String() string {
	switch o {
	case OutcomeApplicable:
		return "applicable"
	case OutcomeRefused:
		return "refused"
	case OutcomeUnsupported:
		return "unsupported"
	default:
		return fmt.Sprintf("outcome(%d)", uint8(o))
	}
}

// StepKind classifies one action inside a change's plan, so a renderer
// can group or highlight without parsing prose.
type StepKind uint8

const (
	// StepWrite replaces or creates a file.
	StepWrite StepKind = iota
	// StepRemove deletes a file.
	StepRemove
	// StepPermissions changes mode or ownership only.
	StepPermissions
	// StepCheck runs a configuration checker.
	StepCheck
	// StepCommand runs any other command.
	StepCommand
	// StepReload tells a service to pick up its new configuration.
	StepReload
)

// Step is one action rewind would take, written exactly as it will
// happen so that the dry run and the apply cannot describe different
// things.
type Step struct {
	Kind StepKind
	// Description is one plain-language sentence.
	Description string
	// Path is the file involved, when there is one.
	Path string
	// Command is the exact command line, when the step runs one.
	Command string
}

// PlannedChange is one selected change and what rewind would do about
// it.
type PlannedChange struct {
	Change model.Change
	// Display is the change's subject, already sanitized for a
	// terminal.
	Display string
	Outcome Outcome
	// Reason explains a refusal or a gap, in plain language. Empty when
	// the change is applicable.
	Reason string
	// Manual is the command an operator would run themselves. It is
	// filled for every outcome, so even an applicable change tells you
	// what rewind is about to do in your own terms.
	Manual string
	// Steps is what rewind would do, in order.
	Steps []Step
	// Guarded is true when this change could cut off access to the
	// machine and therefore applies behind a confirmation window.
	Guarded bool
	// Validator names the checker this change's file must pass, or is
	// empty when no checker exists for that path.
	Validator string

	// prepared is the executor's resolved work. Unexported: a Plan is
	// produced by Plan and consumed by Apply, never built by a caller.
	prepared *preparation
}

// DriftNote is one selected change whose subject no longer looks the
// way the change left it.
type DriftNote struct {
	ChangeID int
	// Note is the plain-language explanation, already sanitized.
	Note string
}

// Plan is what `rewind revert` prints and what `--apply` performs.
type Plan struct {
	From, To model.SnapshotID
	Changes  []PlannedChange
	// Guarded is true when any selected change could cut off access.
	Guarded bool
	// ConfirmWindow is how long an operator will have to run
	// `rewind confirm` once a guarded change is applied.
	ConfirmWindow time.Duration
	// Drift is what a preview found already changed on the machine. It
	// is filled only when PreviewDrift was asked for; an apply does its
	// own check against the snapshot it has just taken, which is
	// fresher than anything a preview could have seen.
	Drift []DriftNote
}

// Applicable returns the changes rewind would actually perform.
func (p *Plan) Applicable() []PlannedChange {
	var out []PlannedChange
	for _, c := range p.Changes {
		if c.Outcome == OutcomeApplicable {
			out = append(out, c)
		}
	}
	return out
}

// Options configures one revert.
//
// There is no Apply field and no DryRun field. Whether anything happens
// is decided by which function the caller calls — Plan changes nothing,
// Apply changes things — rather than by a boolean that could default
// the wrong way or be flipped by a future refactor.
type Options struct {
	// Store supplies the stored file content a restore writes back.
	// *store.Store satisfies it; it is an interface so that this
	// package's tests can drive every executor without a real store on
	// disk.
	Store ContentSource
	// Config is rewind's configuration. It supplies the watched-path
	// list the write guard is built from and the confirmation window.
	Config config.Config
	// From and To are the snapshots the changes were computed between.
	// From is where the content being restored comes from.
	From, To model.SnapshotID
	// Changes is the full diff. Select names which of them to act on.
	Changes []model.Change
	// Select is the change ids to revert, as printed by `rewind diff`.
	// It must not be empty: rail 2 has no "everything" value.
	Select []int
	// PreviewDrift makes Prepare look at the machine and report what
	// has already moved, so a dry run can say "this would be refused"
	// rather than letting the operator find out at --apply. It runs the
	// collectors, which take a few seconds, and writes nothing.
	PreviewDrift bool
	// Force skips the drift check and nothing else. It does not weaken
	// the reversibility gate, configuration validation, the lockout
	// guard, or per-change transactionality, and it cannot be made to.
	Force bool
	// NoReload suppresses the service reload after a configuration is
	// restored. The file is still written and still validated.
	NoReload bool
	// Host is the seam onto the machine. Nil means the real one.
	Host Host
	// Now supplies the current time, for the confirmation deadline.
	// Nil means time.Now.
	Now func() time.Time
	// PendingDir holds rollback journals for guarded changes. Empty
	// means the default beside the store.
	PendingDir string
	// StagingDir is where a candidate file waits while its own service
	// checks it. Empty means the default beside the store.
	StagingDir string
	// Snapshotter takes the pre-revert snapshot. It is required for an
	// apply: rail 3 has no path that skips it, so there is no default
	// that could quietly turn into one.
	Snapshotter Snapshotter
}

// ContentSource is the part of the store a revert reads: the bytes a
// watched file held at an earlier snapshot.
type ContentSource interface {
	GetConfigContent(ctx context.Context, id model.SnapshotID, path string) ([]byte, error)
}

// Snapshotter records the machine's state immediately before an apply,
// and reports what it saw.
//
// It returns the facets as well as the id because those two jobs are
// the same collection. Rail 3 requires the snapshot; rail 4 requires a
// fresh view of the machine to compare against. Taking one collection
// and using it for both means an apply cannot check drift against a
// state older than the one it recorded as recoverable.
type Snapshotter interface {
	Take(ctx context.Context) (model.SnapshotID, map[model.FacetKind]model.Facet, error)
}

// NewSnapshotter returns the Snapshotter that really collects and
// really writes to the store.
func NewSnapshotter(st *store.Store, cfg config.Config) Snapshotter {
	return storeSnapshotter{store: st, cfg: cfg}
}

type storeSnapshotter struct {
	store *store.Store
	cfg   config.Config
}

func (s storeSnapshotter) Take(ctx context.Context) (model.SnapshotID, map[model.FacetKind]model.Facet, error) {
	return snapshot.TakeAndReport(ctx, s.store, s.cfg, model.TriggerPreRevert, PreRevertLabel)
}

// env is everything an executor needs, assembled once per run.
type runEnv struct {
	host       Host
	store      ContentSource
	cfg        config.Config
	from, to   model.SnapshotID
	configs    configsDomain
	noReload   bool
	force      bool
	now        func() time.Time
	pendingDir string
	staging    string
}

// stagingDir is where a candidate configuration waits while its own
// checker looks at it.
func (e *runEnv) stagingDir() string {
	if e.staging == "" {
		return DefaultStagingDir
	}
	return e.staging
}

func (o Options) env() (*runEnv, error) {
	h := o.Host
	if h == nil {
		h = NewHost()
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	cd, err := newConfigsDomain(o.Config.Configs)
	if err != nil {
		return nil, err
	}
	dir := o.PendingDir
	if dir == "" {
		dir = DefaultPendingDir
	}
	return &runEnv{
		host: h, store: o.Store, cfg: o.Config,
		from: o.From, to: o.To, configs: cd,
		noReload: o.NoReload, force: o.Force, now: now,
		pendingDir: dir, staging: o.StagingDir,
	}, nil
}

// resolveDomain rebuilds a write domain from its serialized reference,
// so a rollback running in a separate process re-checks paths against
// exactly the domain the forward write was checked against.
func (e *runEnv) resolveDomain(ref domainRef) (domain, error) {
	switch ref.Name {
	case domainNameConfigs:
		return e.configs, nil
	case domainNameSudoers:
		return sudoersDomain{}, nil
	case domainNameCron:
		return cronDomain{}, nil
	case domainNameAuthorizedKeys:
		return authorizedKeysDomain{home: ref.Home}, nil
	default:
		return nil, fmt.Errorf("%w: an undo step named a set of files rewind does not recognise", ErrUnsafePath)
	}
}

// confirmWindow returns the configured confirmation window, never
// shorter than the floor. The floor is applied here as well as at
// config load so that a Options built in code — a test, a future
// caller — cannot accidentally arm a window nobody could react to.
func (o Options) confirmWindow() time.Duration {
	w := o.Config.Revert.ConfirmWindow
	if w < config.MinConfirmWindow {
		return config.DefaultConfirmWindow
	}
	return w
}

// joinLines joins messages one per line, for an error that has to
// report several failures at once.
func joinLines(lines []string) string { return strings.Join(lines, "; ") }

// trimOutput reduces a command's output to something fit for one error
// message: the last few lines, which is where a checker puts its
// complaint.
func trimOutput(out []byte) string {
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "no output"
	}
	lines := strings.Split(s, "\n")
	const keep = 4
	if len(lines) > keep {
		lines = lines[len(lines)-keep:]
	}
	return strings.Join(lines, "; ")
}
