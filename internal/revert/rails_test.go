package revert

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// This file holds one named test per safety rail in
// docs/adr/0002-revert-safety.md. Each proves that the rail *blocks*
// the dangerous thing, not that the happy path works — a test that only
// showed the happy path would stay green if the rail were deleted.

// nginxConfChange is the change most rail tests act on: an nginx config
// file was edited, and reverting it means putting the old bytes back.
func nginxConfChange(t *testing.T) model.Change {
	t.Helper()
	return change(t, 3, model.KindConfigModified, model.FacetConfigs,
		model.ConfigFileItemPrefix+"/etc/nginx/nginx.conf",
		attrs("storage", "content", "redacted_lines", "0", "sha256", "aaa", "size", "10", "mode", "0644", "uid", "0", "gid", "0"),
		attrs("storage", "content", "redacted_lines", "0", "sha256", "bbb", "size", "12", "mode", "0644", "uid", "0", "gid", "0"),
	)
}

func nginxHost(t *testing.T) *fakeHost {
	t.Helper()
	h := newFakeHost(t).withBinary("nginx")
	// sha256("after-bytes!") is what the change records as the current
	// state, so the content drift check passes on the happy path.
	h.withFile("/etc/nginx/nginx.conf", "after-bytes!", 0o644)
	return h
}

// setSHA points a change's recorded "current" digest at what the fake
// machine actually holds, so the content drift check agrees.
func setSHA(t *testing.T, c *model.Change, h *fakeHost, path string) {
	t.Helper()
	data, err := h.ReadFile(path)
	if err != nil {
		t.Fatalf("seeding sha: %v", err)
	}
	c.After[model.AttrSHA256] = sha256Hex(data)
}

// ---------------------------------------------------------------
// Rail 1 — dry run by default
// ---------------------------------------------------------------

// TestRail1_PlanningMutatesNothing drives planning for every executor
// against a Host that fails the test on any mutation.
//
// This is the rail stated as a property of the code rather than of a
// flag: there is no path from Prepare to a write, so there is nothing
// for a future change to switch on by accident.
func TestRail1_PlanningMutatesNothing(t *testing.T) {
	cases := []struct {
		name   string
		change model.Change
		setup  func(h *fakeHost)
	}{
		{
			name:   "config edited",
			change: nginxConfChange(t),
			setup:  func(h *fakeHost) { h.withBinary("nginx").withFile("/etc/nginx/nginx.conf", "now", 0o644) },
		},
		{
			name: "service started",
			change: change(t, 1, model.KindServiceStarted, model.FacetServices, "unit:redis.service",
				attrs("active", "inactive"), attrs("active", "active")),
		},
		{
			name: "sudo rule added",
			change: change(t, 1, model.KindIdentitySudoerAdded, model.FacetIdentity, "identity:sudoers:/etc/sudoers.d/app",
				nil, attrs("storage", "content", "redacted_lines", "0", "content", "app ALL=(ALL) NOPASSWD: ALL\n")),
			setup: func(h *fakeHost) {
				h.withBinary("visudo").withFile("/etc/sudoers.d/app", "app ALL=(ALL) NOPASSWD: ALL\n", 0o440)
			},
		},
		{
			name: "scheduled job added",
			change: change(t, 1, model.KindCronAdded, model.FacetCron, "cron:system:/etc/cron.d/backup:0",
				nil, attrs("schedule", "0 3 * * *", "user", "root", "command", "/usr/bin/backup", "file", "/etc/cron.d/backup")),
			setup: func(h *fakeHost) {
				h.withFile("/etc/cron.d/backup", "0 3 * * * root /usr/bin/backup\n", 0o644)
			},
		},
		{
			name: "firewall rule added",
			change: change(t, 1, model.KindFirewallRuleAdded, model.FacetFirewall, "fw:ufw:1",
				nil, attrs("rule", "22/tcp ALLOW IN Anywhere")),
			setup: func(h *fakeHost) { h.withBinary("ufw") },
		},
		{
			name: "ssh key added",
			change: change(t, 1, model.KindIdentitySSHKeyAdded, model.FacetIdentity,
				"identity:sshkey:root:ssh-ed25519:SHA256:abc", nil,
				attrs("user", "root", "keytype", "ssh-ed25519", "fingerprint", "SHA256:abc", "home", "/root")),
			setup: func(h *fakeHost) { h.withFile("/root/.ssh/authorized_keys", "", 0o600) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sh := newStrictHost(t)
			if tc.setup != nil {
				tc.setup(sh.fakeHost)
			}
			opts, _, st := testOptions(sh.fakeHost, []model.Change{tc.change}, tc.change.ID)
			opts.Host = sh
			st.with("/etc/nginx/nginx.conf", "before-bytes")

			if _, err := Prepare(context.Background(), opts); err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			if got := sh.mutations(); len(got) != 0 {
				t.Fatalf("planning changed the machine: %v", got)
			}
		})
	}
}

// ---------------------------------------------------------------
// Rail 2 — selective by default
// ---------------------------------------------------------------

// TestRail2_SelectionIsRequired proves that an empty selection is a
// mistake rather than an instruction to undo everything. There is no
// value of Select that means "all".
func TestRail2_SelectionIsRequired(t *testing.T) {
	c := nginxConfChange(t)
	for _, sel := range [][]int{nil, {}} {
		opts, _, _ := testOptions(newFakeHost(t), []model.Change{c})
		opts.Select = sel

		_, err := Prepare(context.Background(), opts)
		if !errors.Is(err, ErrNoSelection) {
			t.Fatalf("Select=%v: got %v, want ErrNoSelection", sel, err)
		}
	}
}

// TestRail2_UnknownChangeIsRefused proves a mistyped number does not
// silently act on something else.
func TestRail2_UnknownChangeIsRefused(t *testing.T) {
	c := nginxConfChange(t)
	opts, _, _ := testOptions(newFakeHost(t), []model.Change{c}, 99)

	_, err := Prepare(context.Background(), opts)
	if !errors.Is(err, ErrUnknownChange) {
		t.Fatalf("got %v, want ErrUnknownChange", err)
	}
}

// ---------------------------------------------------------------
// Rail 3 — pre-revert snapshot
// ---------------------------------------------------------------

// TestRail3_SnapshotPrecedesAnyChange proves the ordering, not merely
// that both things happened: the snapshotter records how many machine
// mutations had occurred when it ran, and the answer must be zero.
func TestRail3_SnapshotPrecedesAnyChange(t *testing.T) {
	h := nginxHost(t)
	c := nginxConfChange(t)
	setSHA(t, &c, h, "/etc/nginx/nginx.conf")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/nginx/nginx.conf", "before-bytes")
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if snap.called != 1 {
		t.Fatalf("pre-revert snapshot taken %d times, want exactly 1", snap.called)
	}
	if snap.takenAfterOps != 0 {
		t.Fatalf("snapshot was taken after %d changes had already been made; it must come first", snap.takenAfterOps)
	}
	if len(h.mutations()) == 0 {
		t.Fatal("nothing was applied, so the ordering assertion proves nothing")
	}
}

// TestRail3_SnapshotFailureAbortsApply proves that a machine rewind
// cannot record first is a machine it does not touch.
func TestRail3_SnapshotFailureAbortsApply(t *testing.T) {
	h := nginxHost(t)
	c := nginxConfChange(t)
	setSHA(t, &c, h, "/etc/nginx/nginx.conf")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/nginx/nginx.conf", "before-bytes")
	snap.err = errors.New("the store is read-only")

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	res, err := Apply(context.Background(), opts, plan)
	if err == nil {
		t.Fatal("Apply succeeded without a pre-revert snapshot")
	}
	if got := h.mutations(); len(got) != 0 {
		t.Fatalf("the machine was changed despite the snapshot failing: %v", got)
	}
	if res.PreRevertSnapshot != "" {
		t.Fatalf("a snapshot id was reported when none was taken: %q", res.PreRevertSnapshot)
	}
}

// TestRail3_ApplyWithoutSnapshotterRefuses proves there is no default
// that could quietly become a path with no snapshot.
func TestRail3_ApplyWithoutSnapshotterRefuses(t *testing.T) {
	h := nginxHost(t)
	c := nginxConfChange(t)
	opts, _, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/nginx/nginx.conf", "before-bytes")
	opts.Snapshotter = nil

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := Apply(context.Background(), opts, plan); err == nil {
		t.Fatal("Apply ran with no way to take a pre-revert snapshot")
	}
	if got := h.mutations(); len(got) != 0 {
		t.Fatalf("the machine was changed: %v", got)
	}
}

// ---------------------------------------------------------------
// Rail 4 — drift check
// ---------------------------------------------------------------

// TestRail4_DriftRefusesWhenLiveStateMoved proves that a machine
// somebody else changed since these changes were recorded is not
// silently overwritten.
//
// Rail 4 has two layers, and each subtest here isolates one of them.
// Isolating matters: written as a single case, the test passed with the
// first layer deleted, because the second happened to catch the same
// fixture. A test that cannot tell which of two guards saved it is not
// evidence that either works.
func TestRail4_DriftRefusesWhenLiveStateMoved(t *testing.T) {
	// Layer one: what the collectors see no longer matches what the
	// change recorded. Here the file's bytes are exactly as expected —
	// so the content check at write time would pass — but its
	// permissions have moved, which only the facet comparison sees.
	t.Run("the recorded state no longer matches the machine", func(t *testing.T) {
		h := nginxHost(t)
		c := nginxConfChange(t)
		setSHA(t, &c, h, "/etc/nginx/nginx.conf")

		opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
		st.with("/etc/nginx/nginx.conf", "before-bytes")
		moved := attrs("storage", "content", "redacted_lines", "0",
			"sha256", c.After[model.AttrSHA256], "size", c.After["size"],
			"mode", "0600", "uid", "0", "gid", "0")
		snap.facets[model.FacetConfigs] = liveFacet(model.FacetConfigs, item(string(c.Subject), moved))

		plan, err := Prepare(context.Background(), opts)
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		_, err = Apply(context.Background(), opts, plan)
		if !errors.Is(err, ErrDrift) {
			t.Fatalf("got %v, want ErrDrift", err)
		}
		if got := h.mutations(); len(got) != 0 {
			t.Fatalf("the machine was changed despite the drift: %v", got)
		}
	})

	// Layer two: the facet comparison passed, and the file changed
	// between that check and the write. This is the window an operator
	// editing the same file in another terminal falls into, and closing
	// it is why the content is re-read at the last moment.
	t.Run("the file changed between the check and the write", func(t *testing.T) {
		h := nginxHost(t)
		c := nginxConfChange(t)

		opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
		st.with("/etc/nginx/nginx.conf", "before-bytes")
		// The facet agrees with the change exactly, so layer one sees
		// nothing wrong. The bytes on disk do not hash to what the
		// change recorded.
		noDrift(snap, c)
		if sha256Hex([]byte("after-bytes!")) == c.After[model.AttrSHA256] {
			t.Fatal("the fixture does not actually differ; this subtest would prove nothing")
		}

		plan, err := Prepare(context.Background(), opts)
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		_, err = Apply(context.Background(), opts, plan)
		if !errors.Is(err, ErrDrift) {
			t.Fatalf("got %v, want ErrDrift", err)
		}
		if got, _ := h.ReadFile("/etc/nginx/nginx.conf"); string(got) != "after-bytes!" {
			t.Fatalf("the file was overwritten anyway: %q", got)
		}
	})
}

// TestRail4_IgnoredAttributeIsNotDrift proves the check asks the same
// question the differ asks.
//
// storage flipping from content to metadata means rewind's own byte
// budget ran out on one run, not that the file changed. Refusing on it
// would be rewind blocking a revert over a change it invented about
// itself.
func TestRail4_IgnoredAttributeIsNotDrift(t *testing.T) {
	c := nginxConfChange(t)
	moved := attrs("storage", "metadata", "reason", "budget", "redacted_lines", "0",
		"sha256", "bbb", "size", "12", "mode", "0644", "uid", "0", "gid", "0")
	facets := map[model.FacetKind]model.Facet{
		model.FacetConfigs: liveFacet(model.FacetConfigs, item(string(c.Subject), moved)),
	}

	if findings := checkDrift(facets, []model.Change{c}); len(findings) != 0 {
		t.Fatalf("an observational attribute was treated as drift: %v", findings)
	}
}

// TestRail4_DegradedFacetIsNotDrift proves absence of data is not
// treated as evidence, the same rule the differ applies to deletions.
func TestRail4_DegradedFacetIsNotDrift(t *testing.T) {
	c := nginxConfChange(t)
	degraded := model.Facet{Kind: model.FacetConfigs, Status: model.FacetDegraded}

	findings := checkDrift(map[model.FacetKind]model.Facet{model.FacetConfigs: degraded}, []model.Change{c})
	if len(findings) != 0 {
		t.Fatalf("a facet rewind could not fully observe was treated as drift: %v", findings)
	}
}

// TestRail4_ForceBypassesDriftOnly is the important half of --force.
//
// It skips the drift check and nothing else: a refused kind, a failed
// validation, and a lockout timer that cannot be armed each still stop
// the revert with --force set.
func TestRail4_ForceBypassesDriftOnly(t *testing.T) {
	t.Run("drift is skipped", func(t *testing.T) {
		h := nginxHost(t)
		c := nginxConfChange(t)
		opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
		opts.Force = true
		st.with("/etc/nginx/nginx.conf", "before-bytes")
		snap.facets[model.FacetConfigs] = liveFacet(model.FacetConfigs,
			item(string(c.Subject), attrs("sha256", "totally-different")))

		plan, err := Prepare(context.Background(), opts)
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		if _, err := Apply(context.Background(), opts, plan); err != nil {
			t.Fatalf("--force did not skip the drift check: %v", err)
		}
	})

	t.Run("a refused kind still refuses", func(t *testing.T) {
		h := newFakeHost(t)
		c := change(t, 1, model.KindIdentityUserRemoved, model.FacetIdentity, "identity:user:deploy",
			attrs("uid", "1001", "gid", "1001", "home", "/home/deploy", "shell", "/bin/bash"), nil)
		opts, _, _ := testOptions(h, []model.Change{c}, c.ID)
		opts.Force = true

		plan, err := Prepare(context.Background(), opts)
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		if plan.Changes[0].Outcome != OutcomeRefused {
			t.Fatalf("--force turned a refused kind into %s", plan.Changes[0].Outcome)
		}
		if _, err := Apply(context.Background(), opts, plan); err == nil {
			t.Fatal("--force applied a refused kind")
		}
		if got := h.mutations(); len(got) != 0 {
			t.Fatalf("a refused kind changed the machine under --force: %v", got)
		}
	})

	t.Run("validation still blocks", func(t *testing.T) {
		h := nginxHost(t)
		h.answers("nginx -t", "nginx: [emerg] unknown directive", errors.New("exit 1"))
		c := nginxConfChange(t)
		opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
		opts.Force = true
		st.with("/etc/nginx/nginx.conf", "before-bytes")
		noDrift(snap, c)

		plan, err := Prepare(context.Background(), opts)
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		if _, err := Apply(context.Background(), opts, plan); err == nil {
			t.Fatal("--force skipped configuration validation")
		}
	})

	t.Run("the lockout guard still blocks", func(t *testing.T) {
		h := sshdHost(t).withoutBinary("systemd-run")
		c := sshdChange(t)
		opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
		opts.Force = true
		st.with("/etc/ssh/sshd_config", "PermitRootLogin yes\n")
		noDrift(snap, c)

		plan, err := Prepare(context.Background(), opts)
		if err != nil {
			t.Fatalf("Prepare: %v", err)
		}
		_, err = Apply(context.Background(), opts, plan)
		if !errors.Is(err, ErrNoConfirmTimer) {
			t.Fatalf("--force skipped the lockout guard: %v", err)
		}
	})
}

// ---------------------------------------------------------------
// Rail 5 — reversibility gate
// ---------------------------------------------------------------

// TestRail5_EveryRefusedKindIsRefused walks the entire taxonomy.
//
// Iterating model.Kinds rather than picking examples is the point: Go's
// coverage tool reports the gate fully covered after two cases while
// dozens of kinds go untested, exactly as .claude/rules/diff.md warns
// about the severity table.
func TestRail5_EveryRefusedKindIsRefused(t *testing.T) {
	for kind, spec := range model.Kinds {
		if spec.Reversibility != model.ReversibilityRefused {
			continue
		}
		t.Run(string(kind), func(t *testing.T) {
			h := newFakeHost(t)
			c := change(t, 1, kind, facetForKind(kind), subjectForKind(kind), attrs("a", "1"), attrs("a", "2"))
			opts, _, _ := testOptions(h, []model.Change{c}, 1)

			plan, err := Prepare(context.Background(), opts)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			if plan.Changes[0].Outcome != OutcomeRefused {
				t.Fatalf("outcome %s, want refused", plan.Changes[0].Outcome)
			}
			if plan.Changes[0].Reason == "" {
				t.Fatal("refused with no explanation for the operator")
			}
			if _, err := Apply(context.Background(), opts, plan); err == nil {
				t.Fatal("Apply performed a refused kind")
			}
			if got := h.mutations(); len(got) != 0 {
				t.Fatalf("a refused kind changed the machine: %v", got)
			}
		})
	}
}

// TestRail5_ForgedReversibilityIsIgnored proves the gate re-derives
// reversibility instead of believing the record.
//
// A Change reaching this package may have come from the store, and
// ADR-0001's threat A2 is an attacker who plants content there and
// waits for an operator to run revert. A record claiming that deleting
// a user is "safe" must not be taken at its word.
func TestRail5_ForgedReversibilityIsIgnored(t *testing.T) {
	h := newFakeHost(t)
	c := change(t, 1, model.KindIdentityUserRemoved, model.FacetIdentity, "identity:user:deploy",
		attrs("uid", "1001"), nil)
	c.Reversibility = model.ReversibilitySafe // the lie

	opts, _, _ := testOptions(h, []model.Change{c}, 1)
	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if plan.Changes[0].Outcome != OutcomeRefused {
		t.Fatalf("a forged reversibility was believed: outcome %s", plan.Changes[0].Outcome)
	}
}

// TestRail5_EveryKindIsPlannable is the completeness gate.
//
// Every kind in the taxonomy must be one of three things: refused,
// handled by an executor, or listed as an unsupported gap with a reason
// an operator can read. A kind that is none of those would reach an
// operator as a generic failure, and the gap would stay invisible until
// somebody hit it on a production machine.
func TestRail5_EveryKindIsPlannable(t *testing.T) {
	for kind, spec := range model.Kinds {
		if spec.Reversibility == model.ReversibilityRefused {
			continue
		}
		_, hasExecutor := executorFor(kind)
		reason, listed := unsupportedReason(kind)

		switch {
		case hasExecutor && listed:
			t.Errorf("%s has an executor and is also listed as unsupported; it must be one or the other", kind)
		case !hasExecutor && !listed:
			t.Errorf("%s is neither refused, nor executable, nor listed as an unsupported gap. Add an executor or an entry in the unsupported table with a reason.", kind)
		case listed && strings.TrimSpace(reason) == "":
			t.Errorf("%s is listed as unsupported with no reason. An operator reads this text.", kind)
		}
	}
}

// TestRail5_UnsupportedKindsCarryManualInstructions proves that a gap
// still leaves the operator with something to do.
func TestRail5_UnsupportedKindsCarryManualInstructions(t *testing.T) {
	for kind := range unsupported {
		t.Run(string(kind), func(t *testing.T) {
			h := newFakeHost(t)
			c := change(t, 1, kind, facetForKind(kind), subjectForKind(kind), attrs("a", "1"), attrs("a", "2"))
			opts, _, _ := testOptions(h, []model.Change{c}, 1)

			plan, err := Prepare(context.Background(), opts)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			pc := plan.Changes[0]
			if pc.Outcome != OutcomeUnsupported {
				t.Fatalf("outcome %s, want unsupported", pc.Outcome)
			}
			if pc.Manual == "" {
				t.Fatal("an unsupported change left the operator with no instruction")
			}
		})
	}
}

// ---------------------------------------------------------------
// Rail 6 — validate before reload
// ---------------------------------------------------------------

// TestRail6_ValidationFailureAbortsAndRestores proves that a config
// which fails its own checker leaves the file byte-identical to what it
// was, and that the service is never told about it.
//
// nginx is the demanding case: nginx -t can only test what is
// installed, so the file really is written before it is checked. The
// undo entry recorded before that write is what puts it back.
func TestRail6_ValidationFailureAbortsAndRestores(t *testing.T) {
	h := nginxHost(t)
	h.answers("nginx -t", "nginx: [emerg] unknown directive \"bogus\"", errors.New("exit 1"))
	h.answers("systemctl show -p LoadState --value nginx.service", "loaded", nil)

	original, _ := h.ReadFile("/etc/nginx/nginx.conf")
	c := nginxConfChange(t)
	setSHA(t, &c, h, "/etc/nginx/nginx.conf")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/nginx/nginx.conf", "this config is broken")
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	res, err := Apply(context.Background(), opts, plan)
	if err == nil {
		t.Fatal("Apply accepted a configuration its own checker rejected")
	}

	after, _ := h.ReadFile("/etc/nginx/nginx.conf")
	if string(after) != string(original) {
		t.Fatalf("the file was left as %q, want the original %q", after, original)
	}
	if h.ranCommand("systemctl reload") {
		t.Fatal("the service was reloaded despite validation failing")
	}
	if res.Changes[0].Status != StatusRolledBack {
		t.Fatalf("status %s, want rolled_back", res.Changes[0].Status)
	}
}

// TestRail6_CandidateValidatorNeverTouchesTheRealFile proves the better
// half of rail 6: where a checker can test a file that is not installed
// yet, a bad configuration never reaches the real path at all.
func TestRail6_CandidateValidatorNeverTouchesTheRealFile(t *testing.T) {
	h := sshdHost(t)
	h.answers("sshd -t -f", "sshd: line 3: Bad configuration option", errors.New("exit 255"))

	original, _ := h.ReadFile("/etc/ssh/sshd_config")
	c := sshdChange(t)
	setSHA(t, &c, h, "/etc/ssh/sshd_config")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/ssh/sshd_config", "Bogus yes\n")
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := Apply(context.Background(), opts, plan); err == nil {
		t.Fatal("Apply accepted an sshd_config that sshd -t rejected")
	}

	after, _ := h.ReadFile("/etc/ssh/sshd_config")
	if string(after) != string(original) {
		t.Fatalf("sshd_config was modified before it was checked: %q", after)
	}
}

// TestRail6_MissingValidatorBinaryAborts proves that an absent checker
// aborts the change rather than degrading into no check at all.
//
// Without this, removing the nginx package would silently turn off
// validation for every nginx config revert — at exactly the moment
// those files are most likely to be wrong.
func TestRail6_MissingValidatorBinaryAborts(t *testing.T) {
	h := nginxHost(t).withoutBinary("nginx")
	c := nginxConfChange(t)
	setSHA(t, &c, h, "/etc/nginx/nginx.conf")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/nginx/nginx.conf", "before-bytes")
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if plan.Changes[0].Outcome != OutcomeRefused {
		t.Fatalf("outcome %s, want refused when the checker is missing", plan.Changes[0].Outcome)
	}
	if !strings.Contains(plan.Changes[0].Reason, "nginx") {
		t.Fatalf("the refusal does not say which checker is missing: %q", plan.Changes[0].Reason)
	}
	if _, err := Apply(context.Background(), opts, plan); err == nil {
		t.Fatal("Apply wrote a configuration it could not check")
	}
	if got := h.mutations(); len(got) != 0 {
		t.Fatalf("the machine was changed with no checker available: %v", got)
	}
}

// TestRail6_ReloadOnlyAfterValidationPasses proves the ordering on the
// happy path, so the two tests above cannot both pass on a build where
// nothing is ever reloaded.
func TestRail6_ReloadOnlyAfterValidationPasses(t *testing.T) {
	h := nginxHost(t)
	h.answers("systemctl show -p LoadState --value nginx.service", "loaded", nil)
	c := nginxConfChange(t)
	setSHA(t, &c, h, "/etc/nginx/nginx.conf")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/nginx/nginx.conf", "before-bytes")
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	validated, reloaded := -1, -1
	for i, r := range h.runs {
		if r == "nginx -t" {
			validated = i
		}
		if strings.HasPrefix(r, "systemctl reload") {
			reloaded = i
		}
	}
	if validated < 0 {
		t.Fatal("the configuration was never checked")
	}
	if reloaded < 0 {
		t.Fatal("the service was never reloaded, so the ordering assertion proves nothing")
	}
	if validated > reloaded {
		t.Fatal("the service was reloaded before the configuration was checked")
	}
}

// ---------------------------------------------------------------
// Rail 7 — SSH lockout guard
// ---------------------------------------------------------------

func sshdHost(t *testing.T) *fakeHost {
	t.Helper()
	h := newFakeHost(t).withBinary("sshd")
	h.withFile("/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o644)
	return h
}

func sshdChange(t *testing.T) model.Change {
	t.Helper()
	return change(t, 5, model.KindConfigModified, model.FacetConfigs,
		model.ConfigFileItemPrefix+"/etc/ssh/sshd_config",
		attrs("storage", "content", "redacted_lines", "0", "sha256", "aaa", "size", "20", "mode", "0644", "uid", "0", "gid", "0"),
		attrs("storage", "content", "redacted_lines", "0", "sha256", "bbb", "size", "20", "mode", "0644", "uid", "0", "gid", "0"),
	)
}

// TestRail7_GuardedChangeArmsTimerAndWritesJournal proves the whole
// mechanism: the change is applied, a journal exists that a separate
// process could act on, and a systemd timer is scheduled to do so.
func TestRail7_GuardedChangeArmsTimerAndWritesJournal(t *testing.T) {
	h := sshdHost(t)
	c := sshdChange(t)
	setSHA(t, &c, h, "/etc/ssh/sshd_config")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if !plan.Guarded {
		t.Fatal("an sshd_config change was not treated as able to lock the operator out")
	}
	res, err := Apply(context.Background(), opts, plan)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Pending == nil {
		t.Fatal("no confirmation window was opened")
	}
	if !h.ranCommand("systemd-run") {
		t.Fatalf("no timer was armed; commands run were %v", h.runs)
	}

	pendings, err := listPending(h, opts.PendingDir)
	if err != nil || len(pendings) != 1 {
		t.Fatalf("listPending: %v, %d journals", err, len(pendings))
	}
	if len(pendings[0].Undo) == 0 {
		t.Fatal("the journal records no way to put the change back")
	}
}

// TestRail7_TimerArmFailureRefusesToApply is the critical direction.
//
// On a machine where the timer cannot be set up, the guarded change must
// not happen at all. Applying it unguarded would produce exactly the
// state the rail exists to prevent: an sshd_config the operator cannot
// log in through, and nothing scheduled to undo it.
func TestRail7_TimerArmFailureRefusesToApply(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(h *fakeHost)
	}{
		{"no systemd-run", func(h *fakeHost) { h.withoutBinary("systemd-run") }},
		{"no systemctl", func(h *fakeHost) { h.withoutBinary("systemctl") }},
		{"not running systemd", func(h *fakeHost) { delete(h.dirs, "/run/systemd/system") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := sshdHost(t)
			tc.break_(h)
			c := sshdChange(t)
			setSHA(t, &c, h, "/etc/ssh/sshd_config")

			opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
			st.with("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
			noDrift(snap, c)

			plan, err := Prepare(context.Background(), opts)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			_, err = Apply(context.Background(), opts, plan)
			if !errors.Is(err, ErrNoConfirmTimer) {
				t.Fatalf("got %v, want ErrNoConfirmTimer", err)
			}
			if got := h.mutations(); len(got) != 0 {
				t.Fatalf("a guarded change was applied with no way to undo it: %v", got)
			}
		})
	}
}

// TestRail7_JournalWrittenBeforeFirstChange proves a process killed
// halfway through still leaves recovery material.
func TestRail7_JournalWrittenBeforeFirstChange(t *testing.T) {
	h := sshdHost(t)
	c := sshdChange(t)
	setSHA(t, &c, h, "/etc/ssh/sshd_config")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
	noDrift(snap, c)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	firstJournal, firstChange := -1, -1
	for i, op := range h.mutations() {
		if firstJournal < 0 && strings.Contains(op, opts.PendingDir) {
			firstJournal = i
		}
		if firstChange < 0 && strings.Contains(op, "/etc/ssh/sshd_config") {
			firstChange = i
		}
	}
	if firstJournal < 0 {
		t.Fatal("no journal was written")
	}
	if firstChange < 0 {
		t.Fatal("the change was never applied, so the ordering assertion proves nothing")
	}
	if firstJournal > firstChange {
		t.Fatal("the machine was changed before anything recorded how to put it back")
	}
}

// TestRail7_RollbackRestoresOriginal proves the timer's side of the
// bargain, running through the same code path the systemd unit invokes.
func TestRail7_RollbackRestoresOriginal(t *testing.T) {
	h := sshdHost(t)
	original, _ := h.ReadFile("/etc/ssh/sshd_config")
	c := sshdChange(t)
	setSHA(t, &c, h, "/etc/ssh/sshd_config")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
	noDrift(snap, c)

	plan, _ := Prepare(context.Background(), opts)
	res, err := Apply(context.Background(), opts, plan)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	changed, _ := h.ReadFile("/etc/ssh/sshd_config")
	if string(changed) == string(original) {
		t.Fatal("the change was never applied, so the rollback assertion proves nothing")
	}

	rb, err := Rollback(context.Background(), opts, res.Pending.Token)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if len(rb.RolledBack) != 1 || len(rb.Failures) != 0 {
		t.Fatalf("rollback reported %d undone, %d failures", len(rb.RolledBack), len(rb.Failures))
	}
	restored, _ := h.ReadFile("/etc/ssh/sshd_config")
	if string(restored) != string(original) {
		t.Fatalf("after rollback the file is %q, want the original %q", restored, original)
	}
	if pendings, _ := listPending(h, opts.PendingDir); len(pendings) != 0 {
		t.Fatal("the journal outlived the rollback")
	}
}

// TestRail7_ConfirmKeepsTheChangeAndCancelsTheTimer proves the other
// outcome: an operator who is still there keeps their change.
func TestRail7_ConfirmKeepsTheChangeAndCancelsTheTimer(t *testing.T) {
	h := sshdHost(t)
	c := sshdChange(t)
	setSHA(t, &c, h, "/etc/ssh/sshd_config")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
	noDrift(snap, c)

	plan, _ := Prepare(context.Background(), opts)
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	applied, _ := h.ReadFile("/etc/ssh/sshd_config")

	if _, err := Confirm(context.Background(), opts); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if !h.ranCommand("systemctl stop " + confirmUnitPrefix) {
		t.Fatalf("the timer was not stopped; commands run were %v", h.runs)
	}
	if pendings, _ := listPending(h, opts.PendingDir); len(pendings) != 0 {
		t.Fatal("the journal outlived the confirmation")
	}
	still, _ := h.ReadFile("/etc/ssh/sshd_config")
	if string(still) != string(applied) {
		t.Fatal("confirming undid the change it was meant to keep")
	}

	// A timer that fires anyway finds nothing to do, which is what makes
	// the race between confirming and firing harmless.
	if _, err := Rollback(context.Background(), opts, "1700000000-deadbeef"); !errors.Is(err, ErrNoPending) {
		t.Fatalf("a late timer found something to undo: %v", err)
	}
}

// TestRail7_ExpiredJournalRollsBackOnReconcile covers the boot-time
// path — the one that runs after an operator who lost access restarted
// the machine, which is when a transient timer no longer exists.
func TestRail7_ExpiredJournalRollsBackOnReconcile(t *testing.T) {
	h := sshdHost(t)
	original, _ := h.ReadFile("/etc/ssh/sshd_config")
	c := sshdChange(t)
	setSHA(t, &c, h, "/etc/ssh/sshd_config")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
	noDrift(snap, c)

	plan, _ := Prepare(context.Background(), opts)
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// The machine comes back up well after the window closed.
	later := opts
	later.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC().Add(time.Hour) }

	rb, err := RollbackExpired(context.Background(), later)
	if err != nil {
		t.Fatalf("RollbackExpired: %v", err)
	}
	if len(rb.RolledBack) != 1 {
		t.Fatalf("the boot-time reconcile undid %d windows, want 1", len(rb.RolledBack))
	}
	restored, _ := h.ReadFile("/etc/ssh/sshd_config")
	if string(restored) != string(original) {
		t.Fatalf("after the reconcile the file is %q, want the original %q", restored, original)
	}
}

// TestRail7_UnexpiredJournalSurvivesReconcile proves the boot-time
// sweep does not undo a window that is still open.
func TestRail7_UnexpiredJournalSurvivesReconcile(t *testing.T) {
	h := sshdHost(t)
	c := sshdChange(t)
	setSHA(t, &c, h, "/etc/ssh/sshd_config")

	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
	noDrift(snap, c)

	plan, _ := Prepare(context.Background(), opts)
	if _, err := Apply(context.Background(), opts, plan); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	rb, err := RollbackExpired(context.Background(), opts)
	if err != nil {
		t.Fatalf("RollbackExpired: %v", err)
	}
	if len(rb.RolledBack) != 0 {
		t.Fatal("the reconcile undid a window that was still open")
	}
}

// TestRail7_GuardedSetCoversEveryWayToLoseAccess pins the scope of the
// guard. Under-guarding costs an operator the machine; over-guarding
// costs them one extra command.
func TestRail7_GuardedSetCoversEveryWayToLoseAccess(t *testing.T) {
	cases := []struct {
		name   string
		change model.Change
		want   bool
	}{
		{"sshd_config", change(t, 1, model.KindConfigModified, model.FacetConfigs, model.ConfigFileItemPrefix+"/etc/ssh/sshd_config", nil, attrs("a", "b")), true},
		{"sshd_config.d drop-in", change(t, 1, model.KindConfigModified, model.FacetConfigs, model.ConfigFileItemPrefix+"/etc/ssh/sshd_config.d/10-hardening.conf", nil, attrs("a", "b")), true},
		{"authorized_keys file", change(t, 1, model.KindConfigModified, model.FacetConfigs, model.ConfigFileItemPrefix+"/root/.ssh/authorized_keys", nil, attrs("a", "b")), true},
		{"ssh key item", change(t, 1, model.KindIdentitySSHKeyAdded, model.FacetIdentity, "identity:sshkey:root:ssh-ed25519:SHA256:x", nil, attrs("a", "b")), true},
		{"any firewall rule", change(t, 1, model.KindFirewallRuleAdded, model.FacetFirewall, "fw:ufw:1", nil, attrs("rule", "22/tcp ALLOW IN Anywhere")), true},
		{"an nginx vhost", change(t, 1, model.KindConfigModified, model.FacetConfigs, model.ConfigFileItemPrefix+"/etc/nginx/nginx.conf", nil, attrs("a", "b")), false},
		{"a sudo rule", change(t, 1, model.KindIdentitySudoerAdded, model.FacetIdentity, "identity:sudoers:/etc/sudoers.d/app", nil, attrs("a", "b")), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isGuarded(tc.change); got != tc.want {
				t.Fatalf("isGuarded = %v, want %v", got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------
// Rail 8 — transactional per change
// ---------------------------------------------------------------

// TestRail8_PartialFailureStopsAndReportsPrecisely is the rail's whole
// claim in one test: the first change applies, the second fails and is
// put back, the third is never started, and the report says exactly
// that.
func TestRail8_PartialFailureStopsAndReportsPrecisely(t *testing.T) {
	h := newFakeHost(t).withBinary("nginx")
	h.withFile("/etc/nginx/a.conf", "a-now", 0o644)
	h.withFile("/etc/nginx/b.conf", "b-now", 0o644)
	h.withFile("/etc/nginx/c.conf", "c-now", 0o644)
	// The second write fails at the filesystem, after its undo entry is
	// already recorded. It fails once, so putting the file back
	// afterwards still works — which is the ordinary shape of a failed
	// change, and the shape this rail is about.
	h.failWriteOnce("/etc/nginx/b.conf", errors.New("read-only file system"))

	var changes []model.Change
	for i, name := range []string{"a", "b", "c"} {
		c := change(t, i+1, model.KindConfigModified, model.FacetConfigs,
			model.ConfigFileItemPrefix+"/etc/nginx/"+name+".conf",
			attrs("storage", "content", "redacted_lines", "0", "sha256", "old", "size", "5", "mode", "0644", "uid", "0", "gid", "0"),
			attrs("storage", "content", "redacted_lines", "0", "size", "5", "mode", "0644", "uid", "0", "gid", "0"))
		setSHA(t, &c, h, "/etc/nginx/"+name+".conf")
		changes = append(changes, c)
	}

	opts, snap, st := testOptions(h, changes, 1, 2, 3)
	for _, name := range []string{"a", "b", "c"} {
		st.with("/etc/nginx/"+name+".conf", name+"-restored")
	}
	noDrift(snap, changes...)

	plan, err := Prepare(context.Background(), opts)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	res, err := Apply(context.Background(), opts, plan)
	if err == nil {
		t.Fatal("Apply reported success despite a change failing")
	}

	want := map[int]ChangeStatus{1: StatusApplied, 2: StatusRolledBack, 3: StatusNotAttempted}
	for _, cr := range res.Changes {
		if cr.Status != want[cr.ID] {
			t.Errorf("change #%d: status %s, want %s", cr.ID, cr.Status, want[cr.ID])
		}
	}

	// The change that succeeded stays applied; the one that failed left
	// nothing behind; the one never started was never touched.
	if got, _ := h.ReadFile("/etc/nginx/a.conf"); string(got) != "a-restored" {
		t.Errorf("the change that succeeded was not applied: %q", got)
	}
	if got, _ := h.ReadFile("/etc/nginx/b.conf"); string(got) != "b-now" {
		t.Errorf("the change that failed left the file as %q, want it untouched", got)
	}
	if got, _ := h.ReadFile("/etc/nginx/c.conf"); string(got) != "c-now" {
		t.Errorf("a change after the failure was applied anyway: %q", got)
	}
}

// TestRail8_UnrecoverableFailureIsReportedLoudly covers the worse case:
// a change failed and rewind could not put its own work back either.
//
// That is the one situation an operator has to be told about
// immediately, so it gets a status of its own rather than being folded
// into an ordinary failure. A machine left half-changed and reported as
// merely "failed" is how someone finds out days later.
func TestRail8_UnrecoverableFailureIsReportedLoudly(t *testing.T) {
	h := newFakeHost(t).withBinary("nginx")
	h.withFile("/etc/nginx/a.conf", "a-now", 0o644)
	h.failWrite("/etc/nginx/a.conf", errors.New("read-only file system"))

	c := change(t, 1, model.KindConfigModified, model.FacetConfigs,
		model.ConfigFileItemPrefix+"/etc/nginx/a.conf",
		attrs("storage", "content", "redacted_lines", "0", "sha256", "old", "size", "5", "mode", "0644", "uid", "0", "gid", "0"),
		attrs("storage", "content", "redacted_lines", "0", "size", "5", "mode", "0644", "uid", "0", "gid", "0"))
	setSHA(t, &c, h, "/etc/nginx/a.conf")

	opts, snap, st := testOptions(h, []model.Change{c}, 1)
	st.with("/etc/nginx/a.conf", "a-restored")
	noDrift(snap, c)

	plan, _ := Prepare(context.Background(), opts)
	res, err := Apply(context.Background(), opts, plan)
	if err == nil {
		t.Fatal("Apply reported success despite the write failing")
	}
	if res.Changes[0].Status != StatusIncomplete {
		t.Fatalf("status %s, want incomplete", res.Changes[0].Status)
	}
}

// TestRail8_FailedChangeLeavesNoPartialWrite proves that a change which
// fails after writing puts the exact original bytes back, rather than
// truncating or half-restoring.
func TestRail8_FailedChangeLeavesNoPartialWrite(t *testing.T) {
	h := nginxHost(t)
	h.answers("nginx -t", "nginx: configuration file test failed", errors.New("exit 1"))
	original, _ := h.ReadFile("/etc/nginx/nginx.conf")
	originalInfo, _ := h.Stat("/etc/nginx/nginx.conf")

	c := nginxConfChange(t)
	setSHA(t, &c, h, "/etc/nginx/nginx.conf")
	opts, snap, st := testOptions(h, []model.Change{c}, c.ID)
	st.with("/etc/nginx/nginx.conf", "restored-but-broken")
	noDrift(snap, c)

	plan, _ := Prepare(context.Background(), opts)
	if _, err := Apply(context.Background(), opts, plan); err == nil {
		t.Fatal("Apply succeeded despite validation failing")
	}

	after, _ := h.ReadFile("/etc/nginx/nginx.conf")
	afterInfo, _ := h.Stat("/etc/nginx/nginx.conf")
	if string(after) != string(original) {
		t.Fatalf("content is %q, want the original %q", after, original)
	}
	if afterInfo.Mode.Perm() != originalInfo.Mode.Perm() {
		t.Fatalf("mode is %04o, want %04o", afterInfo.Mode.Perm(), originalInfo.Mode.Perm())
	}
}

// ---------------------------------------------------------------
// helpers for the taxonomy-wide tests
// ---------------------------------------------------------------

// facetForKind maps a kind to the facet it comes from, so a synthetic
// change looks like one the differ would really produce.
func facetForKind(kind model.ChangeKind) model.FacetKind {
	name, _, _ := strings.Cut(string(kind), ".")
	switch name {
	case "port":
		return model.FacetPorts
	case "service":
		return model.FacetServices
	case "package":
		return model.FacetPackages
	case "config", "secret":
		return model.FacetConfigs
	case "firewall":
		return model.FacetFirewall
	case "cron":
		return model.FacetCron
	default:
		return model.FacetIdentity
	}
}

// subjectForKind builds an item key of the right shape for a kind.
func subjectForKind(kind model.ChangeKind) string {
	switch facetForKind(kind) {
	case model.FacetPorts:
		return "port:tcp:0.0.0.0:6379"
	case model.FacetServices:
		return "unit:redis.service"
	case model.FacetPackages:
		return "pkg:redis-tools"
	case model.FacetConfigs:
		if strings.HasPrefix(string(kind), "secret.") {
			return model.ConfigSecretItemPrefix + "/etc/app.env:API_KEY"
		}
		return model.ConfigFileItemPrefix + "/etc/hosts"
	case model.FacetFirewall:
		return "fw:nft:filter:input:0"
	case model.FacetCron:
		return "cron:timer:backup.timer"
	default:
		switch {
		case strings.Contains(string(kind), "sudoer"):
			return "identity:sudoers:/etc/sudoers.d/app"
		case strings.Contains(string(kind), "ssh_key"):
			return "identity:sshkey:root:ssh-ed25519:SHA256:abc"
		case strings.Contains(string(kind), "group"):
			return "identity:group:sudo"
		}
		return "identity:user:deploy"
	}
}
