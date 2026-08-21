package revert

import (
	"context"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/rewind-project/rewind/internal/collect"
	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// sudoersMode is what a sudoers file must be. sudo refuses to read one
// that is group- or world-writable, so restoring the recorded mode is
// not enough — a file that was already wrong stays wrong, and sudo
// stops working. rewind writes the correct mode, always.
const sudoersMode os.FileMode = 0o440

// sudoersExecutor puts a sudo policy file back.
//
// Nothing here can add a privilege that was not there before: every
// path is a restore of bytes rewind recorded at an earlier snapshot,
// and a file whose secret content was withheld is refused by the
// reversibility gate before it reaches this executor.
type sudoersExecutor struct{}

func (sudoersExecutor) kinds() []model.ChangeKind {
	return []model.ChangeKind{
		model.KindIdentitySudoerAdded,
		model.KindIdentitySudoerModified,
		model.KindIdentitySudoerRemoved,
	}
}

func (e sudoersExecutor) prepare(ctx context.Context, env *runEnv, c model.Change) (*preparation, error) {
	p, ok := strings.CutPrefix(string(c.Subject), "identity:sudoers:")
	if !ok || p == "" {
		return nil, fmt.Errorf("revert: this change does not name a sudo policy file")
	}
	if err := guardPath(env.host, p, sudoersDomain{}); err != nil {
		return nil, err
	}
	safe := redact.SanitizeText(p)

	if c.Kind == model.KindIdentitySudoerAdded {
		if p == "/etc/sudoers" {
			// Every machine has this file, so a change claiming it was
			// newly created is describing something rewind did not see
			// before rather than a file that can be removed. Deleting it
			// would break sudo for everyone on the machine at once.
			return nil, fmt.Errorf("%w: %s is sudo's main policy file, and deleting it would take sudo away from everyone at once. If its rules should not be there, edit them with visudo while you still have a session open", ErrRefused, safe)
		}
		return e.prepareRemoval(env, p, safe)
	}

	// Modified and removed both put recorded bytes back.
	if c.Before == nil {
		return nil, fmt.Errorf("revert: this change has no earlier version of %s to put back", safe)
	}
	if c.Before[model.AttrStorage] != model.StorageContent {
		return nil, fmt.Errorf("%w: rewind kept only a description of %s, not its contents", ErrRedacted, safe)
	}
	if n := c.Before[model.AttrRedactedLines]; n != "" && n != "0" {
		return nil, fmt.Errorf("%w: %s had %s line(s) with a secret removed", ErrRedacted, safe, n)
	}
	content := []byte(c.Before["content"])
	if redact.ContainsRedaction(c.Before["content"]) {
		return nil, fmt.Errorf("%w: %s", ErrRedacted, safe)
	}

	v, hasValidator := validatorFor(p)
	if hasValidator {
		if err := ensureValidatorAvailable(env.host, v); err != nil {
			return nil, err
		}
	}

	prep := &preparation{validator: validatorName(v, hasValidator)}
	prep.steps = append(prep.steps,
		Step{Kind: StepWrite, Path: p,
			Description: fmt.Sprintf("Put %s back to the sudo rules it held before this change, owned by root and readable only by root.", safe)},
	)
	if hasValidator {
		prep.steps = append(prep.steps, Step{
			Kind: StepCheck, Path: p, Command: v.Name,
			Description: validationStepText(v, p),
		})
	}
	prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
		return applyFileRestore(ctx, env, undo, fileRestore{
			path: p, content: content, mode: sudoersMode, uid: 0, gid: 0,
			expectSHA: "", domain: domainRef{Name: domainNameSudoers},
			validator: v, hasValidator: hasValidator,
		})
	}
	return prep, nil
}

func (sudoersExecutor) prepareRemoval(env *runEnv, p, safe string) (*preparation, error) {
	prep := &preparation{steps: []Step{{
		Kind: StepRemove, Path: p,
		Description: fmt.Sprintf("Delete %s, a sudo rule file that did not exist before this change. Whatever extra permissions it granted go away with it.", safe),
	}}}
	prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
		live, info, err := readLive(env.host, p)
		if err != nil {
			return err
		}
		if live == nil {
			return nil
		}
		if err := undo.push(undoOp{
			Op: undoWriteFile, Path: p, Content: live,
			Mode: uint32(info.Mode.Perm()), UID: info.UID, GID: info.GID,
			Domain: domainRef{Name: domainNameSudoers}, Describe: "put " + safe + " back",
		}); err != nil {
			return err
		}
		if err := env.host.Remove(p); err != nil {
			return err
		}
		return nil
	}
	return prep, nil
}

// sshKeyExecutor removes an SSH key that was added.
//
// Only the addition is undoable, and the reason is structural rather
// than a policy choice: the collector hashes a key into a fingerprint
// and throws the key material away, so the bytes needed to put a
// removed key back do not exist anywhere in the store. A key that was
// added can still be found and deleted, because a fingerprint is enough
// to recognise it.
type sshKeyExecutor struct{}

func (sshKeyExecutor) kinds() []model.ChangeKind {
	return []model.ChangeKind{model.KindIdentitySSHKeyAdded}
}

func (sshKeyExecutor) prepare(_ context.Context, env *runEnv, c model.Change) (*preparation, error) {
	if c.After == nil {
		return nil, fmt.Errorf("revert: this change does not say which key was added")
	}
	fingerprint := c.After["fingerprint"]
	user := c.After["user"]
	if fingerprint == "" || user == "" {
		return nil, fmt.Errorf("revert: this change does not identify the key well enough to find it again")
	}
	home := c.After["home"]
	if home == "" {
		home = path.Join("/home", user)
		if user == "root" {
			home = "/root"
		}
	}
	d := authorizedKeysDomain{home: home}

	// Both spellings are watched by the collector, so both are searched
	// here. A key added to authorized_keys2 grants exactly the same
	// access as one in authorized_keys.
	var targets []string
	for _, name := range []string{"authorized_keys", "authorized_keys2"} {
		p := path.Join(home, ".ssh", name)
		if err := guardPath(env.host, p, d); err != nil {
			continue
		}
		targets = append(targets, p)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("revert: rewind cannot safely reach the .ssh directory for %s", redact.SanitizeText(user))
	}

	safeUser := redact.SanitizeText(user)
	prep := &preparation{steps: []Step{{
		Kind: StepWrite, Path: targets[0],
		Description: fmt.Sprintf("Remove the SSH key %s from the accounts file for %s, so whoever holds it can no longer log in as %s.",
			redact.SanitizeText(fingerprint), safeUser, safeUser),
	}}}

	prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
		removed := false
		for _, p := range targets {
			live, info, err := readLive(env.host, p)
			if err != nil || live == nil {
				continue
			}
			kept, found := dropKeyLine(string(live), fingerprint)
			if !found {
				continue
			}
			if err := undo.push(undoOp{
				Op: undoWriteFile, Path: p, Content: live,
				Mode: uint32(info.Mode.Perm()), UID: info.UID, GID: info.GID,
				Domain:   domainRef{Name: domainNameAuthorizedKeys, Home: home},
				Describe: "put the key back in " + redact.SanitizeText(p),
			}); err != nil {
				return err
			}
			if err := env.host.WriteFile(p, []byte(kept), info.Mode.Perm(), info.UID, info.GID); err != nil {
				return err
			}
			removed = true
		}
		if !removed {
			return fmt.Errorf("revert: that key is no longer in %s's account, so there is nothing to remove", safeUser)
		}
		return nil
	}
	return prep, nil
}

// dropKeyLine returns the file with the line holding this fingerprint
// removed, and whether it was found.
//
// Matching is by fingerprint rather than by the literal line, computed
// through the same function the collector uses. A key's line can differ
// in whitespace, in options, and in its trailing comment while being
// the same key — and deleting a line because it looked similar is how a
// revert removes the wrong person's access.
func dropKeyLine(content, fingerprint string) (string, bool) {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	found := false
	for _, line := range lines {
		if fp, ok := collect.AuthorizedKeyFingerprint(line); ok && fp == fingerprint {
			found = true
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n"), found
}
