package revert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// configExecutor puts a watched configuration file back the way it was.
type configExecutor struct{}

func (configExecutor) kinds() []model.ChangeKind {
	return []model.ChangeKind{
		model.KindConfigCreated,
		model.KindConfigModified,
		model.KindConfigDeleted,
		model.KindConfigPermissionsChanged,
	}
}

func (e configExecutor) prepare(ctx context.Context, env *runEnv, c model.Change) (*preparation, error) {
	path, ok := strings.CutPrefix(string(c.Subject), model.ConfigFileItemPrefix)
	if !ok {
		return nil, fmt.Errorf("revert: this change does not name a configuration file")
	}
	if err := guardPath(env.host, path, env.configs); err != nil {
		return nil, err
	}

	switch c.Kind {
	case model.KindConfigCreated:
		return e.prepareRemoval(ctx, env, c, path)
	case model.KindConfigPermissionsChanged:
		return e.preparePermissions(env, c, path)
	default: // modified, deleted — both restore recorded bytes
		return e.prepareRestore(ctx, env, c, path)
	}
}

// prepareRestore puts back the file's earlier content, mode and owner.
// It covers both a file that was edited and one that was deleted; the
// only difference is whether anything is there now.
func (e configExecutor) prepareRestore(ctx context.Context, env *runEnv, c model.Change, path string) (*preparation, error) {
	if c.Before == nil {
		return nil, fmt.Errorf("revert: this change has no earlier version of %s to put back", redact.SanitizeText(path))
	}
	// The reversibility gate has already refused a file whose bytes we
	// withheld, so reaching here without stored content would be a
	// contradiction. Checking anyway costs nothing and turns a possible
	// wrong-bytes write into a plain refusal.
	if c.Before[model.AttrStorage] != model.StorageContent {
		return nil, fmt.Errorf("%w: rewind kept only a description of %s, not its contents", ErrRedacted, redact.SanitizeText(path))
	}
	if n := c.Before[model.AttrRedactedLines]; n != "" && n != "0" {
		return nil, fmt.Errorf("%w: %s had %s line(s) with a secret removed", ErrRedacted, redact.SanitizeText(path), n)
	}

	content, err := env.store.GetConfigContent(ctx, env.from, path)
	if err != nil {
		return nil, fmt.Errorf("revert: reading the earlier version of %s: %w", redact.SanitizeText(path), err)
	}
	mode, uid, gid := fileMetaFrom(c.Before)

	v, hasValidator := validatorFor(path)
	if hasValidator {
		if err := ensureValidatorAvailable(env.host, v); err != nil {
			return nil, err
		}
	}
	reloadArgv, hasReload := reloadArgvFor(ctx, env, path)

	prep := &preparation{validator: validatorName(v, hasValidator)}
	prep.steps = append(prep.steps, Step{
		Kind: StepWrite, Path: path,
		Description: fmt.Sprintf("Put %s back to the %s bytes it held before this change.", redact.SanitizeText(path), c.Before["size"]),
	})
	if hasValidator {
		prep.steps = append(prep.steps, Step{
			Kind: StepCheck, Path: path, Command: v.Name,
			Description: validationStepText(v, path),
		})
	}
	if hasReload {
		prep.steps = append(prep.steps, Step{
			Kind: StepReload, Command: strings.Join(reloadArgv, " "),
			Description: "Tell the service to re-read its configuration.",
		})
	}

	prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
		return applyFileRestore(ctx, env, undo, fileRestore{
			path: path, content: content, mode: mode, uid: uid, gid: gid,
			expectSHA: c.After[model.AttrSHA256], domain: domainRef{Name: domainNameConfigs},
			validator: v, hasValidator: hasValidator,
			reloadArgv: reloadArgv, hasReload: hasReload,
		})
	}
	return prep, nil
}

// prepareRemoval deletes a file that did not exist before the change.
func (e configExecutor) prepareRemoval(ctx context.Context, env *runEnv, c model.Change, path string) (*preparation, error) {
	reloadArgv, hasReload := reloadArgvFor(ctx, env, path)

	prep := &preparation{}
	prep.steps = append(prep.steps, Step{
		Kind: StepRemove, Path: path,
		Description: fmt.Sprintf("Delete %s, which did not exist before this change.", redact.SanitizeText(path)),
	})
	if hasReload {
		prep.steps = append(prep.steps, Step{
			Kind: StepReload, Command: strings.Join(reloadArgv, " "),
			Description: "Tell the service to re-read its configuration.",
		})
	}

	expectSHA := ""
	if c.After != nil {
		expectSHA = c.After[model.AttrSHA256]
	}
	prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
		live, info, err := readLive(env.host, path)
		if err != nil {
			return err
		}
		if live == nil {
			// Already gone. Nothing to do, and nothing to undo — the
			// end state the operator asked for is the state on disk.
			return nil
		}
		if err := checkContentDrift(env, path, live, expectSHA); err != nil {
			return err
		}
		if err := undo.push(undoOp{
			Op: undoWriteFile, Path: path, Content: live,
			Mode: uint32(info.Mode.Perm()), UID: info.UID, GID: info.GID,
			Domain:   domainRef{Name: domainNameConfigs},
			Describe: "put " + redact.SanitizeText(path) + " back",
		}); err != nil {
			return err
		}
		if err := env.host.Remove(path); err != nil {
			return err
		}
		if hasReload {
			if err := pushReload(undo, reloadArgv); err != nil {
				return err
			}
			if err := runReload(ctx, env, reloadArgv); err != nil {
				return err
			}
		}
		return nil
	}
	return prep, nil
}

// preparePermissions restores mode and ownership without touching a
// single byte of content. Separating it from a content restore is not
// tidiness: a file whose contents rewind was not allowed to store can
// still have its permissions put back, and treating the two together
// would refuse a revert that is entirely safe.
func (e configExecutor) preparePermissions(env *runEnv, c model.Change, path string) (*preparation, error) {
	if c.Before == nil {
		return nil, fmt.Errorf("revert: this change has no earlier permissions for %s to put back", redact.SanitizeText(path))
	}
	mode, uid, gid := fileMetaFrom(c.Before)

	prep := &preparation{}
	prep.steps = append(prep.steps, Step{
		Kind: StepPermissions, Path: path,
		Command: fmt.Sprintf("chmod %04o %s && chown %d:%d %s", mode.Perm(), path, uid, gid, path),
		Description: fmt.Sprintf("Put back who may read and write %s, without changing anything inside it.",
			redact.SanitizeText(path)),
	})
	prep.apply = func(ctx context.Context, env *runEnv, undo *undoStack) error {
		info, err := env.host.Stat(path)
		if err != nil {
			return err
		}
		if err := undo.push(undoOp{
			Op: undoChmodChown, Path: path,
			Mode: uint32(info.Mode.Perm()), UID: info.UID, GID: info.GID,
			Domain:   domainRef{Name: domainNameConfigs},
			Describe: "put back the permissions on " + redact.SanitizeText(path),
		}); err != nil {
			return err
		}
		if err := env.host.Chmod(path, mode); err != nil {
			return err
		}
		if uid >= 0 && gid >= 0 {
			if err := env.host.Chown(path, uid, gid); err != nil {
				return err
			}
		}
		return nil
	}
	return prep, nil
}

// fileRestore is one content restore's resolved inputs.
type fileRestore struct {
	path      string
	content   []byte
	mode      os.FileMode
	uid, gid  int
	expectSHA string
	domain    domainRef

	validator    validator
	hasValidator bool
	reloadArgv   []string
	hasReload    bool
}

// applyFileRestore performs a validated, reversible file replacement.
//
// This is where rail 6 and rail 8 meet, and the order is the whole
// point. A checker that can test a candidate runs before anything is
// touched, so a bad restore never reaches the real path at all. A
// checker that can only test what is installed runs after the write —
// and the undo entry is pushed before that check, so a failure unwinds
// to the exact bytes that were there a moment ago. Either way the file
// is never left in a state its own service would reject.
func applyFileRestore(ctx context.Context, env *runEnv, undo *undoStack, r fileRestore) error {
	live, info, err := readLive(env.host, r.path)
	if err != nil {
		return err
	}
	if live != nil {
		if err := checkContentDrift(env, r.path, live, r.expectSHA); err != nil {
			return err
		}
	}

	if r.hasValidator && r.validator.candidate {
		candidate, cleanup, err := stageCandidate(env.host, env.stagingDir(), r.path, r.content, r.mode)
		if err != nil {
			return err
		}
		err = runValidator(ctx, env.host, r.validator, candidate)
		cleanup()
		if err != nil {
			return err
		}
	}

	// The undo goes in before the write, so a process killed between
	// the two leaves a record that puts the file back rather than a
	// changed file nothing can account for.
	restoreOp := undoOp{
		Op: undoRemoveFile, Path: r.path, Domain: r.domain,
		Describe: "remove " + redact.SanitizeText(r.path) + " again",
	}
	if live != nil {
		restoreOp = undoOp{
			Op: undoWriteFile, Path: r.path, Content: live,
			Mode: uint32(info.Mode.Perm()), UID: info.UID, GID: info.GID, Domain: r.domain,
			Describe: "put " + redact.SanitizeText(r.path) + " back",
		}
	}
	if err := undo.push(restoreOp); err != nil {
		return err
	}
	if err := env.host.WriteFile(r.path, r.content, r.mode, r.uid, r.gid); err != nil {
		return err
	}

	if r.hasValidator && !r.validator.candidate {
		if err := runValidator(ctx, env.host, r.validator, r.path); err != nil {
			return err
		}
	}

	if r.hasReload {
		if err := pushReload(undo, r.reloadArgv); err != nil {
			return err
		}
		if err := runReload(ctx, env, r.reloadArgv); err != nil {
			return err
		}
	}
	return nil
}

// readLive reads a file's current bytes and metadata, reporting nil
// content when the path does not exist. A missing file is an ordinary
// state here — it is how restoring a deleted file begins.
func readLive(h Host, path string) ([]byte, FileInfo, error) {
	info, err := h.Stat(path)
	if err != nil {
		if os.IsNotExist(unwrapPathErr(err)) {
			return nil, FileInfo{}, nil
		}
		return nil, FileInfo{}, err
	}
	if !info.Mode.IsRegular() {
		return nil, FileInfo{}, fmt.Errorf("%s: %w", redact.SanitizeText(path), ErrNotRegularFile)
	}
	data, err := h.ReadFile(path)
	if err != nil {
		return nil, FileInfo{}, err
	}
	return data, info, nil
}

// checkContentDrift is the second half of rail 4, run at the last
// possible moment.
//
// The facet-level drift check already compared what the collectors saw
// against what the change recorded, but that comparison happened
// seconds ago and the file is about to be overwritten. Re-reading here
// closes the window between the two — the window in which an operator
// in another terminal saves the edit that this write is about to
// destroy.
func checkContentDrift(env *runEnv, path string, live []byte, expectSHA string) error {
	if env.force || expectSHA == "" {
		return nil
	}
	sum := sha256.Sum256(live)
	if got := hex.EncodeToString(sum[:]); got != expectSHA {
		return fmt.Errorf("%w: %s is not what it was when this change was recorded, so something edited it since. Reverting now would throw that newer edit away",
			ErrDrift, redact.SanitizeText(path))
	}
	return nil
}

// fileMetaFrom reads mode and ownership off a change's attributes,
// falling back to values that mean "leave it alone" when the collector
// did not record them.
func fileMetaFrom(attrs model.Attrs) (os.FileMode, int, int) {
	mode := os.FileMode(0o644)
	if m, err := strconv.ParseUint(attrs["mode"], 8, 32); err == nil {
		mode = os.FileMode(m).Perm()
	}
	uid, gid := -1, -1
	if v, err := strconv.Atoi(attrs["uid"]); err == nil {
		uid = v
	}
	if v, err := strconv.Atoi(attrs["gid"]); err == nil {
		gid = v
	}
	return mode, uid, gid
}

func validatorName(v validator, has bool) string {
	if !has {
		return ""
	}
	return v.Name
}

func validationStepText(v validator, path string) string {
	if v.candidate {
		return fmt.Sprintf("Check the restored file with %s before putting it in place. If it does not pass, %s is left exactly as it is now.",
			v.Name, redact.SanitizeText(path))
	}
	return fmt.Sprintf("Check the configuration with %s. If it does not pass, %s is put straight back and the service is not touched.",
		v.Name, redact.SanitizeText(path))
}

// reloadArgvFor resolves the reload command, honouring --no-reload.
func reloadArgvFor(ctx context.Context, env *runEnv, path string) ([]string, bool) {
	if env.noReload {
		return nil, false
	}
	return reloadFor(ctx, env.host, path)
}

func pushReload(undo *undoStack, argv []string) error {
	return undo.push(undoOp{
		Op: undoReload, Argv: argv,
		Describe: "tell the service to re-read its configuration",
	})
}

func runReload(ctx context.Context, env *runEnv, argv []string) error {
	out, err := env.host.Run(ctx, argv[0], argv[1:]...)
	if err != nil {
		return fmt.Errorf("revert: the file was restored, but the service would not reload: %s: %w",
			redact.SanitizeText(trimOutput(out)), err)
	}
	return nil
}
