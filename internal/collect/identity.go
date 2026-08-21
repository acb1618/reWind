package collect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rewind-project/rewind/internal/model"
	"github.com/rewind-project/rewind/internal/redact"
)

// sshAuthorizedKeysFiles are the filenames checked under each user's
// ~/.ssh for authorized keys.
var sshAuthorizedKeysFiles = []string{"authorized_keys", "authorized_keys2"}

// IdentityCollector collects the account surface: users and groups
// from /etc/passwd and /etc/group, /etc/sudoers and the sudoers
// files under /etc/sudoers.d, and SSH authorized_keys — as fingerprints only. It
// never emits a password field or key material; see
// TestIdentityCollector_NeverEmitsSecretMaterial for the invariant
// this collector must uphold.
type IdentityCollector struct {
	readFile readFileFunc
	readDir  readDirFunc
}

// NewIdentityCollector returns an IdentityCollector that reads the
// real filesystem.
func NewIdentityCollector() *IdentityCollector {
	return &IdentityCollector{readFile: safeReadFile, readDir: realReadDir}
}

// Kind identifies this collector's facet as identity.
func (c *IdentityCollector) Kind() model.FacetKind { return model.FacetIdentity }

// Available always returns true: /etc/passwd and /etc/group are
// present on every Linux system this daemon targets.
func (c *IdentityCollector) Available() bool { return true }

// Collect gathers users, groups, sudoers files, and SSH key
// fingerprints into one identity facet.
func (c *IdentityCollector) Collect(ctx context.Context) (model.Facet, error) {
	started := time.Now().UTC()
	var items []model.Item
	var errs []string
	var users []passwdEntry

	if b, err := c.readOptional("/etc/passwd"); err != nil {
		errs = append(errs, fmt.Sprintf("/etc/passwd: %v", err))
	} else if b != nil {
		users = parsePasswd(b)
		for _, u := range users {
			items = append(items, model.Item{
				Key: model.ItemKey(fmt.Sprintf("identity:user:%s", u.Name)),
				Attrs: model.Attrs{
					"uid":   u.UID,
					"gid":   u.GID,
					"home":  u.Home,
					"shell": u.Shell,
				},
			})
		}
	}

	if b, err := c.readOptional("/etc/group"); err != nil {
		errs = append(errs, fmt.Sprintf("/etc/group: %v", err))
	} else if b != nil {
		for _, g := range parseGroup(b) {
			members := append([]string{}, g.Members...)
			sort.Strings(members)
			items = append(items, model.Item{
				Key: model.ItemKey(fmt.Sprintf("identity:group:%s", g.Name)),
				Attrs: model.Attrs{
					"gid":     g.GID,
					"members": strings.Join(members, ","),
				},
			})
		}
	}

	// /etc/sudoers itself, then the drop-ins. The main file is the
	// one an operator edits with visudo, and leaving it uncollected
	// made the highest-severity privilege change on the box
	// invisible: identity.sudoer_* is CRITICAL, but could only ever
	// fire for a drop-in.
	if b, err := c.readOptional(sudoersFile); err != nil {
		errs = append(errs, fmt.Sprintf("%s: %v", sudoersFile, err))
	} else if b != nil {
		items = append(items, sudoersItem(sudoersFile, b))
	}

	if entries, err := c.readOptionalDir(sudoersDir); err != nil {
		errs = append(errs, fmt.Sprintf("%s: %v", sudoersDir, err))
	} else {
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), "~") {
				continue
			}
			p := sudoersDir + "/" + e.Name()
			b, err := c.readFile(p)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", p, err))
				continue
			}
			items = append(items, sudoersItem(p, b))
		}
	}

	for _, u := range users {
		if u.Home == "" {
			continue
		}
		for _, fname := range sshAuthorizedKeysFiles {
			p := u.Home + "/.ssh/" + fname
			b, err := c.readFile(p)
			if err != nil {
				continue // absent .ssh or authorized_keys is the common case
			}
			keys, perr := parseAuthorizedKeys(b)
			if perr != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", p, perr))
			}
			for _, k := range keys {
				items = append(items, model.Item{
					Key: model.ItemKey(fmt.Sprintf("identity:sshkey:%s:%s:%s", u.Name, k.keyType, k.fingerprint)),
					Attrs: model.Attrs{
						"user":        u.Name,
						"keytype":     k.keyType,
						"fingerprint": k.fingerprint,
					},
				})
			}
		}
	}

	return buildFacet(model.FacetIdentity, items, errs, started), nil
}

// sudoersFile and sudoersDir are the two halves of the sudo policy:
// the file visudo edits and the drop-in directory it includes. Both
// are collected, and both are keyed by full path so that
// /etc/sudoers and a drop-in literally named "sudoers" cannot
// collide.
const (
	sudoersFile = "/etc/sudoers"
	sudoersDir  = "/etc/sudoers.d"
)

// sudoersItem turns one sudoers file's bytes into an item, keyed by
// its full path.
//
// A sudoers file is file content, so it goes through the same
// redaction boundary every other collector's file content does. A
// NOPASSWD rule is configuration and stays visible; a password baked
// into a command in one is not, and does not.
func sudoersItem(p string, content []byte) model.Item {
	res := redact.Apply(path.Base(p), content)
	attrs := model.Attrs{
		"storage":        string(model.StorageMetadata),
		"redacted_lines": strconv.Itoa(res.RedactedLines),
		"sha256":         redact.HashContent(content),
	}
	if res.Disposition == redact.StoreContent {
		attrs["storage"] = model.StorageContent
		attrs["content"] = string(res.Content)
	} else {
		attrs["reason"] = string(res.Reason)
	}
	return model.Item{
		Key:   model.ItemKey(fmt.Sprintf("identity:sudoers:%s", p)),
		Attrs: attrs,
	}
}

// readOptional reads p, treating a not-exist error as "nothing
// here" (nil, nil) rather than a collection failure.
func (c *IdentityCollector) readOptional(p string) ([]byte, error) {
	b, err := c.readFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return b, nil
}

// readOptionalDir lists dir, treating a not-exist error as "nothing
// here" (nil, nil) rather than a collection failure.
func (c *IdentityCollector) readOptionalDir(dir string) ([]os.DirEntry, error) {
	entries, err := c.readDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return entries, nil
}

// sshKey is one parsed authorized_keys line, reduced to only what is
// safe to store: the key type and a fingerprint. The base64 key
// material itself is discarded after hashing and never retained.
type sshKey struct {
	keyType     string
	fingerprint string
}

// parseAuthorizedKeys parses an authorized_keys file into fingerprint
// records. Each non-comment, non-blank line is expected to be
// "<keytype> <base64-key> [comment...]"; a line whose key field
// doesn't base64-decode is skipped and reported back as an error
// without discarding lines already parsed. The comment field, if
// present, is discarded: it's free-form and not needed to identify
// the key.
func parseAuthorizedKeys(b []byte) ([]sshKey, error) {
	var keys []sshKey
	var badLines int

	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			badLines++
			continue
		}
		// Options-prefixed lines (e.g. "command=\"...\" ssh-rsa ...")
		// put the key type in a later field; find the first field that
		// looks like a known key type.
		typeIdx := -1
		for i, f := range fields {
			if isSSHKeyType(f) {
				typeIdx = i
				break
			}
		}
		if typeIdx < 0 || typeIdx+1 >= len(fields) {
			badLines++
			continue
		}
		keyType, blob := fields[typeIdx], fields[typeIdx+1]

		raw, err := base64.StdEncoding.DecodeString(blob)
		if err != nil {
			badLines++
			continue
		}
		sum := sha256.Sum256(raw)
		fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		keys = append(keys, sshKey{keyType: keyType, fingerprint: fp})
	}
	if err := sc.Err(); err != nil {
		return keys, err
	}
	if badLines > 0 {
		return keys, fmt.Errorf("%d unparseable authorized_keys line(s)", badLines)
	}
	return keys, nil
}

// sshKeyTypes are the key-type tokens recognized in an
// authorized_keys line.
var sshKeyTypes = map[string]bool{
	"ssh-rsa":                            true,
	"ssh-dss":                            true,
	"ssh-ed25519":                        true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// isSSHKeyType reports whether s is a recognized SSH public key type
// token.
func isSSHKeyType(s string) bool {
	return sshKeyTypes[s]
}

// AuthorizedKeyFingerprint returns the OpenSSH-style SHA256
// fingerprint of one authorized_keys line, and whether the line held a
// public key at all. A blank line, a comment, or an unparseable line
// returns ("", false).
//
// It is exported for internal/revert, which undoes an added SSH key by
// deleting the authorized_keys line whose fingerprint matches the one
// recorded on the change. Both sides must compute the fingerprint the
// same way or the revert would delete the wrong line — or no line —
// so there is exactly one implementation and this is it.
//
// Like parseAuthorizedKeys, it discards the key blob immediately after
// hashing: the raw key bytes never leave this function.
func AuthorizedKeyFingerprint(line string) (string, bool) {
	keys, err := parseAuthorizedKeys([]byte(line))
	if err != nil || len(keys) != 1 {
		return "", false
	}
	return keys[0].fingerprint, true
}
