package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"strings"
)

// Disposition is what the redactor decided may be stored for a file.
type Disposition int

const (
	// StoreContent means the file's bytes may be stored, after the
	// redaction Result.Content carries.
	StoreContent Disposition = iota
	// StoreMetadata means only metadata, key names, and value hashes
	// may be stored. The bytes never leave the collector.
	StoreMetadata
)

// String renders a Disposition for an item attribute and for doctor
// output.
func (d Disposition) String() string {
	if d == StoreMetadata {
		return "metadata"
	}
	return "content"
}

// Reason names why a file is not stored as content. It is recorded on
// the item so an operator can see, per file, which rule applied.
type Reason string

const (
	// ReasonNone is the empty reason carried by a stored file.
	ReasonNone Reason = ""
	// ReasonSecretName means the file's name alone marks it as secret
	// material.
	ReasonSecretName Reason = "secret_name"
	// ReasonPEMPrivateKey means the file contains a PEM private key
	// block, whatever it is called.
	ReasonPEMPrivateKey Reason = "pem_private_key"
	// ReasonBinary means the file is not text and cannot be scanned
	// line by line.
	ReasonBinary Reason = "binary"
	// ReasonEntropyDensity means enough of the file's lines are
	// high-entropy assignments that it reads as a credential file.
	ReasonEntropyDensity Reason = "entropy_density"
	// ReasonTinyCredential means the file is a handful of lines and
	// every one of them is a credential.
	ReasonTinyCredential Reason = "tiny_credential" //nolint:gosec // G101: a reason code, not a credential
	// ReasonResidual means a recognisable credential survived
	// redaction, so the file was demoted rather than trusted.
	ReasonResidual Reason = "residual"

	// The reasons below are set by the caller rather than by Apply,
	// which never sees a filesystem.

	// ReasonOversize means the file exceeds the per-file read cap.
	ReasonOversize Reason = "oversize"
	// ReasonUnreadable means the file could not be read.
	ReasonUnreadable Reason = "unreadable"
	// ReasonBudget means the snapshot's content budget was exhausted
	// before this file was reached.
	ReasonBudget Reason = "budget"
	// ReasonNotRegular means the path is a symlink, FIFO, socket, or
	// device node, and was recorded without ever being opened.
	ReasonNotRegular Reason = "not_regular"
)

// secretNameGlobs demote a file on its name alone, before a single
// byte is judged. This list is the cheapest and most reliable rule in
// the package: it needs no heuristic to be right.
//
// Note what is absent. ".crt" and ".pub" hold public material, and
// storing a certificate's content is both safe and useful.
var secretNameGlobs = []string{
	"*.env", ".env*",
	"*secret*", "*credential*",
	"*.pem", "*.key", "id_*",
	"*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx",
	"*.gpg", "*.asc",
	"htpasswd", ".htpasswd", ".netrc", ".pgpass",
	"shadow", "gshadow",
	"*_rsa", "*_dsa", "*_ecdsa", "*_ed25519",
}

const (
	// binarySniffLen is how much of a file is examined for the
	// non-text test.
	binarySniffLen = 8 << 10
	// maxNonPrintableRatio is the share of non-printable bytes above
	// which a file is treated as binary rather than config.
	maxNonPrintableRatio = 0.30

	// entropyDensityMin and entropyDensityRatio demote a file whose
	// lines are largely high-entropy assignments: a file that is
	// mostly credentials is a credential file, whatever it is named.
	entropyDensityMin   = 3
	entropyDensityRatio = 0.30
	// entropyAbsoluteMin demotes a large file carrying this many
	// high-entropy assignments regardless of its size.
	entropyAbsoluteMin = 10
	// tinyCredentialMaxLines bounds the "a few lines, all of them
	// credentials" rule.
	tinyCredentialMaxLines = 5

	// base64BlockMinLines and base64BlockMinLen catch wrapped binary
	// secrets that carry no PEM header.
	base64BlockMinLines = 3
	base64BlockMinLen   = 40
)

// Secret is one detected key name and the hash of its value. The
// value itself is never carried on this struct, never returned, and
// never stored.
type Secret struct {
	// Key is the key name the value sat under, or the name of the
	// shape that matched it ("url_userinfo", "bearer_token") when the
	// credential was recognised without one.
	Key string
	// ValueHash identifies the value without revealing it. Repeated
	// occurrences of the same key hash their values together in file
	// order, so the hash changes when any of them changes.
	ValueHash string
	// Occurrences counts how many times the key appeared.
	Occurrences int
	// Lines are the 1-based line numbers the key appeared on. They
	// are for doctor output only and are never persisted.
	Lines []int
}

// Result is the redactor's complete decision about one file.
type Result struct {
	// Disposition is whether the file's bytes may be stored at all.
	Disposition Disposition
	// Reason names the rule that demoted the file, and is empty when
	// the file is stored as content.
	Reason Reason
	// Content is the bytes that may be stored, with every detected
	// secret value replaced by a marker. It is nil whenever
	// Disposition is StoreMetadata.
	Content []byte
	// RedactedLines counts the lines whose values were replaced.
	RedactedLines int
	// Secrets lists the key names found, sorted by key. It is
	// populated for both dispositions: a metadata-only file still
	// reports which keys it holds and whether their values changed.
	Secrets []Secret
}

// publicMaterialSuffixes name files whose whole purpose is to be
// handed out. They are checked before the secret globs because
// "id_rsa.pub" matches "id_*" while being the exact opposite of a
// secret — and an added authorized key is a change an operator very
// much wants to see in full.
//
// This exception bypasses only the name rule. A private key
// mischievously called "server.pub" is still caught by the PEM,
// entropy-density, and residual rules, none of which look at the
// filename at all.
var publicMaterialSuffixes = []string{".pub", ".crt", ".cer", ".ca", ".chain"}

// ClassifyName reports whether a file's basename alone forces
// metadata-only storage. Matching is case-insensitive, because a
// file called ID_RSA is exactly as sensitive as one called id_rsa.
func ClassifyName(basename string) (Reason, bool) {
	lower := strings.ToLower(basename)
	for _, suffix := range publicMaterialSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return ReasonNone, false
		}
	}
	for _, g := range secretNameGlobs {
		if ok, err := path.Match(g, lower); err == nil && ok {
			return ReasonSecretName, true
		}
	}
	return ReasonNone, false
}

// Apply decides what may be stored for one file and returns the
// redacted bytes when storage is permitted.
//
// The order is: the name rule, which needs no content; the non-text
// and PEM rules, which demote without trusting any heuristic; the
// line scan, which both redacts and counts; the density rules, which
// demote a file that is mostly credentials; and finally a residual
// verification pass over Apply's own output. That last pass is the
// one that matters most — it is what turns "our heuristics are good"
// into "we check before we hand anything back", and it is a hard
// invariant rather than a heuristic.
//
// A demoted file is still scanned, because its key names and value
// hashes are exactly what makes "this credential changed" reportable
// without the credential. Reading a file is not storing it.
func Apply(basename string, content []byte) Result {
	nameReason, nameDemoted := ClassifyName(basename)

	if isBinary(content) {
		return Result{Disposition: StoreMetadata, Reason: firstReason(nameDemoted, nameReason, ReasonBinary)}
	}
	if pemPrivateBegin.Match(content) {
		return Result{
			Disposition: StoreMetadata,
			Reason:      firstReason(nameDemoted, nameReason, ReasonPEMPrivateKey),
			Secrets:     []Secret{{Key: "private_key", ValueHash: hashValue(string(content)), Occurrences: 1}},
		}
	}

	scan := scanContent(content)

	if nameDemoted {
		return Result{Disposition: StoreMetadata, Reason: nameReason, Secrets: scan.secrets}
	}
	if r, demoted := densityReason(scan); demoted {
		return Result{Disposition: StoreMetadata, Reason: r, Secrets: scan.secrets}
	}

	// Residual verification: re-scan what we are about to hand back.
	// If a recognisable credential survived, we do not get to argue
	// that our line rules were good enough.
	if hasResidualCredential(scan.content) {
		return Result{Disposition: StoreMetadata, Reason: ReasonResidual, Secrets: scan.secrets}
	}

	return Result{
		Disposition:   StoreContent,
		Reason:        ReasonNone,
		Content:       scan.content,
		RedactedLines: scan.redactedLines,
		Secrets:       scan.secrets,
	}
}

// firstReason keeps the name rule's reason when it fired, so an
// operator auditing a demoted file sees the rule they can predict
// from the filename rather than an incidental content rule.
func firstReason(nameDemoted bool, nameReason, contentReason Reason) Reason {
	if nameDemoted {
		return nameReason
	}
	return contentReason
}

// scanResult is the outcome of walking a file line by line.
type scanResult struct {
	content       []byte
	redactedLines int
	secrets       []Secret
	entropyLines  int
	contentLines  int
}

// scanContent walks the file line by line, redacting as it goes and
// accumulating the counts the file-level rules need.
func scanContent(content []byte) scanResult {
	lines := splitLines(content)
	blocks := base64Blocks(lines)

	var res scanResult
	byKey := make(map[string]*Secret)
	var order []string

	out := make([][]byte, len(lines))
	for i, raw := range lines {
		line := string(raw)

		if !isBlankOrComment(line) {
			res.contentLines++
		}

		if blocks[i] {
			// A wrapped base64 blob carries no key and no assignment
			// shape; the whole line goes.
			out[i] = []byte(marker(line))
			res.redactedLines++
			recordSecret(byKey, &order, "encoded_block", line, i+1)
			continue
		}

		hits, highEntropy := scanLine(line)
		if highEntropy {
			res.entropyLines++
		}
		if len(hits) == 0 {
			out[i] = raw
			continue
		}

		out[i] = []byte(redactLine(line, hits))
		res.redactedLines++
		for _, h := range hits {
			recordSecret(byKey, &order, h.key, h.value, i+1)
		}
	}

	res.content = joinLines(out, content)
	sortStrings(order)
	res.secrets = make([]Secret, 0, len(order))
	for _, k := range order {
		s := byKey[k]
		s.ValueHash = hashValue(s.ValueHash)
		res.secrets = append(res.secrets, *s)
	}
	return res
}

// recordSecret accumulates one occurrence of a key. Repeated
// occurrences concatenate their values in file order before hashing,
// which keeps the key unique per file — two POSTGRES_PASSWORD lines
// must not become two items with the same ItemKey — while still
// changing the hash if any one of the values changes.
func recordSecret(byKey map[string]*Secret, order *[]string, key, value string, line int) {
	s, ok := byKey[key]
	if !ok {
		s = &Secret{Key: key}
		byKey[key] = s
		*order = append(*order, key)
	}
	// ValueHash accumulates the raw concatenation here and is hashed
	// once, at the end of the scan.
	s.ValueHash += value + "\x00"
	s.Occurrences++
	s.Lines = append(s.Lines, line)
}

// densityReason applies the two whole-file rules that depend on how
// much of the file is credentials rather than configuration.
func densityReason(scan scanResult) (Reason, bool) {
	if scan.entropyLines >= entropyAbsoluteMin {
		return ReasonEntropyDensity, true
	}
	if scan.entropyLines >= entropyDensityMin && scan.contentLines > 0 &&
		float64(scan.entropyLines) >= entropyDensityRatio*float64(scan.contentLines) {
		return ReasonEntropyDensity, true
	}
	if scan.contentLines > 0 && scan.contentLines <= tinyCredentialMaxLines &&
		scan.entropyLines >= 1 && scan.entropyLines == scan.contentLines {
		return ReasonTinyCredential, true
	}
	return ReasonNone, false
}

// hasResidualCredential reports whether recognisable credential
// material survived redaction. This is the verification pass, not a
// heuristic: if it fires, the file is demoted regardless of what the
// line rules concluded.
func hasResidualCredential(content []byte) bool {
	if pemPrivateBegin.Match(content) {
		return true
	}
	for _, c := range credentialPatterns {
		if c.re.Match(content) {
			return true
		}
	}
	return false
}

// base64Blocks marks the lines belonging to a run of long,
// densely-base64 lines: a wrapped binary secret that carries no PEM
// header and no assignment shape would otherwise pass through
// untouched.
func base64Blocks(lines [][]byte) []bool {
	marked := make([]bool, len(lines))
	run := 0
	for i := 0; i <= len(lines); i++ {
		isBlock := i < len(lines) && looksLikeBase64Line(string(lines[i]))
		if isBlock {
			run++
			continue
		}
		if run >= base64BlockMinLines {
			for j := i - run; j < i; j++ {
				marked[j] = true
			}
		}
		run = 0
	}
	return marked
}

// looksLikeBase64Line reports whether a line is a wrapped blob of
// base64 rather than configuration.
//
// The strictness is deliberate. An earlier, looser version accepted
// anything drawn mostly from the base64 alphabet, which swallowed
// ordinary long assignments — "Environment=API_KEY=..." is 45
// characters of exactly that alphabet — and replaced whole directives
// instead of just their values. A real wrapped blob carries "=" only
// as trailing padding and never carries ":" or ",".
func looksLikeBase64Line(line string) bool {
	s := strings.TrimSpace(line)
	if len(s) < base64BlockMinLen {
		return false
	}
	if strings.ContainsAny(s, " \t") {
		return false
	}
	body := strings.TrimRight(s, "=")
	if strings.ContainsAny(body, "=:,;") {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}

// isBinary reports whether content is not text this package can scan
// line by line. A NUL byte settles it immediately; otherwise the test
// is the share of non-printable bytes in the sniffed prefix.
func isBinary(content []byte) bool {
	head := content
	if len(head) > binarySniffLen {
		head = head[:binarySniffLen]
	}
	if len(head) == 0 {
		return false
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return true
	}

	var nonPrintable int
	for _, b := range head {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			nonPrintable++
		} else if b == 0x7f {
			nonPrintable++
		}
	}
	return float64(nonPrintable)/float64(len(head)) > maxNonPrintableRatio
}

func isBlankOrComment(line string) bool {
	t := strings.TrimSpace(line)
	if t == "" {
		return true
	}
	return strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, ";")
}

// splitLines splits content on LF, dropping the trailing empty
// element a final newline produces so that joinLines can restore the
// file byte for byte.
func splitLines(content []byte) [][]byte {
	if len(content) == 0 {
		return nil
	}
	trimmed := content
	if trimmed[len(trimmed)-1] == '\n' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	return bytes.Split(trimmed, []byte("\n"))
}

// joinLines reassembles lines, restoring the original file's trailing
// newline if it had one.
func joinLines(lines [][]byte, original []byte) []byte {
	if len(original) == 0 {
		return []byte{}
	}
	out := bytes.Join(lines, []byte("\n"))
	if original[len(original)-1] == '\n' {
		out = append(out, '\n')
	}
	return out
}

// hashValue identifies a value without revealing it: the first 16 hex
// characters of its SHA-256.
//
// This proves change, not confidentiality. A hash of a short,
// low-entropy value is brute-forceable offline by anyone holding a
// backup of the store, which is exactly threat A4. The residual risk
// is accepted and documented in .claude/rules/secrets.md; it is the
// reason the never-store-values rule sits above it rather than
// relying on it.
func hashValue(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])[:16]
}

// HashContent returns the full SHA-256 of a file's bytes as lowercase
// hex. Callers record it so that a change to a metadata-only file is
// still reportable.
func HashContent(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}
