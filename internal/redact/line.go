package redact

import (
	"regexp"
	"strings"
)

// markerPrefix opens the token that replaces a secret value. A line
// already carrying one is never re-scanned, which is what makes Apply
// idempotent over its own output.
const markerPrefix = "<rewind:redacted sha256:"

// marker renders the replacement for one secret value: enough to see
// that the value changed between two snapshots, and nothing else.
func marker(value string) string {
	return markerPrefix + hashValue(value) + ">"
}

// sensitiveKeyFragments is the low-confidence half of the line
// heuristic: a key containing one of these, with a plausible value,
// gets that value redacted.
//
// Bare "key" is deliberately absent. HostKey, AuthorizedKeysFile and
// ssl_certificate_key are paths, not secrets, and a bare "key"
// fragment would redact half of a working sshd_config — destroying
// exactly the signal ("SSH configuration changed") that rewind
// exists to report.
var sensitiveKeyFragments = []string{
	"password", "passwd", "pwd", "passphrase",
	"secret", "token", "apikey", "api_key",
	"access_key", "secret_key", "private_key", "signing_key",
	"encryption_key", "session_key",
	"credential", "auth", "authorization", "bearer",
	"client_secret", "connection_string", "dsn", "sasl_password",
}

// nonSecretKeys are configuration directives that trip the fragment
// list above but name a policy switch rather than a credential.
// Redacting one of these would silently destroy a high-severity
// security signal: "AuthenticationMethods publickey" changing to
// "AuthenticationMethods password" is precisely the kind of change
// this product exists to surface.
var nonSecretKeys = map[string]struct{}{
	"authenticationmethods":           {},
	"authorizedkeysfile":              {},
	"authorizedkeyscommand":           {},
	"authorizedkeyscommanduser":       {},
	"authorizedprincipalsfile":        {},
	"authorizedprincipalscommand":     {},
	"passwordauthentication":          {},
	"permitemptypasswords":            {},
	"pubkeyauthentication":            {},
	"hostbasedauthentication":         {},
	"challengeresponseauthentication": {},
	"kbdinteractiveauthentication":    {},
	"gssapiauthentication":            {},
	"usepam":                          {},
	"auth_basic":                      {},
	"auth_basic_user_file":            {},
	"authuserfile":                    {},
	"authtype":                        {},
	"authname":                        {},
	"satisfy":                         {},
	"require":                         {},
}

// entropyExcludedKeyFragments name values that are legitimately
// high-entropy and legitimately storable: identifiers, checksums, and
// public key material. The UUID entry is load-bearing rather than
// decorative — every /etc/fstab on earth is a column of UUIDs sitting
// around 3.5 bits per character, and without this exclusion the
// high-entropy rule would demote all of them to metadata.
var entropyExcludedKeyFragments = []string{
	"uuid", "partuuid", "label", "partlabel",
	"sum", "hash", "digest", "checksum", "sha", "md5", "fingerprint", "etag",
	"cert", "ca", "chain", "pubkey", "public",
	"version", "revision", "commit",
}

// placeholderValues are the values operators write when they mean
// "fill this in later". Redacting them would invent a secret where
// none exists and, worse, hide the fact that a real credential was
// never configured.
var placeholderValues = map[string]struct{}{
	"changeme": {}, "change_me": {}, "changethis": {},
	"password": {}, "secret": {}, "token": {},
	"xxx": {}, "xxxx": {}, "xxxxxx": {}, "yourpassword": {},
	"none": {}, "null": {}, "nil": {}, "undefined": {},
	"todo": {}, "fixme": {}, "example": {}, "placeholder": {},
}

const (
	// minSecretValueLen is the shortest value the line heuristic will
	// treat as a real credential.
	minSecretValueLen = 6
	// minEntropyValueLen and minEntropyBits are the high-confidence
	// gate: long, single-token, densely-encoded values only.
	minEntropyValueLen = 20
	minEntropyBits     = 3.6
)

var (
	// reJSONPair matches "key": "value" anywhere in a line.
	reJSONPair = regexp.MustCompile(`"([A-Za-z_][A-Za-z0-9_.\-]{0,127})"\s*:\s*"([^"]{0,1000})"`)
	// reKVEquals matches a whole-line KEY=VALUE assignment.
	reKVEquals = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]{0,127})\s*=\s*(\S.*)$`)
	// reKVColon matches a whole-line YAML-style KEY: VALUE mapping.
	// The mandatory space after the colon keeps bare URLs out.
	reKVColon = regexp.MustCompile(`^\s*-?\s*["']?([A-Za-z_][A-Za-z0-9_.\-]{0,127})["']?\s*:\s+(\S.*)$`)
	// reEmbedded matches a k=v token inside a larger line: an fstab
	// mount option list, or a systemd Environment= payload.
	reEmbedded = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.\-]{0,127})=([^\s,;"']{1,1000})`)
	// reUUID matches a canonical UUID, which is high-entropy and
	// never a secret.
	reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// reDottedHost matches a domain or dotted-quad, which the
	// character-class test would otherwise accept.
	reDottedHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9\-.]*[A-Za-z0-9])?$`)
	// reKeyToken bounds what may be treated as a key name. Directive
	// parsing walks the leading tokens of a line, and without this a
	// quoted value fragment would become a key — and then an ItemKey,
	// carrying punctuation from a file we do not control into the
	// store's identifiers.
	reKeyToken = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$`)
)

// credentialPatterns recognise values by shape rather than by the key
// they sit under, so a credential in a line this package cannot parse
// as an assignment is still caught. Each pattern's first capture
// group is the span that gets replaced; the rest of the line, which
// is usually the interesting part, survives.
var credentialPatterns = []struct {
	class string
	re    *regexp.Regexp
}{
	{"url_userinfo", regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s/:@]+:([^\s/@]{1,1000})@`)},
	{"bearer_token", regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{8,}={0,2})`)},
	{"basic_auth", regexp.MustCompile(`(?i)\bbasic\s+([A-Za-z0-9+/]{8,}={0,2})`)},
	{"aws_access_key", regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`)},
	{"jwt", regexp.MustCompile(`\b(eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*)`)},
	{"github_token", regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`)},
	{"slack_token", regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9\-]{10,})`)},
	{"api_token", regexp.MustCompile(`\b(sk-[A-Za-z0-9]{20,})`)},
}

// pemPrivateBegin marks a file as private key material outright,
// whatever it is called.
var pemPrivateBegin = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]* )?PRIVATE KEY(?: BLOCK)?-----`)

// lineHit is one secret-bearing span on a line.
type lineHit struct {
	key   string
	value string
	start int // byte offset of the value within the line
	end   int // byte offset just past the value
	// toEOL replaces everything from start to the end of the line
	// rather than just [start, end). Whole-line assignments use it so
	// that a trailing comment restating the secret cannot survive.
	toEOL bool
}

// assignment is one parsed key/value pair with the value's position
// in the line it came from.
type assignment struct {
	key   string
	value string
	start int
	end   int
	toEOL bool
}

// scanLine reports the secret-bearing spans on one line and whether
// the line carries a high-entropy assignment. The two answers are
// separate because they feed different decisions: spans drive
// per-line redaction, while the high-entropy count drives whether the
// whole file is demoted to metadata.
func scanLine(line string) (hits []lineHit, highEntropy bool) {
	// A line we have already redacted is left exactly as it is. This
	// is what makes Apply(Apply(x)) return the same content as
	// Apply(x).
	if strings.Contains(line, markerPrefix) {
		return nil, false
	}

	offset := commentPrefixLen(line)
	for _, a := range parseAssignments(line[offset:], offset > 0) {
		a.start += offset
		a.end += offset

		if isHighEntropyValue(a.key, a.value) {
			highEntropy = true
			hits = append(hits, lineHit(a))
			continue
		}
		if isSensitiveKey(a.key) && isPlausibleSecretValue(a.value) {
			hits = append(hits, lineHit(a))
		}
	}

	// Shape-based matches run over the whole line, comment marker
	// included: a credential does not stop being one because someone
	// commented it out.
	for _, c := range credentialPatterns {
		for _, m := range c.re.FindAllStringSubmatchIndex(line, -1) {
			if len(m) < 4 || m[2] < 0 {
				continue
			}
			hits = append(hits, lineHit{
				key:   c.class,
				value: line[m[2]:m[3]],
				start: m[2],
				end:   m[3],
			})
		}
	}

	return dedupeHits(hits), highEntropy
}

// parseAssignments extracts every key/value pair this package knows
// how to see in a single line, across the config dialects in the
// watched set: env and systemd KEY=VALUE, YAML KEY: VALUE, JSON
// "key": "value", nginx/sshd directives, and k=v tokens embedded in a
// larger line.
//
// isComment is true when s is what came after a stripped comment
// marker. The strict forms below (=, whole-line :, JSON) still run
// over comment text, because a credential commented out in one of
// those exact shapes — "# DB_PASSWORD=hunter2" — is still a
// credential. The loose directive-form fallback does not: it exists
// to catch nginx/apache/sshd's unpunctuated "key value" directives,
// and that same looseness is exactly what lets it misparse ordinary
// English comment prose as an assignment. A stock sshd_config's own
// descriptive comments have tripped this in practice — a sentence
// happens to open with a word sharing a sensitive-key fragment, and
// the rest of the sentence gets read as its "value" and redacted.
// Directives are never comments in any of the three formats this
// fallback targets, so skipping it there loses no real coverage.
func parseAssignments(s string, isComment bool) []assignment {
	var out []assignment

	for _, m := range reJSONPair.FindAllStringSubmatchIndex(s, -1) {
		out = append(out, assignment{key: s[m[2]:m[3]], value: s[m[4]:m[5]], start: m[4], end: m[5]})
	}

	if m := reKVEquals.FindStringSubmatchIndex(s); m != nil {
		out = append(out, unwrapEnvironment(s, wholeLineAssignment(s, m)))
	} else if m := reKVColon.FindStringSubmatchIndex(s); m != nil {
		out = append(out, wholeLineAssignment(s, m))
	} else if !isComment {
		// Directive form: nginx, apache and sshd write "key value",
		// and the sensitive word is not always the first token —
		// "proxy_set_header Authorization ..." hides it in second
		// position. Try each leading token as the key.
		toks := fields(s)
		for i := 0; i < len(toks)-1 && i < 3; i++ {
			if !reKeyToken.MatchString(toks[i].text) {
				continue
			}
			out = append(out, assignment{
				key:   toks[i].text,
				value: strings.TrimSpace(s[toks[i+1].start:]),
				start: toks[i+1].start,
				end:   len(s),
				toEOL: true,
			})
		}
	}

	// Embedded k=v tokens, which is where fstab's
	// "username=foo,password=hunter2,uid=1000" and systemd's
	// "Environment=API_KEY=..." actually live. These redact only
	// their own span, so the surrounding mount options and unit
	// directives stay readable.
	for _, m := range reEmbedded.FindAllStringSubmatchIndex(s, -1) {
		key := s[m[2]:m[3]]
		if isEnvWrapperKey(key) {
			// unwrapEnvironment already extracted the real key from
			// inside this one. Recording the wrapper as well would
			// put two items on one line for one secret, and name the
			// less useful of the two.
			continue
		}
		out = append(out, assignment{key: key, value: s[m[4]:m[5]], start: m[4], end: m[5]})
	}

	return out
}

// wholeLineAssignment builds an assignment from a whole-line KEY=VALUE
// or KEY: VALUE match, unquoting the value for judgement while
// keeping the offsets that redaction needs.
func wholeLineAssignment(s string, m []int) assignment {
	raw := s[m[4]:m[5]]
	return assignment{
		key:   s[m[2]:m[3]],
		value: cleanValue(raw),
		start: m[4],
		end:   m[5],
		toEOL: true,
	}
}

// unwrapEnvironment re-parses a systemd Environment= payload, which
// nests a second assignment inside the first. Without this the key
// recorded for "Environment=API_KEY=..." would be the useless
// "Environment" rather than "API_KEY", and an operator reading a diff
// could not tell which credential moved.
func unwrapEnvironment(s string, a assignment) assignment {
	if !isEnvWrapperKey(a.key) {
		return a
	}

	inner := reKVEquals.FindStringSubmatchIndex(a.value)
	if inner == nil {
		return a
	}
	// The inner match is relative to the unquoted value, which may
	// have been shifted by cleanValue; locate it in the original line
	// instead so the redaction offset stays exact.
	innerValue := cleanValue(a.value[inner[4]:inner[5]])
	idx := strings.LastIndex(s, innerValue)
	if idx < 0 || innerValue == "" {
		return a
	}
	return assignment{
		key:   a.value[inner[2]:inner[3]],
		value: innerValue,
		start: idx,
		end:   len(s),
		toEOL: true,
	}
}

// isEnvWrapperKey reports whether a key is a directive that nests a
// second assignment inside its value.
func isEnvWrapperKey(key string) bool {
	switch strings.ToLower(key) {
	case "environment", "environmentfile", "passenv", "setenv":
		return true
	default:
		return false
	}
}

// cleanValue strips the punctuation config formats wrap around a
// value — surrounding quotes and nginx's statement-terminating
// semicolon — so that judgement and hashing see the value itself.
func cleanValue(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimRight(v, ";,")
	v = strings.TrimSpace(v)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
	}
	return v
}

// token is one whitespace-delimited field and where it sits.
type token struct {
	text  string
	start int
}

// fields splits s on whitespace, recording each token's offset so a
// directive's value span can be located exactly.
func fields(s string) []token {
	var out []token
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		out = append(out, token{text: s[start:i], start: start})
	}
	return out
}

// commentPrefixLen returns the length of a leading comment marker and
// the whitespace after it. A commented-out credential is still a
// credential, so the remainder is parsed normally and the marker is
// preserved in the output.
func commentPrefixLen(line string) int {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	switch {
	case strings.HasPrefix(line[i:], "#"):
		i++
	case strings.HasPrefix(line[i:], "//"):
		i += 2
	case strings.HasPrefix(line[i:], ";"):
		i++
	default:
		return 0
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return i
}

// isSensitiveKey reports whether key names something whose value is
// probably a credential.
func isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	if _, excluded := nonSecretKeys[lower]; excluded {
		return false
	}
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

// isPlausibleSecretValue rejects the values that look like secrets to
// a naive matcher but are not: booleans, numbers, paths, and the
// placeholders operators leave behind. Every rejection here protects
// a real signal from being redacted into uselessness.
func isPlausibleSecretValue(v string) bool {
	v = cleanValue(v)
	if len(v) < minSecretValueLen {
		return false
	}
	lower := strings.ToLower(v)
	switch lower {
	case "true", "false", "yes", "no", "on", "off", "null", "~", "none":
		return false
	}
	if _, ok := placeholderValues[lower]; ok {
		return false
	}
	if strings.HasPrefix(v, "/") {
		return false // a filesystem path, not a credential
	}
	if strings.HasPrefix(v, "<") || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$") || strings.HasPrefix(v, "%(") {
		return false // a template placeholder or a variable reference
	}
	if isAllDigits(v) {
		return false
	}
	return true
}

// isHighEntropyValue is the high-confidence half of the heuristic: a
// long, single-token, densely-encoded value under a key that is not
// known to hold an identifier or a checksum. Unlike the key-fragment
// rule, this one fires regardless of what the key is called, which is
// how a credential under an unrecognised name is still counted.
func isHighEntropyValue(key, value string) bool {
	v := cleanValue(value)
	if len(v) < minEntropyValueLen {
		return false
	}
	if strings.ContainsAny(v, " \t") {
		return false
	}
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "$") || strings.HasPrefix(v, "<") {
		return false
	}
	if reUUID.MatchString(v) {
		return false
	}
	if reDottedHost.MatchString(v) && strings.Contains(v, ".") {
		return false
	}

	lower := strings.ToLower(key)
	for _, frag := range entropyExcludedKeyFragments {
		if strings.Contains(lower, frag) {
			return false
		}
	}

	if encodedCharRatio(v) < 0.9 {
		return false
	}
	return shannonEntropy(v) >= minEntropyBits
}

// encodedCharRatio reports the fraction of v drawn from the alphabet
// credentials are encoded in.
func encodedCharRatio(v string) float64 {
	if v == "" {
		return 0
	}
	var n int
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			n++
		case c == '+', c == '/', c == '=', c == '_', c == '.', c == '-':
			n++
		}
	}
	return float64(n) / float64(len(v))
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

// dedupeHits drops hits covering a span already covered by another,
// keeping the widest, and returns what remains sorted by offset.
func dedupeHits(hits []lineHit) []lineHit {
	if len(hits) < 2 {
		return hits
	}
	sortHits(hits)

	out := hits[:0:0]
	for _, h := range hits {
		covered := false
		for i, kept := range out {
			if h.start >= kept.start && h.end <= kept.end && !h.toEOL {
				covered = true
				break
			}
			if kept.start >= h.start && kept.end <= h.end && !kept.toEOL {
				out[i] = h
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, h)
		}
	}
	sortHits(out)
	return out
}

func sortHits(h []lineHit) {
	for i := 1; i < len(h); i++ {
		for j := i; j > 0 && (h[j].start < h[j-1].start || (h[j].start == h[j-1].start && h[j].end > h[j-1].end)); j-- {
			h[j], h[j-1] = h[j-1], h[j]
		}
	}
}

// redactLine replaces every hit's value with a marker carrying that
// value's hash, so a later snapshot can still show that the value
// changed without either snapshot recording what it was.
//
// A whole-line assignment truncates the rest of the line: a trailing
// comment is free to restate the secret, and dropping it costs only
// a comment. Afterwards the result is re-checked, and if any redacted
// value somehow survives elsewhere on the line the whole tail is cut.
func redactLine(line string, hits []lineHit) string {
	if len(hits) == 0 {
		return line
	}

	cut := -1
	for _, h := range hits {
		if h.toEOL && (cut < 0 || h.start < cut) {
			cut = h.start
		}
	}

	var b strings.Builder
	b.Grow(len(line))
	pos := 0
	for _, h := range hits {
		if h.start < pos {
			continue // already covered by an earlier replacement
		}
		if cut >= 0 && h.end > cut {
			break // swallowed by the truncation below
		}
		b.WriteString(line[pos:h.start])
		b.WriteString(marker(h.value))
		pos = h.end
	}
	if cut >= 0 {
		b.WriteString(line[pos:cut])
		b.WriteString(marker(valueAt(hits, cut)))
	} else {
		b.WriteString(line[pos:])
	}

	out := b.String()
	for _, h := range hits {
		if strings.Contains(out, h.value) {
			// Belt and braces: something on this line still spells
			// the secret out. Cut from the first hit and stop.
			return line[:hits[0].start] + marker(hits[0].value)
		}
	}
	return out
}

// valueAt returns the value of the hit starting at offset, so the
// truncation marker carries the right hash.
func valueAt(hits []lineHit, offset int) string {
	for _, h := range hits {
		if h.start == offset {
			return h.value
		}
	}
	return ""
}

// RedactText replaces every secret value in a single line of
// attacker-influenceable text with a marker carrying its hash.
//
// It is the entry point for collectors that put a line of file
// content into an item attribute rather than storing a whole file —
// a cron command, a sudoers directive — so that no collector has to
// invent its own idea of what is safe to record.
func RedactText(line string) string {
	hits, _ := scanLine(line)
	return redactLine(line, hits)
}

// ContainsRedaction reports whether s carries a redaction marker,
// meaning a secret value was removed from it.
//
// It exists so a caller that would write text back to the machine can
// refuse. A redacted string is lossy by construction: the value is
// gone, and on a whole-line assignment the rest of the line goes with
// it. Writing one back would install a broken directive or a broken
// command — see .claude/rules/secrets.md, "a redacted config is not
// revertible".
func ContainsRedaction(s string) bool {
	return strings.Contains(s, markerPrefix)
}
