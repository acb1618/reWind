package collect

import (
	"bufio"
	"bytes"
	"strings"
)

// passwdEntry is one parsed /etc/passwd row. Password is deliberately
// not captured: /etc/passwd's password field is always either "x"
// (real hash lives in /etc/shadow, which this codebase never reads)
// or, on very old systems, a legacy hash — neither belongs in Attrs.
type passwdEntry struct {
	Name  string
	UID   string
	GID   string
	Home  string
	Shell string
}

// noLoginShells are shells that mark an account as not interactively
// usable, so collectors that only care about human/service login
// accounts (e.g. which users to run `crontab -l -u` for) can skip
// them.
var noLoginShells = map[string]bool{
	"/usr/sbin/nologin": true,
	"/sbin/nologin":     true,
	"/bin/false":        true,
	"/usr/bin/false":    true,
	"":                  true,
}

// parsePasswd parses /etc/passwd content: one colon-separated record
// per line, "name:password:uid:gid:gecos:home:shell". Malformed lines
// are skipped rather than aborting the whole parse.
func parsePasswd(b []byte) []passwdEntry {
	var out []passwdEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			continue
		}
		out = append(out, passwdEntry{
			Name:  fields[0],
			UID:   fields[2],
			GID:   fields[3],
			Home:  fields[5],
			Shell: fields[6],
		})
	}
	return out
}

// hasLoginShell reports whether e's shell marks it as an
// interactively usable account.
func (e passwdEntry) hasLoginShell() bool {
	return !noLoginShells[e.Shell]
}

// groupEntry is one parsed /etc/group row.
type groupEntry struct {
	Name    string
	GID     string
	Members []string
}

// parseGroup parses /etc/group content: one colon-separated record
// per line, "name:password:gid:member1,member2,...". Malformed lines
// are skipped rather than aborting the whole parse.
func parseGroup(b []byte) []groupEntry {
	var out []groupEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 4 {
			continue
		}
		var members []string
		if fields[3] != "" {
			members = strings.Split(fields[3], ",")
		}
		out = append(out, groupEntry{Name: fields[0], GID: fields[2], Members: members})
	}
	return out
}
