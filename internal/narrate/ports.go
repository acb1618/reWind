package narrate

import (
	"fmt"

	"github.com/rewind-project/rewind/internal/model"
)

// wellKnownProcesses maps a process name to a plain-language subject
// and whether it is the kind of thing where "reachable" means "someone
// can read or delete your data" rather than just "someone can talk to
// it". This is cosmetic, not a security boundary: an unrecognised
// process still gets a correct, if more generic, sentence.
var wellKnownProcesses = map[string]struct {
	name string
	data bool
}{
	"redis-server":  {"Your Redis database", true},
	"mysqld":        {"Your MySQL database", true},
	"mariadbd":      {"Your MariaDB database", true},
	"postgres":      {"Your PostgreSQL database", true},
	"mongod":        {"Your MongoDB database", true},
	"memcached":     {"Your Memcached cache", true},
	"elasticsearch": {"Your Elasticsearch cluster", true},
	"nginx":         {"Your nginx web server", false},
	"apache2":       {"Your Apache web server", false},
	"httpd":         {"Your Apache web server", false},
	"sshd":          {"SSH", false},
	"docker-proxy":  {"A port published by a Docker container", false},
}

// portSubject names the thing listening on a port, favouring a
// recognised process over the raw binary name.
func portSubject(process string) (name string, isData bool) {
	if known, ok := wellKnownProcesses[process]; ok {
		return known.name, known.data
	}
	if process != "" {
		return fmt.Sprintf("A program called %q", process), false
	}
	return "Something", false
}

// portOpenedDetail describes a newly-opened port from its After attrs.
func portOpenedDetail(c model.Change) string {
	return fmt.Sprintf("%s listening on %s port %s, bound to %s",
		orUnknown(afterAttr(c, "process")), orUnknown(afterAttr(c, "proto")), orUnknown(afterAttr(c, "port")), orUnknown(afterAttr(c, "address")))
}

var portTemplates = map[model.ChangeKind]template{
	model.KindPortOpenedPublic: func(c model.Change) Narrative {
		subject, isData := portSubject(afterAttr(c, "process"))
		blast := "Anyone who can reach this server over the internet can connect to it directly."
		if isData {
			blast = "Anyone who finds it can read or delete everything it stores."
		}
		return Narrative{
			Headline: fmt.Sprintf("%s is now reachable from the public internet, not just from this server.", subject),
			Detail:   fmt.Sprintf("A new listening port appeared: %s. Nothing was listening there before.", portOpenedDetail(c)),
			Blast:    blast,
			FixHint: fmt.Sprintf("Stop or reconfigure whatever is listening on %s/%s so it no longer binds to %s — for example, change its config to bind to 127.0.0.1 and restart it.",
				orUnknown(afterAttr(c, "proto")), orUnknown(afterAttr(c, "port")), orUnknown(afterAttr(c, "address"))),
		}
	},

	model.KindPortOpenedPrivate: func(c model.Change) Narrative {
		subject, _ := portSubject(afterAttr(c, "process"))
		return Narrative{
			Headline: fmt.Sprintf("%s is now reachable from other machines on this network.", subject),
			Detail:   fmt.Sprintf("A new listening port appeared: %s. Nothing was listening there before.", portOpenedDetail(c)),
			Blast:    "Anything else on this private network can connect to it, though the public internet still cannot.",
			FixHint: fmt.Sprintf("Stop or reconfigure whatever is listening on %s/%s so it no longer binds to %s — for example, change its config to bind to 127.0.0.1 and restart it.",
				orUnknown(afterAttr(c, "proto")), orUnknown(afterAttr(c, "port")), orUnknown(afterAttr(c, "address"))),
		}
	},

	model.KindPortOpenedLoopback: func(c model.Change) Narrative {
		subject, _ := portSubject(afterAttr(c, "process"))
		return Narrative{
			Headline: fmt.Sprintf("%s started listening on this machine only.", subject),
			Detail:   fmt.Sprintf("A new listening port appeared: %s. Nothing was listening there before.", portOpenedDetail(c)),
			Blast:    "Only processes running on this same machine can reach it, so this is normal for a local cache or a backend a proxy talks to.",
			FixHint: fmt.Sprintf("Stop or reconfigure whatever is listening on %s/%s if it should not be running at all.",
				orUnknown(afterAttr(c, "proto")), orUnknown(afterAttr(c, "port"))),
		}
	},

	model.KindPortClosed: func(c model.Change) Narrative {
		subject, _ := portSubject(beforeAttr(c, "process"))
		return Narrative{
			Headline: fmt.Sprintf("%s stopped listening on %s/%s.", subject, orUnknown(beforeAttr(c, "proto")), orUnknown(beforeAttr(c, "port"))),
			Detail:   fmt.Sprintf("%s was listening on %s port %s at %s and is not anymore.", orUnknown(beforeAttr(c, "process")), orUnknown(beforeAttr(c, "proto")), orUnknown(beforeAttr(c, "port")), orUnknown(beforeAttr(c, "address"))),
			Blast:    "Anything that depended on connecting to this port will now fail to connect.",
			FixHint:  "rewind cannot reopen a port on its own — start or reconfigure whatever process is supposed to be listening there.",
		}
	},

	model.KindPortProcessChanged: func(c model.Change) Narrative {
		return Narrative{
			Headline: fmt.Sprintf("A different program is now answering on %s/%s.", orUnknown(afterAttr(c, "proto")), orUnknown(afterAttr(c, "port"))),
			Detail: fmt.Sprintf("%s port %s at %s: was handled by %s, is now handled by %s.",
				orUnknown(afterAttr(c, "proto")), orUnknown(afterAttr(c, "port")), orUnknown(afterAttr(c, "address")),
				orUnknown(beforeAttr(c, "process")), orUnknown(afterAttr(c, "process"))),
			Blast:   "Anything that connects to this port is now talking to a different program than before, even though the address hasn't changed.",
			FixHint: fmt.Sprintf("Stop the current process on %s/%s and start %s in its place if the previous one was the one you wanted running.", orUnknown(afterAttr(c, "proto")), orUnknown(afterAttr(c, "port")), orUnknown(beforeAttr(c, "process"))),
		}
	},
}
