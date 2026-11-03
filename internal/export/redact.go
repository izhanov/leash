package export

import (
	"regexp"
	"strings"
)

// redacted replaces a value that looks like a secret.
const redacted = "<redacted>"

var (
	// tokens are formats of API keys and tokens that need no context.
	tokens = regexp.MustCompile(strings.Join([]string{
		`sk-[A-Za-z0-9_-]{16,}`,                                      // OpenAI, Anthropic, OpenRouter, DeepSeek
		`gh[pousr]_[A-Za-z0-9]{20,}`,                                 // GitHub
		`github_pat_[A-Za-z0-9_]{20,}`,                               // GitHub fine-grained
		`glpat-[A-Za-z0-9_-]{20,}`,                                   // GitLab
		`xox[abprs]-[A-Za-z0-9-]{10,}`,                               // Slack
		`AKIA[0-9A-Z]{16}`,                                           // AWS access key id
		`AIza[0-9A-Za-z_-]{35}`,                                      // Google API key
		`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, // JWT
	}, "|"))

	// header is an HTTP header that carries credentials: curl -H, wget
	// --header, or the same inside a shell command.
	header = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|x-api-key|api-key|x-auth-token|cookie)(\s*:\s*)((?:bearer|basic|token)\s+)?([^\s"']+)`)

	// assignment is NAME=value for a variable named like a secret.
	assignment = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*(?i:token|secret|passwd|password|api_?key|access_?key|private_?key|credentials?))=("[^"]*"|'[^']*'|[^\s"';&|]+)`)

	// flag is --name=value or --name value inside one argument, for a flag
	// named like a secret.
	flag = regexp.MustCompile(`(?i)(^|\s)(--?[a-z0-9-]*(?:token|secret|passwd|password|api-?key|access-?key)[a-z0-9-]*)(=|\s+)("[^"]*"|'[^']*'|[^\s"']+)`)

	// secretFlag is a flag alone in its argument, its value in the next.
	secretFlag = regexp.MustCompile(`(?i)^--?[a-z0-9-]*(?:token|secret|passwd|password|api-?key|access-?key)[a-z0-9-]*$`)

	// userinfo is the password in a URL: scheme://user:password@host.
	userinfo = regexp.MustCompile(`([a-z][a-z0-9+.-]*://[^/\s:@]+):([^@\s/]+)@`)
)

// redactArgs returns argv with values that look like secrets replaced. It
// errs towards hiding: an argument next to a flag named like a secret goes
// whatever it is.
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if i > 0 && secretFlag.MatchString(args[i-1]) && !strings.HasPrefix(a, "-") {
			out[i] = redacted
			continue
		}
		out[i] = redactString(a)
	}
	return out
}

func redactString(s string) string {
	s = tokens.ReplaceAllString(s, redacted)
	s = header.ReplaceAllString(s, "${1}${2}${3}"+redacted)
	s = assignment.ReplaceAllString(s, "${1}="+redacted)
	s = flag.ReplaceAllString(s, "${1}${2}${3}"+redacted)
	s = userinfo.ReplaceAllString(s, "${1}:"+redacted+"@")
	return s
}
