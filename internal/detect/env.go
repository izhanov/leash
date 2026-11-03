//go:build linux

package detect

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultEnvVars name LLM API base URLs in SDKs and agents.
const DefaultEnvVars = "ANTHROPIC_BASE_URL,ANTHROPIC_BEDROCK_BASE_URL," +
	"ANTHROPIC_VERTEX_BASE_URL,OPENAI_BASE_URL,OPENAI_API_BASE," +
	"AZURE_OPENAI_ENDPOINT,GOOGLE_GEMINI_BASE_URL,OLLAMA_HOST," +
	"LITELLM_PROXY_API_BASE"

const (
	scanEvery = 10 * time.Second
	// execQueue holds exec'd processes waiting for a scan.
	execQueue = 1024
	// ollamaPort is the default port when OLLAMA_HOST has none.
	ollamaPort = 11434
)

// EnvScanner adds endpoints named in process environments: gateways and
// self-hosted APIs that no default list knows. A process is read when it
// execs and, for those started before leashd, by a periodic scan. Only the
// listed variables are parsed; nothing else from an environment is kept.
// An endpoint applies to the user of the process it was found in.
type EnvScanner struct {
	vars     map[string]bool
	reg      *Registry
	resolver *Resolver
	// added runs after new endpoints are resolved. A client may have
	// connected before that, so it looks for open connections.
	added func()
	execs chan uint32
	// scanned holds processes already read, by pid and start time:
	// the environment of a running process does not change. Only Run's
	// goroutine touches it once Run starts.
	scanned map[string]bool
}

func NewEnvScanner(vars []string, reg *Registry, resolver *Resolver, added func()) *EnvScanner {
	want := make(map[string]bool, len(vars))
	for _, v := range vars {
		want[v] = true
	}
	return &EnvScanner{
		vars:     want,
		reg:      reg,
		resolver: resolver,
		added:    added,
		execs:    make(chan uint32, execQueue),
		scanned:  map[string]bool{},
	}
}

// Exec queues a process that has just exec'd, to read its environment
// before a short-lived client is gone. Never blocks: a process that does
// not fit the queue waits for the periodic scan.
func (s *EnvScanner) Exec(pid uint32) {
	select {
	case s.execs <- pid:
	default:
	}
}

// Run reads exec'd processes as they come and scans all of them every
// scanEvery, until ctx is done.
func (s *EnvScanner) Run(ctx context.Context) {
	t := time.NewTicker(scanEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Scan(ctx)
		case pid := <-s.execs:
			// exec replaces the environment but keeps the pid and the
			// start time, so read it even if scanned before.
			dir := "/proc/" + strconv.FormatUint(uint64(pid), 10)
			if key, ok := procKey(dir); ok {
				s.scanned[key] = true
				if s.read(ctx, dir) {
					s.added()
				}
			}
		}
	}
}

// Scan reads the environments of processes not read before.
func (s *EnvScanner) Scan(ctx context.Context) {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	alive := make(map[string]bool, len(dirs))
	var added bool
	for _, dir := range dirs {
		key, ok := procKey(dir)
		if !ok {
			continue
		}
		alive[key] = true
		if s.scanned[key] {
			continue
		}
		s.scanned[key] = true
		if s.read(ctx, dir) {
			added = true
		}
	}
	for key := range s.scanned {
		if !alive[key] {
			delete(s.scanned, key)
		}
	}
	if added {
		s.added()
	}
}

// read adds and resolves the endpoints in the environment of the process
// at dir. Reports whether any were new.
func (s *EnvScanner) read(ctx context.Context, dir string) bool {
	env, err := os.ReadFile(dir + "/environ")
	if err != nil {
		return false // exited, or a kernel thread
	}
	found := s.endpoints(env)
	if len(found) == 0 {
		return false
	}
	uid, ok := procUID(dir)
	if !ok {
		return false
	}
	var added bool
	for _, f := range found {
		id, isNew := s.reg.Add(f.ep, uid)
		if !isNew {
			if id == 0 {
				slog.Warn("LLM endpoint registry full", "endpoint", f.ep)
			}
			continue
		}
		slog.Info("LLM endpoint added from environment", "endpoint", f.ep,
			"var", f.from, "pid", filepath.Base(dir), "uid", uid)
		s.resolver.Resolve(ctx, id, f.ep, []uint32{uid})
		added = true
	}
	return added
}

type envEndpoint struct {
	ep   Endpoint
	from string // the variable
}

// endpoints parses a NUL-separated environment.
func (s *EnvScanner) endpoints(env []byte) []envEndpoint {
	var found []envEndpoint
	var bedrock bool
	var region string
	for _, kv := range bytes.Split(env, []byte{0}) {
		name, value, ok := strings.Cut(string(kv), "=")
		if !ok {
			continue
		}
		switch {
		case s.vars[name]:
			if ep, ok := parseBaseURL(name, value); ok {
				found = append(found, envEndpoint{ep, name})
			}
		case name == "CLAUDE_CODE_USE_BEDROCK":
			bedrock = value == "1" || value == "true"
		case name == "AWS_REGION", name == "AWS_DEFAULT_REGION" && region == "":
			region = value
		}
	}
	// Claude Code on Bedrock without a base URL uses the regional runtime.
	if bedrock && region != "" && validHost(region) {
		ep := Endpoint{"bedrock-runtime." + region + ".amazonaws.com", 443}
		found = append(found, envEndpoint{ep, "CLAUDE_CODE_USE_BEDROCK"})
	}
	return found
}

// parseBaseURL takes the host and port of a base URL: "https://llm.corp/v1",
// or "host:port" as OLLAMA_HOST allows. Credentials in the URL are dropped
// with the rest of it.
func parseBaseURL(name, value string) (Endpoint, bool) {
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	u, err := url.Parse(value)
	if err != nil {
		return Endpoint{}, false
	}
	host := u.Hostname()
	if !validHost(host) {
		return Endpoint{}, false
	}
	// OLLAMA_HOST=0.0.0.0 is where the server listens, not an address to
	// connect to.
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return Endpoint{}, false
	}
	port := 0
	switch {
	case u.Port() != "":
		port, err = strconv.Atoi(u.Port())
		if err != nil || port <= 0 || port > 65535 {
			return Endpoint{}, false
		}
	case name == "OLLAMA_HOST":
		port = ollamaPort
	case u.Scheme == "https":
		port = 443
	case u.Scheme == "http":
		port = 80
	default:
		return Endpoint{}, false
	}
	return Endpoint{host, uint16(port)}, true
}

// validHost accepts DNS names and IPs, nothing that could smuggle in other
// text.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, c := range h {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '-', c == ':':
		default:
			return false
		}
	}
	return true
}

// procUID returns the real uid of the process at dir, as the kernel side
// sees it with bpf_get_current_uid_gid.
func procUID(dir string) (uint32, bool) {
	data, err := os.ReadFile(dir + "/status")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		// Uid: real effective saved fs
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			f := strings.Fields(rest)
			if len(f) == 0 {
				return 0, false
			}
			uid, err := strconv.ParseUint(f[0], 10, 32)
			return uint32(uid), err == nil
		}
	}
	return 0, false
}

// procKey is "pid/start time" from /proc/<pid>/stat, so a reused pid reads
// as a new process.
func procKey(dir string) (string, bool) {
	data, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return "", false
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return "", false
	}
	fields := strings.Fields(string(data[end+1:]))
	// state is field 3 of stat, starttime field 22.
	if len(fields) < 20 {
		return "", false
	}
	return filepath.Base(dir) + "/" + fields[19], true
}
