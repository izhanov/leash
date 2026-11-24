//go:build linux

package main

import (
	"flag"
	"fmt"
	"strings"

	"github.com/izhanov/leash/internal/detect"
)

// config is what the flags say.
type config struct {
	track      []string // process names to track from exec
	llm        []string // LLM API host:port
	llmEnv     []string // environment variables with LLM API base URLs
	watch      []string // directories reported whoever acts in them
	host       bool     // -scope host: every file action and connection
	policyFile string
	show       []string // classes to print
	raw        bool
	profiles   string

	cloud     string
	cloudKey  string
	cloudCA   string
	cloudShow []string // classes to send in full

	protect bool
	pin     string
	unpin   bool
}

func parseConfig() (config, error) {
	var c config
	track := flag.String("track", "claude", "comma-separated process names to track from exec, with their descendants")
	llm := flag.String("llm", detect.DefaultEndpoints, "comma-separated LLM API host:port; a process that connects to one is tracked as an agent")
	llmEnv := flag.String("llm-env", detect.DefaultEnvVars, "comma-separated environment variables with LLM API base URLs; their hosts are added to -llm")
	watch := flag.String("watch", "", "comma-separated directories: file actions in them and below are reported whoever does them, not only agents")
	scope := flag.String("scope", "session", "what to report besides agent sessions: session reports process starts and exits of the whole host and file actions in -watch; host also reports every file action and connection on the host, which is a lot of events")
	flag.StringVar(&c.policyFile, "policy", "", "YAML file with rules on what agents may not read or write, read again when it changes. Empty takes the rules from the collector of -cloud; with neither, the rules in the kernel stay as they are")
	show := flag.String("show", "", "comma-separated classes to print: system, toolchain, vcs, agent_internal, workspace; empty prints all. Sensitive events are always printed")
	flag.BoolVar(&c.raw, "raw", false, "print raw events: do not fold writes, scans and forks")
	flag.StringVar(&c.profiles, "profiles", "", "directory with YAML rules that replace or add to the built-in ones")
	flag.StringVar(&c.cloud, "cloud", "", "collector host:port to send agent sessions to; empty sends nothing")
	flag.StringVar(&c.cloudKey, "cloud-key-file", "/etc/leash/key", "file with the account's ingest key")
	flag.StringVar(&c.cloudCA, "cloud-ca", "", "PEM file with the CA of the collector's certificate; empty uses the system's")
	cloudShow := flag.String("cloud-show", "workspace", "comma-separated classes to send in full; the rest go as summaries. Sensitive events are always sent")
	flag.BoolVar(&c.protect, "protect", true, "keep agent sessions from leash itself (its hooks, files, key and process) and from the disks and memory of the machine; most of it needs BPF LSM")
	flag.StringVar(&c.pin, "pin", "/sys/fs/bpf/leash", "bpffs directory to pin the hooks and their state in, so that they outlive leashd; empty pins nothing")
	flag.BoolVar(&c.unpin, "unpin", false, "remove what is pinned in -pin, which detaches the hooks, and exit; stop leashd first")
	flag.Parse()

	c.track, c.llm, c.llmEnv = splitList(*track), splitList(*llm), splitList(*llmEnv)
	c.watch, c.show, c.cloudShow = splitList(*watch), splitList(*show), splitList(*cloudShow)
	switch *scope {
	case "session":
	case "host":
		c.host = true
	default:
		return c, fmt.Errorf("-scope: %q is not session or host", *scope)
	}
	if c.unpin && c.pin == "" {
		return c, fmt.Errorf("-unpin: -pin is empty")
	}
	return c, nil
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
