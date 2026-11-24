//go:build linux

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/izhanov/leash/internal/detect"
)

// config is what the flags and the environment say.
type config struct {
	track      []string // process names to track from exec
	llm        []string // LLM API host:port
	llmEnv     []string // environment variables with LLM API base URLs
	watch      []string // directories reported whoever acts in them
	host       bool     // --scope host: every file action and connection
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
}

// Groups of flags in the help.
const (
	groupAgents    = "Finding agents"
	groupReport    = "What to report"
	groupRules     = "Rules"
	groupCollector = "Collector"
	groupKernel    = "Kernel"
)

// parseArgs reads the command line into a config. daemon is false when
// there is nothing left to do: help or the version was printed, or the
// command was unpin and it has run. The daemon itself is not started
// here: the caller does that with the config.
//
// Every flag can also be set in the environment, as LEASH_ and its name:
// a unit file or a container then needs no arguments.
func parseArgs(args []string) (c config, daemon bool, err error) {
	// Lists and the scope come as text and are checked in the action.
	var track, llm, llmEnv, watch, scope, show, cloudShow string
	// The flags are the daemon's own, not its commands': Local.
	str := func(dst *string, name, value, group, usage string) *cli.StringFlag {
		return &cli.StringFlag{Name: name, Value: value, Usage: usage, Category: group, Destination: dst, Sources: env(name), Local: true}
	}
	boolean := func(dst *bool, name string, value bool, group, usage string) *cli.BoolFlag {
		return &cli.BoolFlag{Name: name, Value: value, Usage: usage, Category: group, Destination: dst, Sources: env(name), Local: true}
	}
	// unpin needs to know the directory too.
	pin := str(&c.pin, "pin", "/sys/fs/bpf/leash", groupKernel, "bpffs directory to pin the hooks and their state in, so that they outlive leashd; empty pins nothing")
	pin.Local = false
	cmd := &cli.Command{
		Name:    "leashd",
		Usage:   "watch AI agents on this host and keep them to the rules",
		Version: version,
		Description: "Loads the sensors and prints events to stdout as JSON lines, classified and\n" +
			"folded; sends them to a collector if given one. Stats go to stderr.",
		Flags: []cli.Flag{
			str(&track, "track", "claude", groupAgents, "comma-separated process names to track from exec, with their descendants"),
			str(&llm, "llm", detect.DefaultEndpoints, groupAgents, "comma-separated LLM API host:port; a process that connects to one is tracked as an agent"),
			str(&llmEnv, "llm-env", detect.DefaultEnvVars, groupAgents, "comma-separated environment variables with LLM API base URLs; their hosts are added to --llm"),

			str(&watch, "watch", "", groupReport, "comma-separated directories: file actions in them and below are reported whoever does them, not only agents"),
			str(&scope, "scope", "session", groupReport, "what to report besides agent sessions: session reports process starts and exits of the whole host and file actions in --watch; host also reports every file action and connection on the host, which is a lot of events"),
			str(&show, "show", "", groupReport, "comma-separated classes to print: system, toolchain, vcs, agent_internal, workspace; empty prints all. Sensitive events are always printed"),
			boolean(&c.raw, "raw", false, groupReport, "print raw events: do not fold writes, scans and forks"),
			str(&c.profiles, "profiles", "", groupReport, "directory with YAML rules that replace or add to the built-in ones"),

			str(&c.policyFile, "policy", "", groupRules, "YAML file with rules on what agents may not read or write, read again when it changes. Empty takes the rules from the collector of --cloud; with neither, the rules in the kernel stay as they are"),
			boolean(&c.protect, "protect", true, groupRules, "keep agent sessions from leash itself (its hooks, files, key and process) and from the disks and memory of the machine; most of it needs BPF LSM; --protect=false turns it off"),

			str(&c.cloud, "cloud", "", groupCollector, "collector host:port to send agent sessions to; empty sends nothing"),
			str(&c.cloudKey, "cloud-key-file", "/etc/leash/key", groupCollector, "file with the account's ingest key"),
			str(&c.cloudCA, "cloud-ca", "", groupCollector, "PEM file with the CA of the collector's certificate; empty uses the system's"),
			str(&cloudShow, "cloud-show", "workspace", groupCollector, "comma-separated classes to send in full; the rest go as summaries. Sensitive events are always sent"),

			pin,
		},
		Commands: []*cli.Command{{
			Name:  "unpin",
			Usage: "remove what is pinned in --pin, which detaches the hooks and drops the rules; stop leashd first",
			Action: func(context.Context, *cli.Command) error {
				if c.pin == "" {
					return fmt.Errorf("unpin: --pin is empty")
				}
				return unpin(c.pin)
			},
		}},
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Present() {
				return fmt.Errorf("unknown command %q", cmd.Args().First())
			}
			c.track, c.llm, c.llmEnv = splitList(track), splitList(llm), splitList(llmEnv)
			c.watch, c.show, c.cloudShow = splitList(watch), splitList(show), splitList(cloudShow)
			switch scope {
			case "session":
			case "host":
				c.host = true
			default:
				return fmt.Errorf("--scope: %q is not session or host", scope)
			}
			daemon = true
			return nil
		},
	}
	if err := cmd.Run(context.Background(), args); err != nil {
		return c, false, err
	}
	return c, daemon, nil
}

// env is where a flag is read from when it is not on the command line:
// LEASH_CLOUD_KEY_FILE for cloud-key-file.
func env(flag string) cli.ValueSourceChain {
	return cli.EnvVars("LEASH_" + strings.ToUpper(strings.ReplaceAll(flag, "-", "_")))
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
