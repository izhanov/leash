//go:build linux

// Command leashd is the leash node daemon. It loads the sensors and prints
// events to stdout as JSON lines, classified and folded, and sends them to a
// collector if given one; stats go to stderr.
//
// config.go reads the command line, runner.go is the daemon and the order
// its parts start and stop in. The parts follow the way of an event:
// hooks.go loads the hooks and says what they report, agents.go finds the
// agents, policy.go keeps the rules on them, output.go takes the events to
// stdout and the collector.
package main

import (
	"fmt"
	"os"
)

// version is set at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	cfg, daemon, err := parseArgs(os.Args)
	if err != nil {
		fail(err)
	}
	if !daemon {
		return // help, the version or unpin: done
	}

	r, err := newRunner(cfg, os.Stdout)
	if err != nil {
		fail(err)
	}
	if err := r.Run(); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "leashd:", err)
	os.Exit(1)
}
