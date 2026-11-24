//go:build linux

// Command leashd is the leash node daemon. It loads the sensors and prints
// events to stdout as JSON lines, classified and folded, and sends them to a
// collector if given one; stats go to stderr.
//
// The files of the command follow the way of an event: hooks.go loads the
// hooks and says what they report, agents.go finds the agents, policy.go
// keeps the rules on them, output.go takes the events to stdout and the
// collector. config.go has the command line.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/izhanov/leash/internal/detect"
	"github.com/izhanov/leash/internal/sensor"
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
	if err := run(cfg); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "leashd:", err)
	os.Exit(1)
}

// run is the daemon: it returns when it is told to stop or cannot go on.
func run(cfg config) error {
	endpoints, err := detect.ParseEndpoints(cfg.llm)
	if err != nil {
		return err
	}
	reg := detect.NewRegistry(endpoints)

	// s counts kernel losses for the collector once it exists.
	var s *sensor.Sensor
	pipe, exp, err := newPipeline(cfg, func() uint64 {
		st, _ := s.Stats()
		return st.Drops
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	objs, err := loadHooks(cfg)
	if err != nil {
		return err
	}
	defer objs.Close()

	if err := startScope(ctx, cfg, objs); err != nil {
		return err
	}
	pol, err := startPolicy(ctx, cfg, objs, exp)
	if err != nil {
		return err
	}
	envs, err := startDetection(ctx, cfg, objs, reg)
	if err != nil {
		return err
	}
	if err := seed(pipe, objs); err != nil {
		return err
	}

	s, err = sensor.New(objs, reg.Name, pol.name)
	if err != nil {
		return err
	}
	defer s.Close()

	go reportStats(ctx, s)
	go tick(ctx, pipe)
	stopExport := startExport(cfg, exp)

	err = s.Run(ctx, func(ev sensor.Event) {
		if ev.Exec != nil {
			envs.Exec(ev.PID)
		}
		if ev.Connect != nil && ev.Connect.Detected {
			detected(objs, ev)
		}
		pipe.Push(ev)
	})
	pipe.Close()
	stopExport()
	logStats(s)
	return err
}
