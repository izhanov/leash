//go:build linux

// Command leashd is the leash node daemon. For now it loads the sensors
// and prints events to stdout as JSON lines, classified and folded; stats
// go to stderr.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/izhanov/leash/internal/classify"
	"github.com/izhanov/leash/internal/detect"
	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/sensor"
)

const statsInterval = 10 * time.Second

// tickEvery is how often to release folded events: folding delays an event
// by at most its hold plus this.
const tickEvery = 100 * time.Millisecond

// sweepAfter are the delays at which to look again for clients connected to
// a newly added endpoint: one may have connected while it was resolved, and
// an LLM request keeps its connection open for seconds.
var sweepAfter = []time.Duration{0, time.Second, 3 * time.Second}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "leashd:", err)
		os.Exit(1)
	}
}

func run() error {
	track := flag.String("track", "claude", "comma-separated process names to track from exec, with their descendants")
	llm := flag.String("llm", detect.DefaultEndpoints, "comma-separated LLM API host:port; a process that connects to one is tracked as an agent")
	llmEnv := flag.String("llm-env", detect.DefaultEnvVars, "comma-separated environment variables with LLM API base URLs; their hosts are added to -llm")
	show := flag.String("show", "", "comma-separated classes to print: system, toolchain, vcs, agent_internal, workspace; empty prints all. Sensitive events are always printed")
	raw := flag.Bool("raw", false, "print raw events: do not fold writes, scans and forks")
	profiles := flag.String("profiles", "", "directory with YAML rules that replace or add to the built-in ones")
	flag.Parse()

	endpoints, err := detect.ParseEndpoints(splitList(*llm))
	if err != nil {
		return err
	}
	reg := detect.NewRegistry(endpoints)

	rules, err := classify.Load(*profiles)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	pipe, err := classify.NewPipeline(rules, *raw, splitList(*show), func(ev sensor.Event) {
		if err := enc.Encode(ev); err != nil {
			slog.Error("write event", "err", err)
		}
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	objs, err := loader.Load()
	if err != nil {
		return err
	}
	defer objs.Close()

	if comms := splitList(*track); len(comms) > 0 {
		if err := objs.Track(comms); err != nil {
			return err
		}
	}

	r := detect.NewResolver(reg, objs.LLMEndpoints)
	envs := detect.NewEnvScanner(splitList(*llmEnv), reg, r, func() {
		for _, d := range sweepAfter {
			time.AfterFunc(d, func() {
				if err := trackConnected(objs, reg); err != nil {
					slog.Error("find connected agents", "err", err)
				}
			})
		}
	})
	envs.Scan(ctx)
	r.Refresh(ctx)
	if err := trackConnected(objs, reg); err != nil {
		return err
	}
	go r.Run(ctx)
	go envs.Run(ctx)

	s, err := sensor.New(objs, reg.Name)
	if err != nil {
		return err
	}
	defer s.Close()

	go reportStats(ctx, s)
	go tick(ctx, pipe)

	err = s.Run(ctx, func(ev sensor.Event) {
		if ev.Exec != nil {
			envs.Exec(ev.PID)
		}
		if ev.Connect != nil && ev.Connect.Detected {
			slog.Info("agent detected", "pid", ev.PID, "comm", ev.Comm,
				"endpoint", ev.Connect.Endpoint, "session", ev.Session)
			// Children forked before the connect are not in the session yet.
			go func() {
				if err := objs.Adopt(ev.PID, uint64(ev.Session)); err != nil {
					slog.Error("adopt children", "pid", ev.PID, "err", err)
				}
			}()
		}
		pipe.Push(ev)
	})
	pipe.Close()
	logStats(s)
	return err
}

func tick(ctx context.Context, p *classify.Pipeline) {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.Tick()
		}
	}
}

// trackConnected starts sessions for processes connected to an LLM endpoint
// that the kernel could not catch at connect: agents started before leashd,
// or ones that connected before their endpoint was added.
func trackConnected(objs *loader.Objects, reg *detect.Registry) error {
	found, err := detect.Established(objs.LLMEndpoints)
	if err != nil {
		return fmt.Errorf("find connected agents: %w", err)
	}
	for pid, ep := range found {
		sid, started, err := objs.StartSession(pid)
		if err != nil {
			return err
		}
		if started {
			slog.Info("agent found by open connection", "pid", pid,
				"endpoint", reg.Name(ep), "session", sensor.SessionID(sid))
		}
	}
	return nil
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

// reportStats logs loss counters whenever they change.
func reportStats(ctx context.Context, s *sensor.Sensor) {
	t := time.NewTicker(statsInterval)
	defer t.Stop()
	var last sensor.Stats
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st, err := s.Stats()
			if err != nil {
				slog.Error("read stats", "err", err)
				continue
			}
			if st != last {
				slog.Warn("events lost", "drops", st.Drops, "malformed", st.Malformed)
				last = st
			}
		}
	}
}

func logStats(s *sensor.Sensor) {
	st, err := s.Stats()
	if err != nil {
		slog.Error("read stats", "err", err)
		return
	}
	slog.Info("stopped", "drops", st.Drops, "malformed", st.Malformed)
}
