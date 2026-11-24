//go:build linux

// Command leashd is the leash node daemon. It loads the sensors and prints
// events to stdout as JSON lines, classified and folded, and sends them to a
// collector if given one; stats go to stderr.
package main

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/izhanov/leash/internal/export"
	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/sensor"
)

// version is set at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

const statsInterval = 10 * time.Second

// tickEvery is how often to release folded events: folding delays an event
// by at most its hold plus this.
const tickEvery = 100 * time.Millisecond

// rewatchEvery is how long a watched directory that was made again goes
// unwatched at most.
const rewatchEvery = 5 * time.Second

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
	watch := flag.String("watch", "", "comma-separated directories: file actions in them and below are reported whoever does them, not only agents")
	scope := flag.String("scope", "session", "what to report besides agent sessions: session reports process starts and exits of the whole host and file actions in -watch; host also reports every file action and connection on the host, which is a lot of events")
	show := flag.String("show", "", "comma-separated classes to print: system, toolchain, vcs, agent_internal, workspace; empty prints all. Sensitive events are always printed")
	raw := flag.Bool("raw", false, "print raw events: do not fold writes, scans and forks")
	profiles := flag.String("profiles", "", "directory with YAML rules that replace or add to the built-in ones")
	cloud := flag.String("cloud", "", "collector host:port to send agent sessions to; empty sends nothing")
	cloudKey := flag.String("cloud-key-file", "/etc/leash/key", "file with the account's ingest key")
	cloudCA := flag.String("cloud-ca", "", "PEM file with the CA of the collector's certificate; empty uses the system's")
	cloudShow := flag.String("cloud-show", "workspace", "comma-separated classes to send in full; the rest go as summaries. Sensitive events are always sent")
	pin := flag.String("pin", "/sys/fs/bpf/leash", "bpffs directory to pin the hooks and their state in, so that they outlive leashd; empty pins nothing")
	unpin := flag.Bool("unpin", false, "remove what is pinned in -pin, which detaches the hooks, and exit; stop leashd first")
	flag.Parse()

	if *unpin {
		if *pin == "" {
			return fmt.Errorf("-unpin: -pin is empty")
		}
		err := loader.Unpin(*pin)
		if errors.Is(err, loader.ErrBusy) {
			return fmt.Errorf("%w; stop it first", err)
		}
		return err
	}

	if *scope != "session" && *scope != "host" {
		return fmt.Errorf("-scope: %q is not session or host", *scope)
	}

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
	stdout, err := classify.NewOutput(splitList(*show), func(ev sensor.Event) {
		if err := enc.Encode(ev); err != nil {
			slog.Error("write event", "err", err)
		}
	})
	if err != nil {
		return err
	}
	outs := []*classify.Output{stdout}

	// s counts kernel losses for the collector once it exists.
	var s *sensor.Sensor
	var exp *export.Exporter
	if *cloud != "" {
		exp, err = newExporter(*cloud, *cloudKey, *cloudCA, splitList(*cloudShow), func() uint64 {
			st, _ := s.Stats()
			return st.Drops
		})
		if err != nil {
			return err
		}
		o, err := classify.NewOutput(splitList(*cloudShow), exp.Send)
		if err != nil {
			return fmt.Errorf("-cloud-show: %w", err)
		}
		outs = append(outs, o)
	}
	pipe := classify.NewPipeline(rules, *raw, outs...)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	objs, err := loader.Load(*pin)
	if errors.Is(err, loader.ErrBusy) {
		return fmt.Errorf(`%w; to run one more, pass -pin ""`, err)
	}
	if err != nil {
		return err
	}
	defer objs.Close()
	if objs.Restored {
		slog.Info("replaced the pinned hooks of an earlier leashd", "dir", *pin)
	}

	if err := objs.Track(splitList(*track)); err != nil {
		return err
	}

	watched := splitList(*watch)
	missing, err := objs.SetScope(*scope == "host", watched)
	if err != nil {
		return err
	}
	for _, d := range missing {
		slog.Warn("watched directory does not exist yet", "dir", d)
	}
	if len(watched) > 0 {
		go rewatch(ctx, objs, *scope == "host", watched)
	}

	r := detect.NewResolver(reg, objs.LLMEndpoints)
	if err := r.Adopt(); err != nil {
		return err
	}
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

	if err := seed(pipe, objs); err != nil {
		return err
	}

	s, err = sensor.New(objs, reg.Name)
	if err != nil {
		return err
	}
	defer s.Close()

	go reportStats(ctx, s)
	go tick(ctx, pipe)

	// The exporter outlives ctx to send what the pipeline flushes at stop.
	expCtx, stopExp := context.WithCancel(context.Background())
	expDone := make(chan struct{})
	if exp != nil {
		go func() {
			exp.Run(expCtx)
			close(expDone)
		}()
		slog.Info("sending agent sessions", "collector", *cloud, "classes", *cloudShow)
	} else {
		close(expDone)
	}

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
	stopExp()
	<-expDone
	logStats(s)
	return err
}

// seed tells the pipeline about the processes already in sessions.
func seed(pipe *classify.Pipeline, objs *loader.Objects) error {
	procs, err := objs.Sessions()
	if err != nil {
		return err
	}
	seeds := make([]classify.Proc, len(procs))
	for i, p := range procs {
		seeds[i] = classify.Proc{PID: p.PID, PPID: p.PPID, Comm: p.Comm, Session: sensor.SessionID(p.Session)}
	}
	pipe.Seed(seeds)
	if len(seeds) > 0 {
		slog.Info("found processes in agent sessions", "count", len(seeds))
	}
	return nil
}

func newExporter(addr, keyFile, ca string, classes []string, lost func() uint64) (*export.Exporter, error) {
	if len(classes) == 0 {
		return nil, fmt.Errorf("-cloud-show: name at least one class")
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read ingest key: %w", err)
	}
	k := strings.TrimSpace(string(key))
	if k == "" {
		return nil, fmt.Errorf("read ingest key: %s is empty", keyFile)
	}
	return export.New(export.Config{
		Addr:    addr,
		Key:     k,
		CAFile:  ca,
		Host:    export.LocalHost(version),
		Classes: classes,
		Lost:    lost,
	})
}

// rewatch resolves the watched directories again every rewatchEvery: one
// that was removed and made again is a new inode.
func rewatch(ctx context.Context, objs *loader.Objects, host bool, dirs []string) {
	t := time.NewTicker(rewatchEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := objs.SetScope(host, dirs); err != nil {
				slog.Error("watch directories", "err", err)
			}
		}
	}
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
