//go:build linux

// Command leashd is the leash node daemon. For now it loads the sensors
// and prints events to stdout as JSON lines; stats go to stderr.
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

	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/sensor"
)

const statsInterval = 10 * time.Second

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "leashd:", err)
		os.Exit(1)
	}
}

func run() error {
	track := flag.String("track", "claude", "comma-separated process names whose file access to report, with their descendants")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	objs, err := loader.Load()
	if err != nil {
		return err
	}
	defer objs.Close()

	if names := splitList(*track); len(names) > 0 {
		if err := objs.Track(names); err != nil {
			return err
		}
	}

	s, err := sensor.New(objs)
	if err != nil {
		return err
	}
	defer s.Close()

	go reportStats(ctx, s)

	enc := json.NewEncoder(os.Stdout)
	err = s.Run(ctx, func(ev sensor.Event) {
		if err := enc.Encode(ev); err != nil {
			slog.Error("write event", "err", err)
		}
	})
	logStats(s)
	return err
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
