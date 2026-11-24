//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/sensor"
)

const statsInterval = 10 * time.Second

// rewatchEvery is how long a watched directory that was made again goes
// unwatched at most.
const rewatchEvery = 5 * time.Second

// unpin removes what an earlier leashd pinned, which detaches the hooks.
func unpin(dir string) error {
	err := loader.Unpin(dir)
	if errors.Is(err, loader.ErrBusy) {
		return fmt.Errorf("%w; stop it first", err)
	}
	return err
}

// loadHooks attaches the hooks, or takes over the pinned ones of an earlier
// leashd, and says which processes start a session by their name.
func loadHooks(cfg config) (*loader.Objects, error) {
	objs, err := loader.Load(cfg.pin)
	if errors.Is(err, loader.ErrBusy) {
		return nil, fmt.Errorf(`%w; to run one more, pass --pin ""`, err)
	}
	if err != nil {
		return nil, err
	}
	if objs.Restored {
		slog.Info("replaced the pinned hooks of an earlier leashd", "dir", cfg.pin)
	}
	if err := objs.Track(cfg.track); err != nil {
		objs.Close()
		return nil, err
	}
	return objs, nil
}

// startScope says what to report about processes outside agent sessions and
// keeps the watched directories followed.
func startScope(ctx context.Context, cfg config, objs *loader.Objects) error {
	missing, err := objs.SetScope(cfg.host, cfg.watch)
	if err != nil {
		return err
	}
	for _, d := range missing {
		slog.Warn("watched directory does not exist yet", "dir", d)
	}
	if len(cfg.watch) > 0 {
		go rewatch(ctx, objs, cfg.host, cfg.watch)
	}
	return nil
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
