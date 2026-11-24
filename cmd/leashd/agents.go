//go:build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/izhanov/leash/internal/detect"
	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/sensor"
)

// sweepAfter are the delays at which to look again for clients connected to
// a newly added endpoint: one may have connected while it was resolved, and
// an LLM request keeps its connection open for seconds.
var sweepAfter = []time.Duration{0, time.Second, 3 * time.Second}

// startDetection tells the kernel the addresses of the LLM APIs, keeps them
// fresh, and starts sessions for the agents already connected to one. The
// scanner it returns wants to hear of every exec: a new process may name
// one more endpoint in its environment.
func startDetection(ctx context.Context, cfg config, objs *loader.Objects, reg *detect.Registry) (*detect.EnvScanner, error) {
	r := detect.NewResolver(reg, objs.LLMEndpoints)
	if err := r.Adopt(); err != nil {
		return nil, err
	}
	envs := detect.NewEnvScanner(cfg.llmEnv, reg, r, func() {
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
		return nil, err
	}
	go r.Run(ctx)
	go envs.Run(ctx)
	return envs, nil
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

// detected takes an agent found by its connect into account: the children
// it forked before the connect are not in its session yet.
func detected(objs *loader.Objects, ev sensor.Event) {
	slog.Info("agent detected", "pid", ev.PID, "comm", ev.Comm,
		"endpoint", ev.Connect.Endpoint, "session", ev.Session)
	go func() {
		if err := objs.Adopt(ev.PID, uint64(ev.Session)); err != nil {
			slog.Error("adopt children", "pid", ev.PID, "err", err)
		}
	}()
}
