//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/izhanov/leash/internal/classify"
	"github.com/izhanov/leash/internal/export"
	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/sensor"
)

// tickEvery is how often to release folded events: folding delays an event
// by at most its hold plus this.
const tickEvery = 100 * time.Millisecond

// newPipeline makes the way events go after the sensor: classified, folded,
// then to out as JSON lines and, with --cloud, to the collector. The
// exporter is nil without --cloud. lost is how many events the kernel lost.
func newPipeline(cfg config, out io.Writer, lost func() uint64) (*classify.Pipeline, *export.Exporter, error) {
	rules, err := classify.Load(cfg.profiles)
	if err != nil {
		return nil, nil, err
	}
	enc := json.NewEncoder(out)
	stdout, err := classify.NewOutput(cfg.show, func(ev sensor.Event) {
		if err := enc.Encode(ev); err != nil {
			slog.Error("write event", "err", err)
		}
	})
	if err != nil {
		return nil, nil, err
	}
	outs := []*classify.Output{stdout}

	var exp *export.Exporter
	if cfg.cloud != "" {
		exp, err = newExporter(cfg, lost)
		if err != nil {
			return nil, nil, err
		}
		o, err := classify.NewOutput(cfg.cloudShow, exp.Send)
		if err != nil {
			return nil, nil, fmt.Errorf("--cloud-show: %w", err)
		}
		outs = append(outs, o)
	}
	return classify.NewPipeline(rules, cfg.raw, outs...), exp, nil
}

func newExporter(cfg config, lost func() uint64) (*export.Exporter, error) {
	if len(cfg.cloudShow) == 0 {
		return nil, fmt.Errorf("--cloud-show: name at least one class")
	}
	key, err := os.ReadFile(cfg.cloudKey)
	if err != nil {
		return nil, fmt.Errorf("read ingest key: %w", err)
	}
	k := strings.TrimSpace(string(key))
	if k == "" {
		return nil, fmt.Errorf("read ingest key: %s is empty", cfg.cloudKey)
	}
	return export.New(export.Config{
		Addr:    cfg.cloud,
		Key:     k,
		CAFile:  cfg.cloudCA,
		Host:    export.LocalHost(version),
		Classes: cfg.cloudShow,
		Lost:    lost,
	})
}

// startExport runs the exporter, if there is one, and returns what stops
// it. It outlives the sensor's context to send what the pipeline flushes
// at stop: call the returned function after closing the pipeline.
func startExport(cfg config, exp *export.Exporter) (stop func()) {
	if exp == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		exp.Run(ctx)
		close(done)
	}()
	slog.Info("sending agent sessions", "collector", cfg.cloud, "classes", strings.Join(cfg.cloudShow, ","))
	return func() {
		cancel()
		<-done
	}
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
