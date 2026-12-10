//go:build linux

package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/izhanov/leash/internal/classify"
	"github.com/izhanov/leash/internal/detect"
	"github.com/izhanov/leash/internal/export"
	"github.com/izhanov/leash/internal/loader"
	"github.com/izhanov/leash/internal/sensor"
)

// runner is the daemon: the parts an event passes on its way from the
// kernel to stdout and the collector, in that order.
//
//	hooks (objs) → sensor → pipe → stdout, exp
//
// newRunner makes the parts that do not touch the kernel; Run makes the
// rest, in the order of its steps, and takes them down in shutdown.
type runner struct {
	cfg config

	// Made by newRunner.
	reg  *detect.Registry   // the LLM endpoints an agent is known by
	pipe *classify.Pipeline // classifies and folds events
	exp  *export.Exporter   // sends them to the collector; nil without --cloud

	// Made by Run, each by its step.
	objs       *loader.Objects    // the hooks and their maps in the kernel
	pol        *policyLoader      // keeps the rules in the kernel
	envs       *detect.EnvScanner // finds LLM endpoints in environments
	sensor     *sensor.Sensor     // reads events from the kernel
	stopExport func()             // stops exp once it has sent what is left

	// ready is closed when every step is done and events are being read.
	ready chan struct{}
}

// newRunner checks the config as far as it can without the kernel: a wrong
// endpoint, class or ingest key fails here, before anything is loaded.
// Events are printed to out.
func newRunner(cfg config, out io.Writer) (*runner, error) {
	r := &runner{cfg: cfg, stopExport: func() {}, ready: make(chan struct{})}

	endpoints, err := detect.ParseEndpoints(cfg.llm)
	if err != nil {
		return nil, err
	}
	r.reg = detect.NewRegistry(endpoints)

	r.pipe, r.exp, err = newPipeline(cfg, out, r.lost)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// Run starts the daemon and returns when it is told to stop, by SIGINT or
// SIGTERM, or cannot go on.
func (r *runner) Run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return r.run(ctx)
}

// run is Run until ctx is done.
func (r *runner) run(ctx context.Context) error {
	defer r.shutdown()

	// Each step needs the ones before it. Events are read last, when all
	// that names and judges them is in place.
	steps := []func(context.Context) error{
		r.loadHooks,
		r.startScope,
		r.startPolicy,
		r.startDetection,
		r.seed,
		r.openSensor,
	}
	for _, step := range steps {
		if err := step(ctx); err != nil {
			return err
		}
	}

	go reportStats(ctx, r.sensor)
	go tick(ctx, r.pipe)
	r.stopExport = startExport(r.cfg, r.exp)

	close(r.ready)
	sdNotify("READY=1")
	return r.sensor.Run(ctx, r.handle)
}

// handle takes one event from the kernel. It runs on the sensor's reader:
// while it works events wait in the ring buffer, so nothing here blocks.
func (r *runner) handle(ev sensor.Event) {
	if ev.Exec != nil {
		r.envs.Exec(ev.PID)
	}
	if ev.Connect != nil && ev.Connect.Detected {
		detected(r.objs, ev)
	}
	r.pipe.Push(ev)
}

// shutdown takes down what Run started, as far as it got. The order
// matters: the pipeline lets out what it held, the exporter sends that,
// and only then the sensor and the hooks are closed. Pinned hooks and
// their rules stay in the kernel.
func (r *runner) shutdown() {
	sdNotify("STOPPING=1")
	if r.sensor != nil {
		r.pipe.Close()
		r.stopExport()
		logStats(r.sensor)
		r.sensor.Close()
	}
	if r.objs != nil {
		r.objs.Close()
	}
}

// lost is how many events the kernel lost, for the collector; 0 until
// there is a sensor to count them.
func (r *runner) lost() uint64 {
	if r.sensor == nil {
		return 0
	}
	st, _ := r.sensor.Stats()
	return st.Drops
}

// The steps of Run.

func (r *runner) loadHooks(context.Context) (err error) {
	r.objs, err = loadHooks(r.cfg)
	return err
}

func (r *runner) startScope(ctx context.Context) error {
	return startScope(ctx, r.cfg, r.objs)
}

func (r *runner) startPolicy(ctx context.Context) (err error) {
	r.pol, err = startPolicy(ctx, r.cfg, r.objs, r.exp)
	return err
}

func (r *runner) startDetection(ctx context.Context) (err error) {
	r.envs, err = startDetection(ctx, r.cfg, r.objs, r.reg)
	return err
}

func (r *runner) seed(context.Context) error {
	return seed(r.pipe, r.objs)
}

func (r *runner) openSensor(context.Context) (err error) {
	r.sensor, err = sensor.New(r.objs, r.reg.Name, r.pol.name)
	return err
}
