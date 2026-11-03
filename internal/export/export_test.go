package export

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	leashv1 "github.com/izhanov/leash/api/v1"
	"github.com/izhanov/leash/internal/sensor"
)

// collector records pushes, and fails the first fail of them.
type collector struct {
	leashv1.UnimplementedIngestServer
	mu    sync.Mutex
	fail  int
	reqs  []*leashv1.PushRequest
	auths []string
}

func (c *collector) Push(ctx context.Context, req *leashv1.PushRequest) (*leashv1.PushResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	md, _ := metadata.FromIncomingContext(ctx)
	c.auths = append(c.auths, md.Get("authorization")...)
	c.reqs = append(c.reqs, req)
	if c.fail > 0 {
		c.fail--
		return nil, status.Error(codes.Unavailable, "not now")
	}
	return &leashv1.PushResponse{}, nil
}

func (c *collector) pushes() []*leashv1.PushRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.reqs)
}

func start(t *testing.T, c *collector) *Exporter {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	leashv1.RegisterIngestServer(srv, c)
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)

	e, err := New(Config{
		Addr:    "passthrough:///bufnet",
		Key:     "k1",
		Host:    &leashv1.Host{MachineId: "m1"},
		Classes: []string{"workspace"},
		Lost:    func() uint64 { return 2 },
		dial:    func(context.Context, string) (net.Conn, error) { return lis.Dial() },
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func event(pid uint32) sensor.Event {
	return sensor.Event{Time: time.Unix(1_800_000_000, 0), Type: "exec", PID: pid, Session: 7, Class: "workspace",
		Exec: &sensor.Exec{Filename: "/usr/bin/curl", Args: []string{"curl", "-H", "Authorization: Bearer abc"}}}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPush(t *testing.T) {
	c := &collector{}
	e := start(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()

	e.Send(event(1))
	e.Send(event(2))
	waitFor(t, func() bool { return len(c.pushes()) == 1 })
	e.Send(event(3))
	cancel()
	<-done

	reqs := c.pushes()
	if len(reqs) != 2 {
		t.Fatalf("got %d pushes, want 2", len(reqs))
	}
	r := reqs[0]
	if r.Seq != 1 || reqs[1].Seq != 2 || r.InstanceId == "" || r.InstanceId != reqs[1].InstanceId {
		t.Errorf("seq %d, %d; instance %q, %q", r.Seq, reqs[1].Seq, r.InstanceId, reqs[1].InstanceId)
	}
	if len(r.Events) != 2 || r.Host.MachineId != "m1" || r.Dropped != 2 {
		t.Errorf("got %d events, host %v, dropped %d", len(r.Events), r.Host, r.Dropped)
	}
	if !slices.Equal(r.SentClasses, []leashv1.Class{leashv1.Class_CLASS_WORKSPACE}) {
		t.Errorf("sent classes %v", r.SentClasses)
	}
	ev := r.Events[0]
	if ev.SessionId != 7 || ev.Class != leashv1.Class_CLASS_WORKSPACE || ev.GetExec().Args[2] != "Authorization: Bearer <redacted>" {
		t.Errorf("got %v", ev)
	}
	if c.auths[0] != "Bearer k1" {
		t.Errorf("authorization %q", c.auths[0])
	}
}

func TestRetrySameSeq(t *testing.T) {
	c := &collector{fail: 1}
	e := start(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx)

	e.Send(event(1))
	waitFor(t, func() bool { return len(c.pushes()) == 2 })
	reqs := c.pushes()
	if reqs[0].Seq != reqs[1].Seq || len(reqs[1].Events) != 1 {
		t.Errorf("seq %d then %d, %d events", reqs[0].Seq, reqs[1].Seq, len(reqs[1].Events))
	}
}

func TestQueueFull(t *testing.T) {
	c := &collector{}
	e := start(t, c)
	for i := range queueSize + 3 {
		e.Send(event(uint32(i)))
	}
	if n := e.dropped.Load(); n != 3 {
		t.Errorf("dropped %d, want 3", n)
	}
}
