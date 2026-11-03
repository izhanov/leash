// Package export sends events to a collector over gRPC: in batches, with
// the account's ingest key, and again until the collector takes them.
package export

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	leashv1 "github.com/izhanov/leash/api/v1"
	"github.com/izhanov/leash/internal/sensor"
)

const (
	// queueSize is how many events wait while the collector is away; the
	// rest are lost and counted.
	queueSize = 16384
	// A batch goes when it has batchMax events or is batchEvery old.
	batchMax   = 500
	batchEvery = time.Second

	pushTimeout = 10 * time.Second
	// closeTimeout bounds the last push when leashd stops.
	closeTimeout = 5 * time.Second
	backoffMin   = time.Second
	backoffMax   = 30 * time.Second
)

type Config struct {
	// Addr is the collector's host:port.
	Addr string
	// Key is the account's ingest key.
	Key string
	// CAFile holds the certificates the collector's must chain to; empty
	// means the system's.
	CAFile string
	Host   *leashv1.Host
	// Classes are the classes sent in full, for the collector to know.
	Classes []string
	// Lost counts events lost before export: in the kernel.
	Lost func() uint64

	// dial replaces TLS over TCP in tests.
	dial func(context.Context, string) (net.Conn, error)
}

// Exporter sends events to a collector. Send is safe for concurrent use.
type Exporter struct {
	cfg      Config
	conn     *grpc.ClientConn
	client   leashv1.IngestClient
	queue    chan *leashv1.Event
	dropped  atomic.Uint64
	instance string
	seq      uint64
	classes  []leashv1.Class
}

func New(cfg Config) (*Exporter, error) {
	opts := []grpc.DialOption{grpc.WithPerRPCCredentials(bearer{key: cfg.Key, secure: cfg.dial == nil})}
	if cfg.dial != nil {
		opts = append(opts, grpc.WithContextDialer(cfg.dial), grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		tc := &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("read collector CA: %w", err)
			}
			tc.RootCAs = x509.NewCertPool()
			if !tc.RootCAs.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("read collector CA: no certificates in %s", cfg.CAFile)
			}
		}
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	}
	conn, err := grpc.NewClient(cfg.Addr, opts...)
	if err != nil {
		return nil, fmt.Errorf("collector %s: %w", cfg.Addr, err)
	}
	id := make([]byte, 8)
	rand.Read(id)
	e := &Exporter{
		cfg:      cfg,
		conn:     conn,
		client:   leashv1.NewIngestClient(conn),
		queue:    make(chan *leashv1.Event, queueSize),
		instance: hex.EncodeToString(id),
	}
	for _, c := range cfg.Classes {
		e.classes = append(e.classes, classes[c])
	}
	return e, nil
}

// bearer puts the ingest key on every call.
type bearer struct {
	key    string
	secure bool
}

func (b bearer) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + b.key}, nil
}

func (b bearer) RequireTransportSecurity() bool { return b.secure }

// Send queues ev without blocking: when the queue is full, ev is lost and
// counted.
func (e *Exporter) Send(ev sensor.Event) {
	select {
	case e.queue <- convert(ev):
	default:
		e.dropped.Add(1)
	}
}

// Run sends batches until ctx is done, then sends what is left once.
func (e *Exporter) Run(ctx context.Context) {
	defer e.conn.Close()
	t := time.NewTicker(batchEvery)
	defer t.Stop()
	var batch []*leashv1.Event
	for {
		select {
		case <-ctx.Done():
			batch = e.drain(batch)
			if len(batch) > 0 {
				cctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
				e.push(cctx, batch)
				cancel()
			}
			return
		case ev := <-e.queue:
			batch = append(batch, ev)
			if len(batch) < batchMax {
				continue
			}
		case <-t.C:
			if len(batch) == 0 {
				continue
			}
		}
		e.push(ctx, batch)
		batch = nil
	}
}

// drain appends what is queued to batch.
func (e *Exporter) drain(batch []*leashv1.Event) []*leashv1.Event {
	for {
		select {
		case ev := <-e.queue:
			batch = append(batch, ev)
		default:
			return batch
		}
	}
}

// push sends one batch until the collector takes it or ctx is done. The
// queue fills meanwhile; a retry carries the same seq, so the collector
// can drop a batch it already stored.
func (e *Exporter) push(ctx context.Context, events []*leashv1.Event) {
	e.seq++
	req := &leashv1.PushRequest{
		Host:        e.cfg.Host,
		InstanceId:  e.instance,
		Seq:         e.seq,
		Events:      events,
		Dropped:     e.lost(),
		SentClasses: e.classes,
	}
	backoff := backoffMin
	failed := false
	for {
		cctx, cancel := context.WithTimeout(ctx, pushTimeout)
		_, err := e.client.Push(cctx, req)
		cancel()
		if err == nil {
			if failed {
				slog.Info("collector back", "addr", e.cfg.Addr)
			}
			return
		}
		if status.Code(err) == codes.InvalidArgument {
			slog.Error("collector rejected events", "err", err, "events", len(events))
			e.dropped.Add(uint64(len(events)))
			return
		}
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			e.dropped.Add(uint64(len(events)))
			return
		}
		failed = true
		slog.Warn("push events", "addr", e.cfg.Addr, "err", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			e.dropped.Add(uint64(len(events)))
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, backoffMax)
	}
}

func (e *Exporter) lost() uint64 {
	n := e.dropped.Load()
	if e.cfg.Lost != nil {
		n += e.cfg.Lost()
	}
	return n
}
