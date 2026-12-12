package server

import (
	"context"
	"errors"
	"github.com/danthegoodman1/wirenet/internal/regproto"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"golang.org/x/net/ipv4"
	"net/netip"
	"testing"
	"time"
)

type failingBatch struct{}

func (failingBatch) ReadBatch([]ipv4.Message, int) (int, error) { return 0, errors.New("read failed") }
func (failingBatch) WriteBatch([]ipv4.Message, int) (int, error) {
	return 1, errors.New("partial send")
}

func TestReaderFailureRebindsOnlyItsOwnPort(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RebindEvery = 10 * time.Millisecond
	e := newEdge(t)
	s, err := New(cfg, nil, t.TempDir(), NewMetrics(prometheus.NewRegistry(), 16), zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer s.disk.Close()
	defer s.closeAll()
	s.table.Load(e.st)
	for _, addr := range []netip.AddrPort{e.ab, e.ba} {
		s.socks[addr] = &sock{local: addr, conn: udp(t), pc: failingBatch{}}
	}
	k, other := s.socks[e.ab], s.socks[e.ba]
	s.write(e.ab, []ipv4.Message{{Buffers: [][]byte{{1, 2}}}, {Buffers: [][]byte{{3}}}})
	if got := testutil.ToFloat64(s.m.forwardedBytes); got != 2 {
		t.Fatalf("charged %v bytes for 2 sent", got)
	}
	s.serve(k)
	if s.sockFor(e.ab) != nil {
		t.Fatal("dead reader still bound")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.binder(ctx, false) }()
	defer func() { cancel(); <-done }()
	waitBound(t, s, e.ab)
	s.lostReader(k, errors.New("stale"))
	if s.sockFor(e.ab) == nil || s.sockFor(e.ab) == k || s.sockFor(e.ba) != other {
		t.Fatal("stale reader changed a healthy port")
	}
}

func TestProbeReaderReopensAfterClose(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RebindEvery = 10 * time.Millisecond
	cfg.Probe = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), freePort(t))
	s, err := New(cfg, nil, t.TempDir(), NewMetrics(prometheus.NewRegistry(), 16), zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer s.disk.Close()
	k, err := s.listen(cfg.Probe)
	if err != nil {
		t.Fatal(err)
	}
	k.conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.serveProbes(ctx, k) }()
	defer func() { cancel(); <-done }()
	c := udp(t)
	p := regproto.Probe(123)
	for until := time.Now().Add(time.Second); time.Now().Before(until); {
		send(t, c, cfg.Probe, p[:])
		got, _ := recv(c, 50*time.Millisecond)
		if n, ok := regproto.ProbeNonce(got); ok && n == 123 {
			return
		}
	}
	t.Fatal("probe never resumed")
}
