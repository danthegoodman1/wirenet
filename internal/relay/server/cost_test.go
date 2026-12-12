package server

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"golang.org/x/net/ipv4"

	"github.com/danthegoodman1/wirenet/internal/api"
	"github.com/danthegoodman1/wirenet/internal/regproto"
)

// benchBatch supplies complete datagrams without kernel scheduling noise.
// This measures the reader and forwarding loop, excluding network I/O.
type benchBatch struct {
	src                             *net.UDPAddr
	left, sent, size, initial, peak int
}

func (p *benchBatch) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if p.initial == 0 {
		p.initial = len(ms) * len(ms[0].Buffers[0])
	}
	p.peak = max(p.peak, len(ms))
	if p.left == 0 {
		return 0, io.EOF
	}
	n := min(len(ms), p.left)
	for i := range n {
		ms[i].Addr = p.src
		ms[i].N = p.size
		ms[i].Buffers[0][0] = 4
	}
	p.left -= n
	return n, nil
}
func (p *benchBatch) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	for _, m := range ms {
		if len(m.Buffers[0]) != p.size {
			panic("short packet")
		}
	}
	p.sent += len(ms)
	return len(ms), nil
}

func BenchmarkReader(b *testing.B) {
	for _, tc := range []struct {
		name        string
		count, size int
	}{{"idle", 0, 0}, {"burst", 32, 1400}, {"hot", 8192, 1400}, {"jumbo", 8192, 9032}} {
		b.Run(tc.name, func(b *testing.B) {
			s, err := New(DefaultConfig(), nil, b.TempDir(), NewMetrics(prometheus.NewRegistry(), 16), zerolog.Nop())
			if err != nil {
				b.Fatal(err)
			}
			defer s.disk.Close()
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			a, z := netip.MustParseAddrPort("127.0.0.1:9101"), netip.MustParseAddrPort("127.0.0.1:9102")
			s.table.Load(api.RelayState{Relay: "r", Generation: 1, Ports: []api.RelayPort{{Local: a, Advertised: a, Peer: z.Port()}, {Local: z, Advertised: z, Peer: a.Port()}}})
			for _, addr := range []netip.AddrPort{a, z} {
				d, ok := s.table.Dir(addr)
				if !ok {
					b.Fatalf("no port %s", addr)
				}
				d.Endpoint = addr
			}
			pc := &benchBatch{src: net.UDPAddrFromAddrPort(a), size: tc.size}
			in := &sock{local: a, pc: pc, conn: conn}
			s.socks[z] = &sock{local: z, pc: pc}
			for b.Loop() {
				pc.left, pc.sent = tc.count, 0
				s.serve(in)
				if pc.sent != tc.count {
					b.Fatalf("%d of %d delivered", pc.sent, tc.count)
				}
			}
			b.ReportMetric(float64(pc.initial), "idle-B")
			b.ReportMetric(float64(pc.peak), "max-batch")
			if tc.count > 0 {
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*tc.count), "ns/packet")
			}
		})
	}
}

// BenchmarkRegistrationBurst exercises the actual UDP reader, durable
// commit and acknowledgment. Disable pacing for this loopback fixture
// so each successive counter can be verified in the same burst.
func BenchmarkRegistrationBurst(b *testing.B) {
	e := newEdge(b)
	cfg := DefaultConfig()
	cfg.Core.RegistrationRate = 0
	s, err := New(cfg, &fakeCP{st: e.st}, b.TempDir(), NewMetrics(prometheus.NewRegistry(), 16), zerolog.Nop())
	if err != nil {
		b.Fatal(err)
	}
	s.table.Load(e.st)
	ctx, cancel := context.WithCancel(b.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			b.Error(err)
		}
	}()
	<-s.Ready()
	a := udp(b)
	const burst = 16
	var counter uint64
	for b.Loop() {
		for i := range burst {
			reg := regproto.Encode(e.keyA, e.ab, counter+uint64(i)+1)
			if _, err := a.WriteToUDPAddrPort(reg[:], e.ab); err != nil {
				b.Fatal(err)
			}
		}
		for range burst {
			data, from := recvAny(a, 2*time.Second)
			counter++
			if n, ok := regproto.AckCounter(data); !ok || n != counter || from != e.ab {
				b.Fatalf("acknowledgment %d from %s, want %d from %s", n, from, counter, e.ab)
			}
		}
	}
	b.ReportMetric(float64(counter), "acks")
}
