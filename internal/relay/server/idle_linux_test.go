package server

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"golang.org/x/net/ipv4"
)

// countingReader signals only after the blocking reader has allocated
// its buffers. Keep the sockets silent until the heap sample is complete.
type countingReader struct {
	batchConn
	ready *sync.WaitGroup
	once  sync.Once
}

func (r *countingReader) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	r.once.Do(r.ready.Done)
	return r.batchConn.ReadBatch(ms, flags)
}

func BenchmarkIdleReaders(b *testing.B) {
	s, err := New(DefaultConfig(), nil, b.TempDir(), NewMetrics(prometheus.NewRegistry(), 16), zerolog.Nop())
	if err != nil {
		b.Fatal(err)
	}
	defer s.disk.Close()
	memory := func() (int64, int64) {
		debug.FreeOSMemory()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		data, err := os.ReadFile("/proc/self/statm")
		if err != nil {
			b.Fatal(err)
		}
		var pages, resident int64
		if _, err := fmt.Sscanf(string(data), "%d %d", &pages, &resident); err != nil {
			b.Fatal(err)
		}
		return int64(m.HeapAlloc), resident * int64(os.Getpagesize())
	}
	for _, n := range []int{16, 128} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			var heap, rss int64
			for b.Loop() {
				var ready, done sync.WaitGroup
				var sockets []*net.UDPConn
				before, base := memory()
				ready.Add(n)
				for range n {
					c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
					if err != nil {
						b.Fatal(err)
					}
					sockets = append(sockets, c)
					k := &sock{local: c.LocalAddr().(*net.UDPAddr).AddrPort(), conn: c, pc: &countingReader{batchConn: ipv4.NewPacketConn(c), ready: &ready}}
					done.Go(func() { s.serve(k) })
				}
				ready.Wait()
				after, resident := memory()
				heap += after - before
				rss += resident - base
				for _, c := range sockets {
					if err := c.Close(); err != nil {
						b.Fatal(err)
					}
				}
				done.Wait()
			}
			b.ReportMetric(float64(heap)/float64(b.N*n), "heap-B/port")
			b.ReportMetric(float64(rss)/float64(b.N*n), "rss-B/port")
		})
	}
}
