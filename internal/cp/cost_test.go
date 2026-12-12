package cp

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/danthegoodman1/wirenet/internal/api"
	"github.com/danthegoodman1/wirenet/internal/model"
	"github.com/danthegoodman1/wirenet/internal/store"
	"github.com/danthegoodman1/wirenet/internal/store/mem"
	"github.com/danthegoodman1/wirenet/internal/store/pgstore/pgtest"
)

// A single development machine widens an otherwise narrow rule to the
// whole graph. Co-location keeps relay allocation out of this measurement.
func BenchmarkSparseRule(b *testing.B) {
	for _, name := range []string{"mem", "postgres"} {
		b.Run(name, func(b *testing.B) {
			var s store.Store = mem.New()
			if name == "postgres" {
				s = pgtest.Open(b)
			}
			f := newFixture(b, s)
			f.network(api.CreateNetwork{Name: "bench"})
			for _, svc := range []string{"gw", "dev", "web", "db", "other"} {
				f.service("bench", svc, false)
			}
			g := f.gateway("h", "bench", "gw")
			if _, err := f.device("bench", "dev", g.ID, time.Hour); err != nil {
				b.Fatal(err)
			}
			for i := range 383 {
				svc := "other"
				if i < 8 {
					svc = "web"
				} else if i < 16 {
					svc = "db"
				}
				f.attach("h", "bench", svc)
			}
			for b.Loop() {
				_, err := s.Update(b.Context(), func(tx store.Tx) error {
					if _, err := f.p.CreateRule(tx, f.now, Global(), "bench", api.CreateRule{
						From: "web", To: "db", Proto: model.TCP, Ports: model.PortRange{Lo: 8080, Hi: 8080},
					}); err != nil {
						return err
					}
					return errRollback
				})
				if !errors.Is(err, errRollback) {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCacheChurn(b *testing.B) {
	const revisions = 8192
	var start, end runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&start)
	var c *LRU
	for b.Loop() {
		c = NewLRU(4096)
		for rev := uint64(1); rev <= revisions; rev++ {
			c.Put("n", rev, Compiled{"h": {Interfaces: []api.Interface{{Peers: make([]api.Peer, 32)}}}})
		}
		runtime.KeepAlive(c)
	}
	runtime.GC()
	runtime.ReadMemStats(&end)
	hits := 0
	for rev := uint64(1); rev <= revisions; rev++ {
		if _, ok := c.Get("n", rev); ok {
			hits++
		}
	}
	if _, ok := c.Get("n", revisions); !ok {
		b.Fatal("last revision missing")
	}
	b.ReportMetric(float64(hits), "cached")
	b.ReportMetric(float64(int64(end.HeapAlloc)-int64(start.HeapAlloc)), "retained-B")
	runtime.KeepAlive(c)
}

func BenchmarkColdCompile(b *testing.B) {
	f := benchNetwork(b, mem.New())
	err := f.s.View(b.Context(), func(tx store.ReadTx) error {
		n, e := ResolveNetwork(tx, "bench")
		if e != nil {
			return e
		}
		for b.Loop() {
			c, err := CompileNetwork(tx, NoCache{}, n)
			if err != nil {
				return err
			}
			count := 0
			for _, ns := range c {
				for _, x := range ns.Interfaces {
					count += len(x.Peers)
				}
			}
			if count != 8000 {
				b.Fatal(count)
			}
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
}

// BenchmarkDrainBatch gives one network a full sweep batch of due drains.
// Every iteration rolls back and verifies the final interface drained.
func BenchmarkDrainBatch(b *testing.B) {
	for _, name := range []string{"mem", "postgres"} {
		b.Run(name, func(b *testing.B) {
			var s store.Store = mem.New()
			if name == "postgres" {
				s = pgtest.Open(b)
			}
			f := newFixture(b, s)
			f.network(api.CreateNetwork{Name: "bench"})
			f.service("bench", "web", false)
			h := f.host("h")
			var ids []model.InterfaceID
			for range SweepBatch {
				i, _ := f.attach("h", "bench", "web")
				ids = append(ids, i.ID)
			}
			f.update(func(tx store.Tx) error { return f.p.Release(tx, f.now, h, ids) })
			at := f.now.Add(f.p.Config.DrainGrace + time.Second)
			for b.Loop() {
				_, err := s.Update(b.Context(), func(tx store.Tx) error {
					if _, err := f.p.Sweep(tx, at); err != nil {
						return err
					}
					left, err := tx.Interface(ids[len(ids)-1])
					if err != nil {
						return err
					}
					if !left.Drained {
						return errors.New("incomplete batch")
					}
					return errRollback
				})
				if !errors.Is(err, errRollback) {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkLeaseChurn takes one host through repeated attach, poll,
// release and maintenance cycles. The logical clock advances through
// retention while heap samples retain the store and its cache.
func BenchmarkLeaseChurn(b *testing.B) {
	const cycles = 8192
	for b.Loop() {
		f := newFixture(b, mem.New())
		f.network(api.CreateNetwork{Name: "bench"})
		f.service("bench", "web", false)
		h := f.host("h")
		cache := NewLRU(4096)
		times := make([]time.Duration, 0, cycles)
		for j := 1; j <= cycles; j++ {
			req := f.memberRequest("h", "bench", "web", "", false)
			start := time.Now()
			i, _, err := f.tryAttach(req)
			if err != nil {
				b.Fatal(err)
			}
			f.view(func(tx store.ReadTx) error {
				u, err := HostState(tx, cache, h, 0)
				if err != nil {
					return err
				}
				if len(u.Networks) != 1 {
					return errors.New("missing network")
				}
				if _, ok := u.Networks[0].Interface(i.ID); !ok {
					return errors.New("new interface missing")
				}
				return nil
			})
			times = append(times, time.Since(start))
			f.update(func(tx store.Tx) error { return f.p.Release(tx, f.now, h, []model.InterfaceID{i.ID}) })
			f.now = f.now.Add(10 * time.Second)
			f.update(func(tx store.Tx) error { _, err := f.p.Sweep(tx, f.now); return err })
			if j == cycles/2 || j == cycles {
				runtime.GC()
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				b.ReportMetric(float64(m.HeapAlloc), fmt.Sprintf("B-live-%d", j))
			}
		}
		slices.Sort(times)
		b.ReportMetric(float64(times[len(times)/2].Nanoseconds()), "p50-ns")
		b.ReportMetric(float64(times[len(times)*99/100].Nanoseconds()), "p99-ns")
		runtime.KeepAlive(f)
		runtime.KeepAlive(cache)
	}
}
