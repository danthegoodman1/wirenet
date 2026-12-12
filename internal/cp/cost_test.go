package cp

import (
	"errors"
	"runtime"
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
