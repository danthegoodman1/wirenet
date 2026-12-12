package cp

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/danthegoodman1/wirenet/internal/api"
	"github.com/danthegoodman1/wirenet/internal/compile"
	"github.com/danthegoodman1/wirenet/internal/model"
	"github.com/danthegoodman1/wirenet/internal/store"
)

func TestCacheKeepsOnlyLatestCompilationPerNetwork(t *testing.T) {
	c := NewLRU(2)
	c.Put("a", 1, Compiled{})
	for rev := uint64(1); rev <= 8192; rev++ {
		c.Put("b", rev, Compiled{"latest": {}})
	}
	c.Put("b", 2, Compiled{"late": {}})
	if _, ok := c.Get("b", 2); ok {
		t.Fatal("old snapshot hit")
	}
	if got, ok := c.Get("b", 8192); !ok || len(got) != 1 {
		t.Fatal("late writer displaced newer compilation")
	}
	if _, ok := c.Get("a", 1); !ok {
		t.Fatal("busy neighbor evicted a network")
	}
	c.Put("c", 1, Compiled{})
	if _, ok := c.Get("b", 8192); ok {
		t.Fatal("least recently used entry survived")
	}
	c = NewLRU(0)
	c.Put("a", 1, Compiled{})
	if _, ok := c.Get("a", 1); ok {
		t.Fatal("zero capacity retained a compilation")
	}
}

// Compare the exact sequence that consumes secrets and ports to a direct
// scan, including both wildcard orderings and a self-service grant.
func TestPairOrder(t *testing.T) {
	adj := compile.Adjacency{{"a", "b"}: true, {"b", "a"}: true, {"b", "b"}: true, {"c", "b"}: true, {"dev", "d"}: true}
	var rows []store.Interface
	for j, s := range []model.ServiceID{"a", "b", "a", "b", "b", "c", "d"} {
		rows = append(rows, store.Interface{ID: model.InterfaceID(string(rune('A' + j))), Host: model.HostID(string(rune('1' + j%3))), Service: s, Kind: api.Workload, State: api.Live})
	}
	rows[1].Kind = api.Gateway
	rows[4].State = api.Released
	device := store.Interface{ID: "dev1", Host: rows[1].Host, Service: "dev", Kind: api.Device, State: api.Live, Gateway: rows[1].ID}
	links := compile.NewLinks(adj, append(slices.Clone(rows), device))
	for _, sc := range []scope{networkScope(), serviceScope("b"), servicesScope("a", "b"), servicesScope("b", "b"), interfaceScope(rows[1].ID), interfaceScope("absent")} {
		var want, got [][2]model.InterfaceID
		for i, x := range rows {
			for j, y := range rows {
				if i == j || x.Host == y.Host || !sc.covers(x, y) || !links.Connects(x, y) {
					continue
				}
				if sc.iface != "" {
					if sc.iface != x.ID {
						continue
					}
				} else if sc.service != "" {
					if x.Service != sc.service || y.Service == sc.service && i > j {
						continue
					}
				} else if j < i {
					continue
				}
				want = append(want, [2]model.InterfaceID{min(x.ID, y.ID), max(x.ID, y.ID)})
			}
		}
		sc.pairs(rows, links, func(x, y *store.Interface) { got = append(got, [2]model.InterfaceID{x.ID, y.ID}) })
		if !slices.Equal(got, want) {
			t.Errorf("scope %+v: pairs %v, want %v", sc, got, want)
		}
	}
}

func TestRelayFreeDenyAndGateway(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		f.network(api.CreateNetwork{Name: "shop"})
		for _, svc := range []string{"web", "db", "gw", "dev"} {
			f.service("shop", svc, false)
		}
		gw := f.gateway("edge", "shop", "gw")
		f.rule("shop", "dev", "db", model.TCP, 5432)
		f.rule("shop", "web", "db", model.TCP, 5432)
		deny, err := f.createRule("shop", api.CreateRule{From: "web", To: "db", Proto: model.AnyProto, Action: api.Deny})
		if err != nil {
			t.Fatal(err)
		}
		f.attach("h1", "shop", "web")
		f.attach("h2", "shop", "db")
		err = f.tryUpdate(func(tx store.Tx) error { return f.p.DeleteRule(tx, f.now, Global(), "shop", deny.ID) })
		if apiCode(err) != api.CodeConflict {
			t.Fatalf("lifting deny: %v", err)
		}
		if _, err := f.device("shop", "dev", gw.ID, time.Hour); apiCode(err) != api.CodeConflict {
			t.Fatalf("device behind gateway: %v", err)
		}
		if len(f.edgePairs("shop")) != 0 || len(f.state("edge").Networks[0].Interfaces[0].Peers) != 0 {
			t.Fatal("failed path changes left a partial graph")
		}
	})
}

func TestLeaseHoldAcrossBatchRetryAndReplica(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		f.network(api.CreateNetwork{Name: "n"})
		f.service("n", "a", false)
		healthy, _ := f.attach("h", "n", "a")
		gone, _ := f.attach("h", "n", "a")
		// Commit a full first batch. The next transaction can be
		// delayed even though its predecessor reached the store.
		f.update(func(tx store.Tx) error {
			for j := range SweepBatch {
				i := store.Interface{ID: model.InterfaceID(fmt.Sprintf("if-ended-%02d", j)), Host: gone.Host, Network: gone.Network, Service: gone.Service, Kind: api.Workload, State: api.Released, Ended: f.now.Add(-time.Minute)}
				if err := tx.PutInterface(i); err != nil {
					return err
				}
			}
			return nil
		})
		f.update(func(tx store.Tx) error {
			res, err := f.p.Sweep(tx, f.now)
			if err == nil && res.Changed != SweepBatch {
				t.Fatalf("first batch: %+v", res)
			}
			return err
		})
		first := f.now.Add(time.Second)
		// The first attempt did not commit. Another replica takes over
		// when the delayed retry returns to the store.
		err := f.tryUpdate(func(tx store.Tx) error {
			if _, err := f.p.Sweep(tx, first); err != nil {
				return err
			}
			return errRollback
		})
		if !errors.Is(err, errRollback) {
			t.Fatal(err)
		}
		other := *f.p
		gap := 2 * f.p.Config.LeaseTTL
		resume := f.now.Add(gap)
		f.update(func(tx store.Tx) error {
			result, err := other.Sweep(tx, resume)
			if err == nil && (result.Gap != gap || result.Changed != 0) {
				t.Fatalf("retry result: %+v", result)
			}
			return err
		})
		f.sweepThrough(resume, resume.Add(gap-time.Second))
		if f.interfaceState(gone.ID) != api.Live {
			t.Fatal("second replica shortened hold")
		}
		f.update(func(tx store.Tx) error {
			_, err := other.Renew(tx, resume.Add(gap-time.Second), healthy.Host, []model.InterfaceID{healthy.ID})
			return err
		})
		f.sweep(resume.Add(gap))
		if f.interfaceState(healthy.ID) != api.Live || f.interfaceState(gone.ID) != api.Revoked {
			t.Fatal("expiry did not distinguish renewed lease")
		}
	})
}

func TestBatchDrainKeepsOtherEdges(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		relay := f.relay("r")
		n := f.network(api.CreateNetwork{Name: "n", Relays: []model.RelayID{relay}, Prefix4: netip.MustParsePrefix("10.42.0.0/16")})
		f.service("n", "web", true)
		f.service("n", "db", true)
		rule := f.rule("n", "web", "db", model.TCP, 5432)
		x, _ := f.attach("left", "n", "web")
		y, _ := f.attach("right", "n", "db")
		a, _ := f.attach("left", "n", "web")
		b, _ := f.attach("right", "n", "db")
		if len(f.edgePairs("n")) != 4 {
			t.Fatal("missing initial edges")
		}
		// Make all four edges dormant before draining two interfaces.
		f.update(func(tx store.Tx) error { return f.p.DeleteRule(tx, f.now, Global(), "n", rule.ID) })
		for _, i := range []store.Interface{x, y} {
			f.update(func(tx store.Tx) error { return f.p.Release(tx, f.now, i.Host, []model.InterfaceID{i.ID}) })
		}
		f.heartbeat()
		at := f.now.Add(f.p.Config.DrainGrace + time.Second)
		ch := f.update(func(tx store.Tx) error {
			result, err := f.p.Sweep(tx, at)
			if err == nil && result.Changed != 2 {
				t.Fatalf("swept %+v", result)
			}
			return err
		})
		if !slices.Contains(ch.Hosts, x.Host) || !slices.Contains(ch.Hosts, y.Host) || !slices.Contains(ch.Relays, relay) || !slices.Contains(ch.Networks, n.ID) {
			t.Fatalf("missing wake: %+v", ch)
		}
		if edges := f.edgePairs("n"); len(edges) != 1 || edges[0] != pairOf(a.ID, b.ID) {
			t.Fatalf("remaining edges: %v", edges)
		}
		f.view(func(tx store.ReadTx) error {
			v4, err := tx.Released4(n.ID, at.Add(time.Second), 10)
			if err != nil {
				return err
			}
			ports, err := tx.ReleasedPorts(relay, netip.MustParseAddr("10.0.0.1"), at.Add(time.Second), 10)
			if err != nil {
				return err
			}
			if len(v4) != 2 || len(ports) != 6 {
				t.Fatalf("released %d addresses and %d ports", len(v4), len(ports))
			}
			return nil
		})
	})
}
