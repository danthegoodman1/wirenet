//go:build linux

package linux

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/danthegoodman1/wirenet/internal/agent/core"
	"github.com/danthegoodman1/wirenet/internal/api"
	"github.com/danthegoodman1/wirenet/internal/kernel"
	"github.com/danthegoodman1/wirenet/internal/model"
	"github.com/danthegoodman1/wirenet/internal/nft"
	"github.com/danthegoodman1/wirenet/internal/prng"
)

// Drive the production agent through a failed resync, then run its retry
// and revocation on real devices. Both address families must lose access.
func TestRevocationAfterReadFailure(t *testing.T) {
	k := newKernel(t)
	r := prng.New(86)
	a, b := pair(t, k, r)
	targets := []netip.Addr{b.addr, b.a4}
	for _, addr := range targets {
		to := netip.AddrPortFrom(addr, 5432)
		serve(t, b.ns, to, "ok")
		conn, err := dial(t, a.ns, to, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	cfg := core.DefaultConfig("h")
	agent := core.New(cfg, r)
	now := time.Unix(1000, 0)
	read := func() kernel.Namespace {
		ns, err := k.Namespace(a.ns, cfg.AliasPrefix())
		if err != nil {
			t.Fatal(err)
		}
		return ns
	}
	entry := core.JournalEntry{Interface: "if-a", Name: "a", Network: "net-1", Service: "svc-1", Kind: api.Workload, Namespace: a.ns, ListenPort: a.port, PublicKey: a.pub()}
	agent.Start(now, []core.JournalEntry{entry}, kernel.Snapshot{Namespaces: []kernel.Namespace{read()}})
	now = now.Add(cfg.ResyncEvery)
	agent.Tick(now)
	failed := false
	for _, action := range agent.Actions(now) {
		if obs, ok := action.(core.Observe); ok && obs.Namespace == a.ns {
			agent.Observed(now, kernel.Namespace{Name: a.ns}, errors.New("transient read failure"))
			failed = true
		}
	}
	if !failed {
		t.Fatal("missed periodic observation")
	}
	x := api.Interface{ID: entry.Interface, Service: entry.Service, Kind: api.Workload, State: api.Live, PublicKey: a.pub(), ListenPort: a.port, Addr6: a.addr, Addr4: a.a4}
	n := api.NetworkState{Network: entry.Network, Name: "n", Revision: 2, MTU: 1380, Prefix6: netip.MustParsePrefix("fd00::/64"), Prefix4: netip.MustParsePrefix("10.99.0.0/16"), Interfaces: []api.Interface{x}}
	if err := agent.State(now, api.StateUpdate{Host: "h", Generation: 2, Networks: []api.NetworkState{n}, Present: []api.NetworkRef{{Network: n.Network, Revision: 2}}}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(cfg.RetryMin)
	agent.Tick(now)
	reads := 0
	for range 5 {
		for _, action := range agent.Actions(now) {
			switch act := action.(type) {
			case core.Observe:
				agent.Observed(now, read(), nil)
				reads++
			case core.RunBatch:
				if reads != 1 {
					t.Fatalf("write after %d successful observations", reads)
				}
				run(t, k, act.Ops...)
				agent.BatchDone(now, act.Namespace, act.ID, len(act.Ops), nil)
			}
		}
	}
	ns := read()
	if reads != 1 || len(ns.Devices) != 1 || len(ns.Devices[0].Peers) != 0 {
		t.Fatalf("revocation after %d reads: %+v", reads, ns)
	}
	for _, addr := range targets {
		if conn, err := dial(t, a.ns, netip.AddrPortFrom(addr, 5432), time.Second); err == nil {
			conn.Close()
			t.Fatalf("removed peer still reachable at %s", addr)
		}
	}
}

// A connected UDP socket can retain a service tuple too. Leave the sockets
// open while the next sweep consumes the original conntrack evidence.
func TestInterruptedUDPFlush(t *testing.T) {
	k := newKernel(t)
	a, b := pair(t, k, prng.New(94))
	svc6, svc4 := netip.MustParseAddr("fd00::7"), netip.MustParseAddr("10.99.0.7")
	rs := serviceRules(svc6, svc4, []netip.Addr{b.addr}, []netip.Addr{b.a4}, 5432, nil)
	for j := range rs.Rules.Translate {
		rs.Rules.Translate[j].Proto = model.UDP
	}
	run(t, k, kernel.Op{Kind: kernel.ApplyRules, Namespace: a.ns, Rules: &nft.Transaction{Replace: rs}})
	for j, dst := range []netip.Addr{b.addr, b.a4} {
		var listener net.PacketConn
		inNamespace(t, b.ns, func() {
			var err error
			listener, err = net.ListenPacket("udp", netip.AddrPortFrom(dst, 5432).String())
			if err != nil {
				t.Fatal(err)
			}
		})
		defer listener.Close()
		for _, target := range []netip.Addr{dst, []netip.Addr{svc6, svc4}[j]} {
			var client net.Conn
			inNamespace(t, a.ns, func() {
				var err error
				client, err = net.Dial("udp", netip.AddrPortFrom(target, 5432).String())
				if err != nil {
					t.Fatal(err)
				}
			})
			defer client.Close()
			if _, err := client.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			if err := listener.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := listener.ReadFrom(make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
		}
	}
	h, err := k.open(a.ns)
	if err != nil {
		t.Fatal(err)
	}
	diag := h.diag
	h.diag = &sockDiag{fd: -1}
	_, err = k.Run(kernel.Op{Kind: kernel.Flush, Namespace: a.ns, Addrs: []netip.Addr{b.addr, b.a4}})
	h.diag = diag
	if !errors.Is(err, unix.EBADF) {
		t.Fatalf("expected socket failure, got %v", err)
	}
	res, err := k.Run(kernel.Op{Kind: kernel.Sweep, Namespace: a.ns, Addrs: []netip.Addr{a.addr, a.a4}, Prefixes: []netip.Prefix{netip.MustParsePrefix("fd00::/64"), netip.MustParsePrefix("10.99.0.0/16")}})
	if err != nil || res.Sockets != 4 {
		t.Fatalf("retry removed %+v, want all four UDP sockets: %v", res, err)
	}
}
