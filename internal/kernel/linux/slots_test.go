//go:build linux

package linux

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/google/nftables"
	"github.com/vishvananda/netns"

	"github.com/danthegoodman1/wirenet/internal/model"
	"github.com/danthegoodman1/wirenet/internal/nft"
	"github.com/danthegoodman1/wirenet/internal/slots"
)

// BenchmarkSlotRewrite alternates adding and removing one backend. Time
// only the dual-stack atomic transaction, with a private namespace and a
// persistent socket. Never touch the calling namespace's ruleset.
func BenchmarkSlotRewrite(b *testing.B) {
	if os.Geteuid() != 0 {
		b.Skip("needs root")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		b.Fatal(err)
	}
	defer orig.Close()
	ns, err := netns.New()
	if err != nil {
		b.Fatal(err)
	}
	defer ns.Close()
	if err := netns.Set(orig); err != nil {
		b.Fatal(err)
	}
	c, err := nftables.New(nftables.WithNetNSFd(int(ns)), nftables.AsLasting())
	if err != nil {
		b.Fatal(err)
	}
	defer c.CloseLasting()
	for _, n := range []int{2, 200, 512, slots.Count} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			a, z := slotRules(n), slotRules(n-1)
			if err := applyTransaction(c, nft.Diff(nil, a)); err != nil {
				b.Fatal(err)
			}
			diff := [2]nft.Transaction{nft.Diff(a, z), nft.Diff(z, a)}
			if len(diff[0].Slots) == 0 || len(diff[0].Slots) != len(diff[1].Slots) {
				b.Fatal("invalid slot churn")
			}
			i := 0
			for b.Loop() {
				if err := applyTransaction(c, diff[i%2]); err != nil {
					b.Fatal(err)
				}
				i++
			}
			b.ReportMetric(float64(len(diff[0].Slots)/2), "changes/family")
		})
	}
}

func slotRules(n int) *nft.Ruleset {
	ids := make([]model.InterfaceID, n)
	for i := range ids {
		ids[i] = model.InterfaceID(fmt.Sprintf("if-%04d", i))
	}
	table := slots.Assign(ids)
	rs := &nft.Ruleset{}
	for _, f := range []nft.Family{nft.IPv4, nft.IPv6} {
		m := nft.Map{Name: nft.MapName("svc-test", f), Family: f, Slots: make([]netip.Addr, nft.Slots)}
		for slot, i := range table {
			a := [4]byte{10, 0, byte(i >> 8), byte(i)}
			m.Slots[slot] = netip.AddrFrom4(a)
			if f == nft.IPv6 {
				m.Slots[slot] = netip.AddrFrom16([16]byte{0xfd, 14: a[2], 15: a[3]})
			}
		}
		rs.Maps = append(rs.Maps, m)
	}
	return rs
}
