package sim

import (
	"net/netip"
	"testing"

	"github.com/danthegoodman1/wirenet/internal/nft"
)

func TestInstalledSlotCoverage(t *testing.T) {
	v4 := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	v6 := []netip.Addr{netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")}
	a, b := nft.Map{Slots: make([]netip.Addr, nft.Slots)}, nft.Map{Slots: make([]netip.Addr, nft.Slots)}
	for i := range a.Slots {
		a.Slots[i], b.Slots[i] = v4[i%2], v6[i%2]
	}
	if err := checkOwners(b, v6, a, v4); err != nil {
		t.Fatal(err)
	}
	b.Slots[0] = v6[1]
	if err := checkOwners(b, v6, a, v4); err == nil {
		t.Fatal("accepted inconsistent families")
	}
	for i := range b.Slots {
		b.Slots[i] = v6[0]
	}
	if err := checkOwners(b, v6, nft.Map{}, nil); err == nil {
		t.Fatal("accepted a missing backend")
	}
	if err := checkOwners(b, v6[:1], nft.Map{}, nil); err != nil {
		t.Fatalf("partially ready set: %v", err)
	}
}
