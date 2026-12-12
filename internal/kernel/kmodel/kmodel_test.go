package kmodel

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/danthegoodman1/wirenet/internal/kernel"
	"github.com/danthegoodman1/wirenet/internal/model"
	"github.com/danthegoodman1/wirenet/internal/prng"
)

func run(t *testing.T, k *Kernel, op kernel.Op) {
	t.Helper()
	if _, err := k.Run(op); err != nil {
		t.Fatalf("%s %s: %v", op.Kind, op.Namespace, err)
	}
}

// device creates a namespace holding a device on port.
func device(t *testing.T, k *Kernel, name string, port uint16) {
	t.Helper()
	priv, err := model.NewPrivateKey(prng.New(uint64(port)))
	if err != nil {
		t.Fatal(err)
	}
	run(t, k, kernel.Op{Kind: kernel.CreateNamespace, Namespace: name})
	run(t, k, kernel.Op{Kind: kernel.CreateDevice, Namespace: name, Device: "wirenet0",
		Create: &kernel.DeviceConfig{PrivateKey: priv, ListenPort: port, Alias: "wirenet:test:" + name}})
}

// TestTheAgentsSocketsHoldANamespaceItsNameNoLongerReaches deletes a
// namespace's name behind the agent and checks that the device keeps its
// port while the workload or the agent's sockets hold it, until the agent
// deletes the namespace or exits.
func TestTheAgentsSocketsHoldANamespaceItsNameNoLongerReaches(t *testing.T) {
	for _, end := range []string{"delete", "exit"} {
		t.Run(end, func(t *testing.T) {
			k := New()
			device(t, k, "a", 7000)
			if !k.Hold("a") {
				t.Fatal("no namespace to hold")
			}
			held, _ := k.Named("a")
			k.Unname("a")
			if _, err := k.Namespace("a", "wirenet:test:"); !errors.Is(err, kernel.ErrNoNamespace) {
				t.Fatalf("observing a deleted name: %v", err)
			}
			k.Unhold(held)
			if _, ok := k.PortOwner(7000); !ok {
				t.Fatal("the device went while the agent's sockets held its namespace")
			}
			switch end {
			case "delete":
				run(t, k, kernel.Op{Kind: kernel.DeleteNamespace, Namespace: "a"})
			case "exit":
				k.AgentExit()
			}
			if _, ok := k.PortOwner(7000); ok {
				t.Fatalf("after the agent's %s, the device still holds its port", end)
			}
		})
	}
}

// TestANameOpenedAgainReleasesTheNamespaceItUsedToReach checks that once the
// agent creates a namespace under a name an operator deleted, the old one
// dies with nothing holding it.
func TestANameOpenedAgainReleasesTheNamespaceItUsedToReach(t *testing.T) {
	k := New()
	device(t, k, "a", 7000)
	k.Unname("a")
	device(t, k, "a", 7001)
	if _, ok := k.PortOwner(7000); ok {
		t.Fatal("the namespace the name used to reach outlived the agent opening the new one")
	}
	if _, ok := k.PortOwner(7001); !ok {
		t.Fatal("the new namespace has no device")
	}
}

func TestCleanupCanResumeAfterSocketDestruction(t *testing.T) {
	k := New()
	device(t, k, "a", 7000)
	addr := netip.MustParseAddr("fd00::1")
	ns := k.named["a"]
	ns.AddFlow(Flow{ID: 1, Remote: addr, Dialed: netip.MustParseAddr("fd00::5")})
	op := kernel.Op{Kind: kernel.Flush, Namespace: "a", Addrs: []netip.Addr{addr}}
	k.BeforeFlowDelete = func() error { return errors.New("interrupted") }
	r, err := k.Run(op)
	if err == nil || r.Sockets != 1 || !ns.Flows[1].Closed || r.Conntrack != 0 {
		t.Fatalf("partial cleanup: %+v %v", r, err)
	}
	k.BeforeFlowDelete = nil
	r, err = k.Run(kernel.Op{Kind: kernel.Sweep, Namespace: "a", Prefixes: []netip.Prefix{netip.MustParsePrefix("fd00::/64")}})
	if err != nil || r.Sockets != 0 || r.Conntrack != 1 || len(ns.Flows) != 0 {
		t.Fatalf("resume: %+v %v", r, err)
	}
}
