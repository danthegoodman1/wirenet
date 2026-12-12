package cpserver

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"

	"github.com/danthegoodman1/wirenet/internal/api"
	"github.com/danthegoodman1/wirenet/internal/model"
	"github.com/danthegoodman1/wirenet/internal/store"
)

// One synthetic revision per read transaction makes a timeout distinguishable
// from the initial check without racing a real writer.
type pollStore struct {
	store.Store
	reads pollReads
}
type pollReads struct {
	store.ReadTx
	views, hosts, ifaces, relays, edges int
}

func (s *pollStore) View(_ context.Context, fn func(store.ReadTx) error) error {
	s.reads.views++
	return fn(&s.reads)
}
func (r *pollReads) Host(model.HostID) (store.Host, error) {
	r.hosts++
	return store.Host{ID: "h", Revision: 1}, nil
}
func (r *pollReads) HostInterfaces(model.HostID) ([]store.Interface, error) {
	r.ifaces++
	return nil, nil
}
func (r *pollReads) Relay(model.RelayID) (store.Relay, error) {
	r.relays++
	return store.Relay{ID: "r", Revision: uint64(r.views)}, nil
}
func (r *pollReads) RelayEdges(model.RelayID) ([]store.Edge, error) { r.edges++; return nil, nil }

func TestPollSnapshotReads(t *testing.T) {
	st := &pollStore{}
	cfg := testConfig()
	cfg.PollTimeout = time.Millisecond
	s, err := New(cfg, st, zerolog.Nop(), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.hostPoll(httptest.NewRequest("GET", "/", nil), principal{host: "h"}); err != nil {
		t.Fatal(err)
	}
	if st.reads.hosts != 1 || st.reads.ifaces != 1 {
		t.Fatalf("fresh host read twice: %+v", st.reads)
	}
	for _, tc := range []struct {
		path  string
		views int
	}{{"/", 1}, {"/?since=1", 2}} {
		st.reads = pollReads{}
		u, err := s.relayPoll(httptest.NewRequest("GET", tc.path, nil), principal{relay: "r"})
		if err != nil {
			t.Fatal(err)
		}
		if u.(api.RelayState).Generation != uint64(tc.views) || st.reads.relays != tc.views || st.reads.edges != 1 {
			t.Fatalf("%s read %+v, state %+v", tc.path, st.reads, u)
		}
	}
}
