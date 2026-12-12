package slots

import (
	"fmt"
	"math"
	"slices"
	"testing"

	"github.com/danthegoodman1/wirenet/internal/model"
)

func ids(n int) []model.InterfaceID {
	out := make([]model.InterfaceID, n)
	for i := range out {
		out[i] = model.InterfaceID(fmt.Sprintf("if-%04d", i))
	}
	return out
}

func owners(backends []model.InterfaceID) []model.InterfaceID {
	out := make([]model.InterfaceID, Count)
	for slot, i := range Assign(backends) {
		out[slot] = backends[i]
	}
	return out
}

func TestEverySlotHasAnOwner(t *testing.T) {
	if Assign(nil) != nil {
		t.Fatal("no backends assigned slots")
	}
	for n := 1; n <= 9; n++ {
		table := Assign(ids(n))
		if len(table) != Count {
			t.Fatalf("%d backends: %d slots", n, len(table))
		}
		for slot, i := range table {
			if i < 0 || i >= n {
				t.Fatalf("%d backends: slot %d owned by %d", n, slot, i)
			}
		}
	}
}

// TestShareIsNearlyEven checks that shares spread no wider than a binomial
// would: within four standard deviations of an even split.
func TestShareIsNearlyEven(t *testing.T) {
	for _, n := range []int{2, 5, 10, 20} {
		count := make([]int, n)
		for _, i := range Assign(ids(n)) {
			count[i]++
		}
		fair := float64(Count) / float64(n)
		sigma := math.Sqrt(fair * (1 - 1/float64(n)))
		for i, c := range count {
			if math.Abs(float64(c)-fair) > 4*sigma {
				t.Errorf("%d backends: backend %d owns %d slots, fair is %.0f", n, i, c, fair)
			}
		}
	}
}

func TestRemovingABackendMovesOnlyItsSlots(t *testing.T) {
	all := ids(6)
	before := owners(all)
	gone := all[2]
	after := owners(slices.Delete(slices.Clone(all), 2, 3))
	for slot := range Count {
		if before[slot] != gone && after[slot] != before[slot] {
			t.Fatalf("slot %d moved from %s to %s", slot, before[slot], after[slot])
		}
	}
}

func TestAddingABackendMovesSlotsOnlyToIt(t *testing.T) {
	all := ids(6)
	before := owners(all[:5])
	after := owners(all)
	moved := 0
	for slot := range Count {
		if after[slot] != before[slot] {
			moved++
			if after[slot] != all[5] {
				t.Fatalf("slot %d moved to %s, not to the new backend", slot, after[slot])
			}
		}
	}
	if moved == 0 {
		t.Fatal("the new backend took no slots")
	}
}

func TestOrderOfBackendsDoesNotMatter(t *testing.T) {
	all := ids(4)
	rev := slices.Clone(all)
	slices.Reverse(rev)
	if !slices.Equal(owners(all), owners(rev)) {
		t.Fatal("reordering backends changed the table")
	}
}

// rawOwners computes rendezvous directly, before any coverage repairs.
func rawOwners(all []model.InterfaceID) ([]model.InterfaceID, int) {
	out := make([]model.InterfaceID, Count)
	won := make(map[model.InterfaceID]bool)
	for slot := range out {
		var high uint64
		for _, id := range all {
			score := mix(fnv1a(string(id)) ^ (uint64(slot) * 0x9e3779b97f4a7c15))
			if out[slot] == "" || score > high || score == high && id < out[slot] {
				out[slot], high = id, score
			}
		}
		won[out[slot]] = true
	}
	return out, len(all) - len(won)
}

func moves(a, b []model.InterfaceID) int {
	n := 0
	for i := range a {
		if a[i] != b[i] {
			n++
		}
	}
	return n
}

func TestCoverageAndMovement(t *testing.T) {
	for _, n := range []int{2, 6, 200, 512, Count - 1, Count, Count + 1} {
		all := ids(n)
		got := owners(all)
		raw, missing := rawOwners(all)
		if n > Count {
			if !slices.Equal(raw, got) {
				t.Fatal("oversized legacy assignment changed")
			}
			continue
		}
		if moved := moves(raw, got); moved != missing {
			t.Fatalf("%d backends: %d repairs, want %d", n, moved, missing)
		}
		shares := map[model.InterfaceID]int{}
		for _, id := range got {
			shares[id]++
		}
		if len(shares) != n {
			t.Fatalf("%d owners, want %d", len(shares), n)
		}
		// A floor/ceiling split must supply every deficit and take
		// every surplus. Either sum bounds the moves from below.
		rawCount := map[model.InterfaceID]int{}
		for _, id := range raw {
			rawCount[id]++
		}
		low, high := 0, 0
		for _, id := range all {
			low += max(0, Count/n-rawCount[id])
			high += max(0, rawCount[id]-(Count+n-1)/n)
		}
		smaller := slices.Delete(slices.Clone(all), n/2, n/2+1)
		rawSmall, omitted := rawOwners(smaller)
		changed := moves(got, owners(smaller))
		bound := moves(raw, rawSmall) + missing + omitted
		if changed > bound {
			t.Fatalf("%d backends: %d changes exceed %d", n, changed, bound)
		}
		slices.Reverse(all)
		if !slices.Equal(got, owners(all)) {
			t.Fatalf("order changed %d-backend table", n)
		}
		t.Logf("%d backends: %d repairs, at least %d for equal shares, %d changes on removal, bound %d", n, missing, max(low, high), changed, bound)
	}
}
