//wirenet:deterministic

// Package slots assigns a service's fixed slots to its backends.
//
// Rendezvous hashing gives each slot to the backend with the highest
// score. If that leaves any backend unrepresented, take one slot for
// each of them from the largest shares. The result depends only on IDs.
package slots

import (
	"cmp"
	"slices"

	"github.com/danthegoodman1/wirenet/internal/model"
)

// Count is every service's slot count, fixed for the service's life.
const Count = 1024

// Assign returns, for each slot, the index into backends of the backend that
// owns it, or nil when there are no backends.
func Assign(backends []model.InterfaceID) []int {
	if len(backends) == 0 {
		return nil
	}
	counts := make([]int, len(backends))
	hashes := make([]uint64, len(backends))
	for i, b := range backends {
		hashes[i] = fnv1a(string(b))
	}
	table := make([]int, Count)
	for slot := range Count {
		best, bestScore := 0, uint64(0)
		for i, h := range hashes {
			score := mix(h ^ (uint64(slot) * 0x9e3779b97f4a7c15))
			if i == 0 || score > bestScore || score == bestScore && backends[i] < backends[best] {
				best, bestScore = i, score
			}
		}
		table[slot] = best
		counts[best]++
	}
	// Existing oversized services keep their original assignment until
	// they shrink. New attaches cannot grow one past Count.
	if len(backends) <= Count {
		cover(backends, hashes, counts, table)
	}
	return table
}

// Each omitted owner needs one move, and until all are covered some
// donor must have at least two slots. Break ties by the incoming owner's
// score, then slot number. Never depend on the order of the input.
func cover(backends []model.InterfaceID, hashes []uint64, counts, table []int) {
	var missing []int
	for i, n := range counts {
		if n == 0 {
			missing = append(missing, i)
		}
	}
	slices.SortFunc(missing, func(i, j int) int { return cmp.Compare(backends[i], backends[j]) })
	for _, i := range missing {
		best, largest, high := 0, 0, uint64(0)
		for slot, owner := range table {
			if counts[owner] < largest {
				continue
			}
			score := mix(hashes[i] ^ (uint64(slot) * 0x9e3779b97f4a7c15))
			if counts[owner] > largest || score > high {
				best, largest, high = slot, counts[owner], score
			}
		}
		counts[table[best]]--
		table[best] = i
		counts[i]++
	}
}

func mix(z uint64) uint64 {
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func fnv1a(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}
