// The count of a ladder's durations (design §8 step 131): each echo's time and each send's
// lateness, in buckets that keep 1/32 of a value, and the bins that a step's line gives of them.
package main

import (
	"math"
	"math/bits"
	"sort"
)

const (
	// Each power of two of a histogram's range holds this many buckets, so a bucket is 1/32 of
	// its value wide at most.
	histogramSubBits = 5
	histogramBuckets = 64 << histogramSubBits
	// A step's line counts its echoes in bins that are each this share of a decade wide, from
	// 1 µs: bin b holds the times from 10^(b/20) µs up to 10^((b+1)/20) µs. The first bin holds
	// each shorter time too.
	binsPerDecade = 20
	// The decades that the bins reach, to 100 s. The last bin holds each longer time too.
	binDecades = 8
	binCount   = binsPerDecade * binDecades
)

// The shortest time of each bin, in nanoseconds.
var binFloors = floorsOfBins()

func floorsOfBins() [binCount]int64 {
	var floors [binCount]int64
	for bin := 1; bin < binCount; bin++ {
		floors[bin] = int64(math.Round(nanosecondsPerMicrosecond * math.Pow(10, float64(bin)/binsPerDecade)))
	}
	return floors
}

// The bin of a duration: the last one whose shortest time is the duration or under it, and the
// first one for a duration under each.
func binOf(nanoseconds int64) int {
	return max(sort.Search(binCount, func(bin int) bool { return binFloors[bin] > nanoseconds })-1, 0)
}

// A count of durations in nanoseconds, in buckets that are 1/32 of their value wide at most.
type histogram struct {
	counts [histogramBuckets]uint64
	total  uint64
	max    int64
}

// The bucket of a duration: its own below 2^histogramSubBits, and above that the bucket of
// its leading histogramSubBits+1 bits.
func bucketOf(nanoseconds int64) int {
	if nanoseconds < 1<<histogramSubBits {
		return int(max(nanoseconds, 0))
	}
	shift := bits.Len64(uint64(nanoseconds)) - 1 - histogramSubBits
	return (shift+1)<<histogramSubBits + int(uint64(nanoseconds)>>shift) - 1<<histogramSubBits
}

// The longest duration of a bucket.
func bucketHigh(bucket int) int64 {
	if bucket < 2<<histogramSubBits {
		return int64(bucket)
	}
	shift := bucket>>histogramSubBits - 1
	low := int64(1<<histogramSubBits+bucket&(1<<histogramSubBits-1)) << shift
	return low + 1<<shift - 1
}

func (h *histogram) add(nanoseconds int64) {
	h.counts[bucketOf(nanoseconds)]++
	h.total++
	h.max = max(h.max, nanoseconds)
}

func (h *histogram) merge(other *histogram) {
	for bucket, count := range other.counts {
		h.counts[bucket] += count
	}
	h.total += other.total
	h.max = max(h.max, other.max)
}

// The duration that `share` of the counted ones are at or under, in microseconds: the longest
// of its bucket, and the longest counted one at most. 0 with nothing counted.
func (h *histogram) percentile(share float64) float64 {
	if h.total == 0 {
		return 0
	}
	rank := uint64(share * float64(h.total))
	if float64(rank) < share*float64(h.total) {
		rank++
	}
	seen := uint64(0)
	for bucket, count := range h.counts {
		seen += count
		if seen >= max(rank, 1) {
			return float64(min(bucketHigh(bucket), h.max)) / nanosecondsPerMicrosecond
		}
	}
	return float64(h.max) / nanosecondsPerMicrosecond
}

// The counted durations by bin, from the first bin that holds one to the last. A duration
// counts as the longest of its bucket, so 1/32 of its value past it at most.
type binned struct {
	PerDecade int      `json:"per_decade"`
	First     int      `json:"first"`
	Counts    []uint64 `json:"counts"`
}

func (h *histogram) bins() binned {
	var counts [binCount]uint64
	first, last := binCount, -1
	for bucket, count := range h.counts {
		if count == 0 {
			continue
		}
		bin := binOf(bucketHigh(bucket))
		counts[bin] += count
		first, last = min(first, bin), max(last, bin)
	}
	if last < 0 {
		return binned{PerDecade: binsPerDecade, Counts: []uint64{}}
	}
	return binned{PerDecade: binsPerDecade, First: first, Counts: counts[first : last+1]}
}
