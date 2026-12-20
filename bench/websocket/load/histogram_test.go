package main

import "testing"

func TestBucketsHoldEachDuration(t *testing.T) {
	for _, value := range []int64{0, 1, 31, 32, 33, 63, 64, 65, 100, 1000, 4095, 4096, 123456, 1<<40 + 12345} {
		bucket := bucketOf(value)
		high := bucketHigh(bucket)
		if high < value || high-value > value/(1<<histogramSubBits) {
			t.Fatalf("%d ns is in bucket %d, whose longest is %d", value, bucket, high)
		}
		if next := bucketOf(high + 1); next != bucket+1 {
			t.Fatalf("%d ns, one past bucket %d, is in bucket %d", high+1, bucket, next)
		}
		if bucket > 0 && bucketHigh(bucket-1) >= value {
			t.Fatalf("%d ns is in bucket %d, and bucket %d reaches %d", value, bucket, bucket-1, bucketHigh(bucket-1))
		}
	}
	if bucketOf(-5) != 0 {
		t.Fatal("a negative duration is not in the first bucket")
	}
}

func TestPercentileOfCountedDurations(t *testing.T) {
	var empty, one, thousand, other histogram
	if empty.percentile(0.99) != 0 {
		t.Fatal("an empty histogram has a percentile")
	}
	one.add(123_456)
	if one.percentile(0.5) != 123.456 || one.percentile(0.999) != 123.456 {
		t.Fatalf("one duration of 123.456 µs reads %v and %v", one.percentile(0.5), one.percentile(0.999))
	}
	// 1 µs to 1,000 µs: p50 is 500 µs, p99 990 µs and p99.9 999 µs, each inside its bucket.
	for value := int64(1); value <= 500; value++ {
		thousand.add(value * 1000)
		other.add((value + 500) * 1000)
	}
	thousand.merge(&other)
	for share, want := range map[float64]float64{0.5: 500, 0.99: 990, 0.999: 999, 1: 1000} {
		got := thousand.percentile(share)
		if got < want || got > want*(1+1.0/(1<<histogramSubBits)) {
			t.Fatalf("the percentile %v of 1 to 1,000 µs is %v µs, not %v", share, got, want)
		}
	}
	if thousand.total != 1000 || thousand.max != 1_000_000 {
		t.Fatalf("the merged histogram counts %d durations, the longest %d ns", thousand.total, thousand.max)
	}
}

func TestPercentileRankRoundsUp(t *testing.T) {
	// Half of three durations is one and a half: the second one is the p50.
	var three histogram
	for _, value := range []int64{1000, 2000, 3000} {
		three.add(value)
	}
	if got := three.percentile(0.5); got < 2 || got > 2*(1+1.0/(1<<histogramSubBits)) {
		t.Fatalf("the p50 of 1, 2 and 3 µs is %v µs", got)
	}
}

func TestBinsRiseFromOneMicrosecond(t *testing.T) {
	for bin := 1; bin < binCount; bin++ {
		if binFloors[bin] <= binFloors[bin-1] {
			t.Fatalf("bin %d starts at %d ns, and bin %d at %d", bin, binFloors[bin], bin-1, binFloors[bin-1])
		}
	}
	// 1.122 µs is a twentieth of a decade past 1 µs, 10 µs is a decade past it, and 1 s is six.
	cases := map[int64]int{-5: 0, 0: 0, 999: 0, 1000: 0, 1121: 0, 1122: 1, 9999: 19, 10_000: 20, 1_000_000_000: 120, 1 << 62: binCount - 1}
	for value, want := range cases {
		if got := binOf(value); got != want {
			t.Fatalf("%d ns is in bin %d, not %d", value, got, want)
		}
	}
}

func TestBinsCountEachDuration(t *testing.T) {
	var empty, some histogram
	if none := empty.bins(); none.PerDecade != binsPerDecade || none.First != 0 || none.Counts == nil || len(none.Counts) != 0 {
		t.Fatalf("an empty histogram's bins: %+v", none)
	}
	// 2 µs is in bin 6, 150 µs in bin 43, and 6 s in bin 135.
	for value, count := range map[int64]int{2000: 3, 150_000: 50, 6_000_000_000: 1} {
		for range count {
			some.add(value)
		}
	}
	got := some.bins()
	if got.PerDecade != binsPerDecade || got.First != 6 || len(got.Counts) != 130 {
		t.Fatalf("the bins start at %d and hold %d counts", got.First, len(got.Counts))
	}
	for index, count := range got.Counts {
		want := map[int]uint64{0: 3, 37: 50, 129: 1}[index]
		if count != want {
			t.Fatalf("bin %d counts %d durations, not %d", got.First+index, count, want)
		}
	}
	// Each duration counts in the bin of its own time. 1,121 ns and 1,122 ns share a bucket,
	// which reaches 1,151 ns: the first is in bin 0 and the second in bin 1.
	var edge, other histogram
	edge.add(1121)
	edge.add(1122)
	if got := edge.bins(); got.First != 0 || len(got.Counts) != 2 || got.Counts[0] != 1 || got.Counts[1] != 1 {
		t.Fatalf("1,121 ns and 1,122 ns count in %+v", got)
	}
	// A merge adds the bins of both.
	other.add(1122)
	other.add(20_000)
	edge.merge(&other)
	if got := edge.bins(); got.First != 0 || len(got.Counts) != 27 || got.Counts[0] != 1 || got.Counts[1] != 2 || got.Counts[26] != 1 {
		t.Fatalf("the merged durations count in %+v", got)
	}
}

func TestEachDurationCountsInItsOwnBin(t *testing.T) {
	// Each duration to 300 µs, and then each bin's floor with the nanosecond on either side.
	check := func(value int64) {
		if got, want := binIn(bucketOf(value), value), binOf(value); got != want {
			t.Fatalf("%d ns, of bucket %d, counts in bin %d, not %d", value, bucketOf(value), got, want)
		}
	}
	for value := int64(-1); value <= 300_000; value++ {
		check(value)
	}
	for bin := 1; bin < binCount; bin++ {
		for _, value := range []int64{binFloors[bin] - 1, binFloors[bin], binFloors[bin] + 1} {
			check(value)
		}
	}
	check(1<<63 - 1)
	// A bucket lies across one bin's floor at most.
	for bucket := 1; bucket <= bucketOf(1<<63-1); bucket++ {
		low, high := bucketHigh(bucket-1)+1, bucketHigh(bucket)
		if binOf(high)-binOf(low) > 1 {
			t.Fatalf("bucket %d runs from bin %d to bin %d", bucket, binOf(low), binOf(high))
		}
	}
}
