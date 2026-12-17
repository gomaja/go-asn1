// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/cost_test.go; SHA-256 0e0be598a38e8edec3af80f2e0dc6993d7e41dfd45842e8915713249ddff6cf3.
package runtime_test

import (
	"runtime"
	"testing"
	"time"
)

// allocationCost measures a fixed number of calls after warming f once. Tests
// using it must run serially: MemStats counts allocations for the whole process.
// One P also keeps background work from running alongside the measured calls.
func allocationCost(t testing.TB, f func()) (bytes, allocs uint64) {
	const runs = 5

	t.Helper()
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	f()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		f()
	}
	runtime.ReadMemStats(&after)
	// Round up so a small amount of extra work is not hidden by averaging.
	return (after.TotalAlloc - before.TotalAlloc + uint64(runs-1)) / uint64(runs), (after.Mallocs - before.Mallocs + uint64(runs-1)) / uint64(runs)
}

// minimumTime is the fallback for scans whose repeated work does not allocate.
// Five independent batches reduce interference from scheduling and concurrent
// host load. Every measured batch must span at least 50 ms: a calibration
// pause must not let later samples fall below a coarse clock's resolution.
// Prefer allocationCost wherever the regression increases allocated memory.
func minimumTime(t testing.TB, f func()) time.Duration {
	t.Helper()
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	return minimumTimeSamples(f, time.Now)
}

func minimumTimeSamples(f func(), now func() time.Time) time.Duration {
	const maxBatch = 1 << 24
	f()
	calls := 1
	var minimum time.Duration
	for sample := 0; sample < 5; {
		start := now()
		for range calls {
			f()
		}
		elapsed := now().Sub(start)
		if elapsed < 50*time.Millisecond && calls < maxBatch {
			calls *= 2
			continue
		}
		// Batches can grow between samples, so compare per-call durations.
		perCall := elapsed / time.Duration(calls)
		if sample == 0 || perCall < minimum {
			minimum = perCall
		}
		sample++
	}
	return max(time.Nanosecond, minimum)
}
