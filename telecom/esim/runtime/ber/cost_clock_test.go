// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/cost_clock_test.go; SHA-256 ca62537abc88c9a22d31a2e3bfa8607b9fbfcfc33c609f1c9047c3326fdf2c90.
package ber

import (
	"testing"
	"time"
)

func TestMinimumTimeSamplesCoarseClock(t *testing.T) {
	for _, pause := range []time.Duration{0, 64 * time.Millisecond} {
		t.Run(pause.String(), func(t *testing.T) {
			// A coarse clock can make calibration look slow because of one pause,
			// then return the same tick at both ends of a later short batch.
			const operationTime = time.Microsecond
			const tick = 16 * time.Millisecond
			origin := time.Unix(0, 0)
			var elapsed time.Duration
			reads, calls := 0, 0
			operation := func() { calls++; elapsed += operationTime }
			now := func() time.Time {
				reads++
				if reads == 2 {
					elapsed += pause
				}
				return origin.Add(elapsed / tick * tick)
			}
			got := minimumTimeSamples(operation, now)
			if got < operationTime/2 || got > 2*operationTime {
				t.Fatalf("coarse-clock measurement = %s for a %s operation (%d calls)", got, operationTime, calls)
			}
		})
	}
}

func TestMinimumTimeSamplesPermanentlyStalledClock(t *testing.T) {
	origin := time.Unix(0, 0)
	calls := 0
	got := minimumTimeSamples(func() { calls++ }, func() time.Time { return origin })
	if got != time.Nanosecond {
		t.Fatalf("stalled-clock measurement = %s, want 1ns floor", got)
	}
	if calls == 0 {
		t.Fatal("stalled-clock measurement did not invoke operation")
	}
}
