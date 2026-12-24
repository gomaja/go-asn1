// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/constraints_test.go; SHA-256 4848cf3cdf6ac496f56f77f47fb5298570f8d840bba47f01e29a9ce9b19485d6.
package ber

import (
	"errors"
	"math/big"
	"sync"
	"testing"
)

func TestConstraintTolerancePolicy(t *testing.T) {
	var strict *ValidationError
	if err := CheckDecodedLength(nil, "field", "SIZE (1..3)", 4); !errors.As(err, &strict) {
		t.Fatalf("strict decode error = %v", err)
	}
	if strict.Path != "field" || strict.ObservedLength == nil || *strict.ObservedLength != 4 {
		t.Fatalf("strict decode violation = %+v", strict)
	}
	if err := CheckEncodedValue(nil, "field", "(1 | 3)", "2"); !errors.As(err, &strict) {
		t.Fatalf("strict encode error = %v", err)
	}
	var log ViolationLog
	option := WithTolerance(&log)
	child := ChildDecodeOptions([]DecodeOption{option}, "parent")
	if err := CheckDecodedValue(child, "field", "(1 | 3)", "2"); err != nil {
		t.Fatal(err)
	}
	reports := log.Snapshot()
	if len(reports) != 1 || reports[0].Path != "parent.field" || reports[0].ObservedValue != "2" {
		t.Fatalf("tolerant reports = %+v", reports)
	}
	encodeChild := ChildEncodeOptions([]EncodeOption{option}, "parent")
	if err := CheckEncodedValue(encodeChild, "field", "(1 | 3)", "2"); err != nil {
		t.Fatal(err)
	}
	if err := CheckEncodedLength(encodeChild, "octets", "SIZE (1..3)", 4); err != nil {
		t.Fatal(err)
	}
	reports = log.Snapshot()
	if len(reports) != 3 || reports[0].Path != "parent.field" || reports[0].Constraint != "(1 | 3)" || reports[0].ObservedValue != "2" ||
		reports[1].Path != "parent.field" || reports[1].ObservedValue != "2" ||
		reports[2].Path != "parent.octets" || reports[2].ObservedLength == nil || *reports[2].ObservedLength != 4 {
		t.Fatalf("tolerant encode reports = %+v", reports)
	}
	if err := CheckEncodedValue(ChildEncodeOptions(nil, "parent"), "field", "(1 | 3)", "2"); !errors.As(err, &strict) || strict.Path != "parent.field" {
		t.Fatalf("strict encode prefix = %v", err)
	}
	if err := CheckDecodedValue([]DecodeOption{WithTolerance(nil)}, "field", "(1 | 3)", "2"); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("nil report destination error = %v", err)
	}
	reports[0].Path = "altered"
	if log.Snapshot()[0].Path != "parent.field" {
		t.Fatal("snapshot exposes mutable log storage")
	}
	if err := ValidateEncodeOptions(option, option); err == nil {
		t.Fatal("accepted duplicate tolerance option")
	}
}

func TestConstraintToleranceSharedLog(t *testing.T) {
	var log ViolationLog
	option := WithTolerance(&log)
	const workers, reportsPerWorker = 32, 1000
	var group sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for i := 0; i < reportsPerWorker; i++ {
				options, finish := StageDecodeReports([]DecodeOption{option})
				if err := CheckDecodedLength(options, "field", "SIZE (1)", 2); err != nil {
					t.Errorf("tolerant decode: %v", err)
					return
				}
				finish(true)
			}
		}()
	}
	group.Wait()
	if got := len(log.Snapshot()); got != workers*reportsPerWorker {
		t.Fatalf("reports = %d, want %d", got, workers*reportsPerWorker)
	}
}

func TestViolationLogSnapshotOwnsObservedLengths(t *testing.T) {
	var log ViolationLog
	if err := CheckDecodedLength([]DecodeOption{WithTolerance(&log)}, "field", "SIZE (1)", 2); err != nil {
		t.Fatal(err)
	}
	snapshot := log.Snapshot()
	if len(snapshot) != 1 || snapshot[0].ObservedLength == nil {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	*snapshot[0].ObservedLength = 99
	if got := *log.Snapshot()[0].ObservedLength; got != 2 {
		t.Fatalf("snapshot changed log length to %d", got)
	}
	*log.records[0].ObservedLength = 3
	if got := *snapshot[0].ObservedLength; got != 99 {
		t.Fatalf("log changed snapshot length to %d", got)
	}
}

func TestViolationLogSnapshotConcurrentMutation(t *testing.T) {
	var log ViolationLog
	if err := CheckDecodedLength([]DecodeOption{WithTolerance(&log)}, "field", "SIZE (1)", 2); err != nil {
		t.Fatal(err)
	}
	snapshot := log.Snapshot()
	var group sync.WaitGroup
	group.Add(2)
	go func() {
		defer group.Done()
		for i := 0; i < 1000; i++ {
			*snapshot[0].ObservedLength = i
		}
	}()
	go func() {
		defer group.Done()
		for i := 0; i < 1000; i++ {
			_ = log.Snapshot()[0].ObservedLength
		}
	}()
	group.Wait()
}

func TestIntegerObservationsStayBounded(t *testing.T) {
	if got := ObserveInteger(big.NewInt(-23)); got != "-23" {
		t.Fatal(got)
	}
	value := new(big.Int).Lsh(big.NewInt(1), 65535)
	got := ObserveInteger(value)
	if len(got) > 128 || got == ObserveInteger(new(big.Int).Neg(value)) || got == ObserveInteger(new(big.Int).Add(value, big.NewInt(1))) {
		t.Fatalf("unexpected integer observation %q", got)
	}
}
