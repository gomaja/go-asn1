// Code generated from LPPa runtime source. DO NOT EDIT.

// Runtime source: runtime/aper/image_encode_budget_test.go; SHA-256 d84c35e3c68f9f4b3da6886d984ddc85e3c5bd5ff01da93c0d0c11fa56c736a6.
package aper

import (
	"bytes"
	"errors"
	"runtime"
	"testing"
)

func TestImageChoiceEncodingChecksBudgetBeforeContentCopy(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 65540)
	writer := NewBitBuffer()
	if err := EncodeOpenTypeAligned(writer, payload); err != nil {
		t.Fatal(err)
	}
	wire, state := OwnDecodeInputOptions(writer.CompleteBytes())
	parent := NewCompleteDecodeBuffer(wire, state)
	if err := parent.SetDecodeOptionsAligned(state); err != nil {
		t.Fatal(err)
	}
	value, err := DecodeChoiceExtensionAligned(parent, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	budget, err := EncodeBudget()
	if err != nil {
		t.Fatal(err)
	}
	out := NewBudgetBuffer(budget)
	if err := value.EncodeTo(out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.CompleteBytes(), writer.CompleteBytes()) {
		t.Fatal("fragmented image framing changed")
	}
	budget, err = EncodeBudget(WithEncodeLimits(Limits{MaxAllocatedBytes: 1025}))
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err = value.EncodeTo(NewBudgetBuffer(budget))
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrLimit) || after.TotalAlloc-before.TotalAlloc > 16<<10 {
		t.Fatalf("copy preceded reservation: allocated=%d err=%v", after.TotalAlloc-before.TotalAlloc, err)
	}
}
