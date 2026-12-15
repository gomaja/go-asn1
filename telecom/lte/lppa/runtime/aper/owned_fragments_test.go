// Code generated from LPPa runtime source. DO NOT EDIT.

// Runtime source: runtime/aper/owned_fragments_test.go; SHA-256 f06035c7ae3af94f63b8d79b1e21f129d3af0fd2a87e090a9381c51ee030aa79.
package aper

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func TestOwnedFragmentedOpenTypeUsesOriginalSpans(t *testing.T) {
	// X.691 (02/2021) §11.9.3.8: one maximal 64K fragment and a tail.
	payload := make([]byte, 65540)
	for i := range payload {
		payload[i] = byte(i*13 + 7)
	}
	w := NewBitBuffer()
	if err := EncodeOpenTypeAligned(w, payload); err != nil {
		t.Fatal(err)
	}
	original, options := OwnDecodeInput(w.Bytes(), ApplyDecodeOptions(WithLimits(Limits{MaxWork: 64 << 20})))
	b := NewBitBufferFromBytes(original)
	if err := b.SetDecodeOptionsAligned(options); err != nil {
		t.Fatal(err)
	}
	raw, err := DecodeOpaqueOpenTypeAligned(b, UnknownSelector, SourceRule{})
	if err != nil {
		t.Fatal(err)
	}
	child := raw.ChildDecodeBuffer()
	borrowed := false
	for i := range original {
		if len(child.data) > 0 && &child.data[0] == &original[i] {
			borrowed = true
			break
		}
	}
	if !borrowed {
		t.Fatal("fragmented child retained joined temporary storage")
	}
	got, err := child.ReadBytes(len(payload))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("fragmented bytes differ")
	}
	if !bytes.Equal(raw.Bytes(), payload) {
		t.Fatal("opaque contents differ")
	}
}

func TestFragmentedWireSpanReplayAndAlignment(t *testing.T) {
	payload := make([]byte, 65540)
	for i := range payload {
		payload[i] = byte(i)
	}
	w := NewBitBuffer()
	if err := EncodeOpenTypeAligned(w, payload); err != nil {
		t.Fatal(err)
	}
	input, options := OwnDecodeInput(w.Bytes(), ApplyDecodeOptions(WithLimits(Limits{MaxWork: 64 << 20})))
	parent := NewCompleteDecodeBuffer(input, options)
	if err := parent.SetDecodeOptionsAligned(options); err != nil {
		t.Fatal(err)
	}
	raw, err := DecodeOpaqueOpenTypeAligned(parent, UnknownSelector, SourceRule{})
	if err != nil {
		t.Fatal(err)
	}
	child := raw.ChildDecodeBuffer()
	if _, err := child.ReadBits(3); err != nil {
		t.Fatal(err)
	}
	start := child.BitPos()
	if _, err := child.ReadBitsToBytes(len(payload)*8 - 7); err != nil {
		t.Fatal(err)
	}
	span := child.CaptureWireSpan(start)
	if len(span.segments) < 2 {
		t.Fatal("lost fragment source spans")
	}
	out := NewBitBuffer()
	if err := out.WriteBits(0, 3); err != nil {
		t.Fatal(err)
	}
	ok, err := span.ReplayTo(out)
	if !ok || err != nil {
		t.Fatalf("qualified replay %v %v", ok, err)
	}
	want := NewBitBuffer()
	if err := want.WriteBits(0, 3); err != nil {
		t.Fatal(err)
	}
	for bit := 3; bit < len(payload)*8-4; bit++ {
		if err := want.WriteBit(payload[bit/8] >> (7 - bit%8) & 1); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(out.Bytes(), want.Bytes()) {
		t.Fatal("fragmented span replay differs")
	}
	wrong := NewBitBuffer()
	if ok, err := span.ReplayTo(wrong); ok || err != nil || wrong.BitPos() != 0 {
		t.Fatal("wrong-context replay wrote bits")
	}
}

// X.691 (02/2021) §§11.2.1, 11.9.3.8 and 23.8. The second determinant
// is part of the framing, never part of the alternative's complete encoding.
func TestChoiceExtensionChildWireLocation(t *testing.T) {
	for _, owned := range []bool{false, true} {
		for _, detached := range []bool{false, true} {
			for _, size := range []int{1, 16385} {
				t.Run(fmt.Sprintf("owned=%t/detached=%t/size=%d", owned, detached, size), func(t *testing.T) {
					contents := make([]byte, size)
					contents[size-1] = 0xc0
					w := NewBitBuffer()
					if err := EncodeOpenTypeAligned(w, contents); err != nil {
						t.Fatal(err)
					}
					wire := append([]byte{0xaa}, w.CompleteBytes()...)
					parent := NewBitBufferFromBytes(wire)
					if owned {
						data, state := OwnDecodeInputOptions(wire)
						parent = NewCompleteDecodeBuffer(data, state)
						if err := parent.SetDecodeOptionsAligned(state); err != nil {
							t.Fatal(err)
						}
					}
					if _, err := parent.ReadBytes(1); err != nil {
						t.Fatal(err)
					}
					choice, err := DecodeChoiceExtensionAligned(parent, 0, 1)
					if err != nil {
						t.Fatal(err)
					}
					if detached {
						parent = nil
					}
					child := choice.ChildDecodeBuffer(parent)
					if _, err := child.ReadBytes(size - 1); err != nil {
						t.Fatal(err)
					}
					_, err = DecodeConstrainedWholeNumberAligned(child, 0, 2)
					start := uint64(len(wire)-1) * 8
					want := BitSpan{Start: start, End: start + 2}
					var located *DecodeError
					if !errors.Is(err, ErrSyntax) || !errors.As(err, &located) || !located.Location.HasWireLocation || len(located.Location.Spans) != 1 || located.Location.Spans[0] != want {
						t.Fatalf("error=%v location=%+v want=%+v", err, located, want)
					}
				})
			}
		}
	}
}

func TestOwnedFragmentReservations(t *testing.T) {
	payload := bytes.Repeat([]byte{0x20}, 65540)
	w := NewBitBuffer()
	if err := EncodeOpenTypeAligned(w, payload); err != nil {
		t.Fatal(err)
	}
	setup := func() *BitBuffer {
		wire, state := OwnDecodeInputOptions(w.CompleteBytes())
		parent := NewCompleteDecodeBuffer(wire, state)
		if err := parent.SetDecodeOptionsAligned(state); err != nil {
			t.Fatal(err)
		}
		return parent
	}
	parent := setup()
	budget := parent.Budget()
	before := budget.allocated
	raw, err := DecodeOpaqueOpenTypeAligned(parent, UnknownSelector, SourceRule{})
	if err != nil {
		t.Fatal(err)
	}
	if budget.allocated < before+32 {
		t.Fatal("two content spans were not reserved")
	}
	before = budget.allocated
	child := raw.ChildDecodeBuffer()
	required := budget.allocated - before
	if required == 0 {
		t.Fatal("fragmented reader metadata was not reserved")
	}
	if got, err := child.ReadBytes(len(payload)); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("fragmented read: %v", err)
	}
	for _, delta := range []int64{-1, 0, 1} {
		parent := setup()
		raw, err := DecodeOpaqueOpenTypeAligned(parent, UnknownSelector, SourceRule{})
		if err != nil {
			t.Fatal(err)
		}
		budget := parent.Budget()
		budget.operational.MaxAllocatedBytes = uint64(int64(budget.allocated+required) + delta)
		child := raw.ChildDecodeBuffer()
		if _, err := child.ReadBit(); errors.Is(err, ErrLimit) != (delta < 0) || delta >= 0 && err != nil {
			t.Fatalf("metadata delta=%d: %v", delta, err)
		}
		if delta < 0 && (budget.origin.readers != nil || child.fragmented()) {
			t.Fatal("published incomplete fragmented reader")
		}
	}
	for _, operation := range []string{"Bytes", "WriteBit", "WriteBytes"} {
		parent := setup()
		raw, err := DecodeOpaqueOpenTypeAligned(parent, UnknownSelector, SourceRule{})
		if err != nil {
			t.Fatal(err)
		}
		child := raw.ChildDecodeBuffer()
		budget := parent.Budget()
		budget.operational.MaxAllocatedBytes = budget.allocated + uint64(len(payload)) - 1
		switch operation {
		case "Bytes":
			if child.Bytes() != nil {
				t.Fatal("unreserved content copy")
			}
			err = budget.err
		case "WriteBit":
			err = child.WriteBit(1)
		case "WriteBytes":
			err = child.WriteBytes([]byte{0xff})
		}
		if !errors.Is(err, ErrLimit) || child.BitPos() != 0 || !bytes.Equal(raw.Detached().Bytes(), payload) {
			t.Fatalf("%s changed input or missed budget: %v", operation, err)
		}
	}
}

func TestOwnedOpaqueEncodeBytes(t *testing.T) {
	payload := bytes.Repeat([]byte{0x73}, 16385)
	w := NewBitBuffer()
	if err := EncodeOpenTypeAligned(w, payload); err != nil {
		t.Fatal(err)
	}
	wire, state := OwnDecodeInputOptions(w.CompleteBytes())
	parent := NewCompleteDecodeBuffer(wire, state)
	if err := parent.SetDecodeOptionsAligned(state); err != nil {
		t.Fatal(err)
	}
	raw, err := DecodeOpaqueOpenTypeAligned(parent, UnknownSelector, SourceRule{})
	if err != nil {
		t.Fatal(err)
	}
	budget, err := EncodeBudget()
	if err != nil {
		t.Fatal(err)
	}
	got, err := raw.EncodeBytes(budget)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("encoded %d octets, want %d: %v", len(got), len(payload), err)
	}
}
