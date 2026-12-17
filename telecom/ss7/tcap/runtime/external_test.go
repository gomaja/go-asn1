// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/external_test.go; SHA-256 ae79c02110f41e229065d78f103cb8468adc8f424e0d71939b8126620aca200d.
package runtime

import (
	"bytes"
	"math/big"
	"reflect"
	"testing"
)

func TestExternalUnchangedBERMatchesFieldsCopyAndDetectsEveryFieldMutation(t *testing.T) {
	oid1, err := ParseObjectIdentifier("1.2.840.113549.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	oid2, err := ParseObjectIdentifier("1.2.840.113549.1.1.2")
	if err != nil {
		t.Fatal(err)
	}
	desc := "descriptor"
	wire := []byte{0x28, 0x05, 0xa0, 0x03, 0x02, 0x01, 0x07}

	makeBase := func() External {
		d := desc
		e := External{
			DirectReference:     oid1,
			IndirectReference:   big.NewInt(42),
			DataValueDescriptor: &d,
			Encoding:            ExternalSingleASN1Type,
			SingleASN1Type:      RawValue{Class: 0, Tag: 2, Constructed: false, Bytes: []byte{0x02, 0x01, 0x07}},
			OctetAligned:        []byte{0xaa, 0xbb},
			Arbitrary:           BitString{Bytes: []byte{0xf0}, BitLength: 4},
		}
		e.RememberBER(wire)
		return e
	}

	// Unmodified returns a fresh copy of wire.
	base := makeBase()
	got := base.UnchangedBER()
	if !bytes.Equal(got, wire) {
		t.Fatalf("UnchangedBER() = %x, want %x", got, wire)
	}
	got[0] ^= 0xff
	if !bytes.Equal(base.UnchangedBER(), wire) {
		t.Fatal("mutating returned slice corrupted remembered BER")
	}

	// Empty non-nil slices vs nil must match fieldsCopy normalization.
	empty := External{
		Encoding:       ExternalOctetAligned,
		SingleASN1Type: RawValue{Bytes: []byte{}},
		OctetAligned:   []byte{},
		Arbitrary:      BitString{Bytes: []byte{}},
	}
	empty.RememberBER(wire)
	if !bytes.Equal(empty.UnchangedBER(), wire) {
		t.Fatal("UnchangedBER() returned nil for unchanged empty non-nil slices")
	}
	if !reflect.DeepEqual(empty.fieldsCopy(), *empty.originalFields) {
		t.Fatal("fieldsCopy reference disagrees with empty slice test")
	}
	empty.OctetAligned = nil
	if !bytes.Equal(empty.UnchangedBER(), wire) {
		t.Fatal("UnchangedBER() disagreed with fieldsCopy on nil vs empty slice")
	}

	// Every typed field mutation must invalidate UnchangedBER.
	mutations := []struct {
		name   string
		mutate func(*External)
	}{
		{"DirectReference", func(e *External) { e.DirectReference = oid2 }},
		{"IndirectReference value", func(e *External) { e.IndirectReference.SetInt64(43) }},
		{"IndirectReference nil", func(e *External) { e.IndirectReference = nil }},
		{"DataValueDescriptor value", func(e *External) { *e.DataValueDescriptor = "other" }},
		{"DataValueDescriptor nil", func(e *External) { e.DataValueDescriptor = nil }},
		{"Encoding", func(e *External) { e.Encoding = ExternalOctetAligned }},
		{"SingleASN1Type.Class", func(e *External) { e.SingleASN1Type.Class = 2 }},
		{"SingleASN1Type.Tag", func(e *External) { e.SingleASN1Type.Tag = 3 }},
		{"SingleASN1Type.Constructed", func(e *External) { e.SingleASN1Type.Constructed = true }},
		{"SingleASN1Type.Bytes", func(e *External) { e.SingleASN1Type.Bytes[2] = 0x08 }},
		{"OctetAligned", func(e *External) { e.OctetAligned[0] = 0x00 }},
		{"Arbitrary.Bytes", func(e *External) { e.Arbitrary.Bytes[0] = 0x80 }},
		{"Arbitrary.BitLength", func(e *External) { e.Arbitrary.BitLength = 5 }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			e := makeBase()
			tc.mutate(&e)
			want := reflect.DeepEqual(e.fieldsCopy(), *e.originalFields)
			gotEqual := e.equalFields(e.originalFields)
			if gotEqual != want {
				t.Fatalf("equalFields = %v, reflect reference = %v", gotEqual, want)
			}
			if e.UnchangedBER() != nil {
				t.Fatalf("UnchangedBER() != nil after mutating %s", tc.name)
			}
		})
	}

	// Zero-value External with no RememberBER returns nil.
	var zero External
	if zero.UnchangedBER() != nil {
		t.Fatal("zero External returned non-nil UnchangedBER")
	}
}

func TestExternalEqualFieldsZeroAlloc(t *testing.T) {
	oid, err := ParseObjectIdentifier("1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	desc := "ok"
	e := External{
		DirectReference:     oid,
		IndirectReference:   big.NewInt(9),
		DataValueDescriptor: &desc,
		Encoding:            ExternalSingleASN1Type,
		SingleASN1Type:      RawValue{Tag: 4, Bytes: []byte{0x04, 0x01, 0x41}},
		OctetAligned:        []byte{1, 2, 3},
		Arbitrary:           BitString{Bytes: []byte{0x80}, BitLength: 1},
	}
	e.RememberBER([]byte{0x28, 0x03, 0x04, 0x01, 0x41})
	allocs := testing.AllocsPerRun(100, func() {
		if !e.equalFields(e.originalFields) {
			t.Fatal("equalFields returned false")
		}
	})
	if allocs != 0 {
		t.Fatalf("equalFields allocated %v times, want 0", allocs)
	}
}
