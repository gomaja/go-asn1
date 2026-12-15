// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/tag/tag_test.go; SHA-256 a30ebc0281d636a07c97bec03169899e6b5c5b36a0d83d5ecafac9701c259ca0.
package tag

import (
	"bytes"
	"testing"
)

func TestTagForms(t *testing.T) {
	// X.690 (02/2021) §8.1.2; Erratum 1 (09/2021), corrected Figure 4.
	for _, test := range []struct {
		tag  Tag
		wire []byte
		text string
	}{
		{Tag{ClassUniversal, TagSequence, true}, []byte{0x30}, "[UNIVERSAL 16 CONSTRUCTED]"},
		{Tag{ClassUniversal, 0, false}, []byte{0}, "[UNIVERSAL 0 PRIMITIVE]"},
		{Tag{ClassPrivate, 30, true}, []byte{0xfe}, "[PRIVATE 30 CONSTRUCTED]"},
		{Tag{ClassApplication, 31, false}, []byte{0x5f, 0x1f}, "[APPLICATION 31 PRIMITIVE]"},
		{Tag{ClassContextSpecific, 201, true}, []byte{0xbf, 0x81, 0x49}, "[CONTEXT 201 CONSTRUCTED]"},
		{Tag{ClassPrivate, 127, false}, []byte{0xdf, 0x7f}, "[PRIVATE 127 PRIMITIVE]"},
		{Tag{ClassPrivate, 16384, true}, []byte{0xff, 0x81, 0x80, 0}, "[PRIVATE 16384 CONSTRUCTED]"},
		{Tag{ClassPrivate, 128, false}, []byte{0xdf, 0x81, 0}, "[PRIVATE 128 PRIMITIVE]"},
	} {
		value, err := New(test.tag.Class, test.tag.Number, test.tag.Constructed)
		if err != nil || value != test.tag || value.Valid() != nil {
			t.Fatalf("New(%v) = %v, %v", test.tag, value, err)
		}
		got, err := value.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, test.wire) {
			t.Fatalf("%v: %x, want %x", test.tag, got, test.wire)
		}
		if got := test.tag.String(); got != test.text {
			t.Fatalf("%v: %q", test.tag, got)
		}
		if !test.tag.Equal(test.tag) || test.tag.Equal(Tag{test.tag.Class, test.tag.Number + 1, test.tag.Constructed}) {
			t.Fatal("tag identity differs")
		}
	}
	if got := Class(4).String(); got != "CLASS(4)" {
		t.Fatal(got)
	}
}

func TestInvalidTag(t *testing.T) {
	for _, value := range []Tag{{Class: 4}, {Class: 255, Number: 31}, {Number: -1}, {Number: -5, Constructed: true}} {
		if value.Valid() == nil {
			t.Errorf("Valid accepted %v", value)
		}
		if got, err := New(value.Class, value.Number, value.Constructed); err == nil || got != (Tag{}) {
			t.Errorf("New(%v) = %v, %v", value, got, err)
		}
		if wire, err := value.Encode(); err == nil || wire != nil {
			t.Errorf("Encode(%v) = %x, %v", value, wire, err)
		}
	}
}
