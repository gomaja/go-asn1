// Code generated from LTE RRC runtime source. DO NOT EDIT.

// Runtime source: runtime/uper/strings_fuzz_test.go; SHA-256 771cbc3283498742dee2ae37812678619e62f59a22504c01cad604e786e8a65d.
package uper

import (
	"bytes"
	"testing"
)

// X.691 (02/2021) §§11.9.4, 16.6 and 17.3. Follow a non-octet
// boundary through both extension indicators and the final fragment.
func FuzzExtensibleStrings(f *testing.F) {
	f.Add([]byte{}, uint8(0))
	f.Add([]byte{0xff, 0xff}, uint8(3))
	f.Add([]byte{0xff, 0xff, 0xff}, uint8(7))
	f.Add(bytes.Repeat([]byte{0xa5}, 16384), uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, tail uint8) {
		if len(data) > 65537 {
			t.Skip()
		}
		unused := int(tail & 7)
		if len(data) == 0 {
			unused = 0
		}
		n := len(data)*8 - unused
		original := bytes.Clone(data)
		w := NewBitBuffer()
		if err := EncodeBitStringExt(w, data, n, 1, 16, true, true); err != nil {
			t.Fatal(err)
		}
		if err := EncodeOctetStringExt(w, data, 1, 2, true, true); err != nil {
			t.Fatal(err)
		}
		wire := w.Bytes()
		if !bytes.Equal(data, original) || (wire[0]&0x80 != 0) != (n < 1 || n > 16) {
			t.Fatal("input mutation or incorrect BIT STRING extension bit")
		}
		r := NewBitBufferFromBytes(wire)
		bits, count, err := DecodeBitStringExt(r, 1, 16, true, true)
		if err != nil || count != n || len(bits) != len(data) {
			t.Fatalf("BIT STRING length %d, want %d, err %v", count, n, err)
		}
		octets, err := DecodeOctetStringExt(r, 1, 2, true, true)
		if err != nil || r.BitPos() != w.BitPos() || !bytes.Equal(octets, data) {
			t.Fatalf("OCTET STRING mismatch at %d/%d, err %v", r.BitPos(), w.BitPos(), err)
		}
		if bits == nil || octets == nil {
			t.Fatal("present string decoded as absent")
		}
		if unused != 0 {
			original[len(original)-1] &= 0xff << unused
		}
		clear(wire)
		if !bytes.Equal(bits, original) || !bytes.Equal(octets, data) {
			t.Fatal("unused bits or aliased input")
		}
	})
}

func BenchmarkDecodeStrings(b *testing.B) {
	data := bytes.Repeat([]byte{0x55}, 1024)
	w := NewBitBuffer()
	if err := EncodeBitString(w, data, 8191, 0, 0, false); err != nil {
		b.Fatal(err)
	}
	if err := EncodeOctetString(w, data, 0, 0, false); err != nil {
		b.Fatal(err)
	}
	raw := w.Bytes()
	b.ReportAllocs()
	for b.Loop() {
		r := NewBitBufferFromBytes(raw)
		if _, _, err := DecodeBitString(r, 0, 0, false); err != nil {
			b.Fatal(err)
		}
		if _, err := DecodeOctetString(r, 0, 0, false); err != nil {
			b.Fatal(err)
		}
	}
}
