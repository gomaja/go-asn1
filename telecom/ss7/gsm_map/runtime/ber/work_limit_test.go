// Code generated from MAP runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/work_limit_test.go; SHA-256 985d0c2ab187ceefbd86369f26c5b44184d467caa043d7c9c6deeac0cc3c806d.
package ber

import (
	"bytes"
	"errors"
	"testing"
)

func nestedOctets(tb interface {
	Helper()
	Fatalf(string, ...any)
}, depth int, leaf []byte) []byte {
	tb.Helper()
	wire, err := EncodeOctetString(leaf)
	if err != nil {
		tb.Fatalf("encode nested octets: %v", err)
	}
	for range depth {
		wire = append(append([]byte{0x24, 0x80}, wire...), 0, 0)
	}
	return wire
}

func TestConstructedBERWorkLimits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wire  []byte
		limit DecodeLimits
	}{
		{"depth", nestedOctets(t, 65, []byte{1}), DecodeLimits{MaxDepth: 64}},
		{"elements", append(append([]byte{0x24, 0x80}, bytes.Repeat([]byte{0x04, 0x00}, 100001)...), 0, 0), DecodeLimits{MaxElements: 100000}},
		{"total work", nestedOctets(t, 60, bytes.Repeat([]byte{0x5a}, 300000)), DecodeLimits{MaxWork: 300000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := DecodeOctetString(tc.wire, WithDecodeLimits(tc.limit)); !errors.Is(err, ErrResourceLimit) {
				t.Fatalf("DecodeOctetString error = %v, want bounded failure", err)
			}
		})
	}
}

func TestBERDecodeLimitsCanBeRaised(t *testing.T) {
	wire := nestedOctets(t, 65, []byte{'A'}) // 263 bytes, X.690 §§8.1.3, 8.7.
	if len(wire) != 263 {
		t.Fatalf("wire size = %d", len(wire))
	}
	for _, limits := range []DecodeLimits{{}, {MaxDepth: 65}} {
		value, n, err := DecodeOctetString(wire, WithDecodeLimits(limits))
		if err != nil || n != len(wire) || !bytes.Equal(value, []byte{'A'}) {
			t.Fatalf("limits=%+v: value=%x n=%d error=%v", limits, value, n, err)
		}
	}
	if _, _, err := DecodeOctetString(wire, WithDecodeLimits(DecodeLimits{MaxDepth: 64})); !errors.Is(err, ErrResourceLimit) || !bytes.Contains([]byte(err.Error()), []byte("depth")) {
		t.Fatalf("explicit depth 64 error = %v", err)
	}
	if _, _, _, err := DecodeTLV(wire, WithDecodeLimits(DecodeLimits{MaxDepth: 65})); err != nil {
		t.Fatalf("DecodeTLV raised depth: %v", err)
	}
}

func TestDERDepthLimit(t *testing.T) {
	wire := EncodeNull()
	for range 129 {
		wire = mustEncode(t)(EncodeSequence(wire))
	}
	if err := ValidateDERElement(wire); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("ValidateDERElement depth error = %v", err)
	}
}

func TestValidateBERElementLimits(t *testing.T) {
	tooMany := mustEncode(t)(EncodeSequence(bytes.Repeat(EncodeNull(), 4)))
	if err := ValidateBERElement(tooMany, WithDecodeLimits(DecodeLimits{MaxElements: 4})); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("element limit error = %v", err)
	}
	if err := ValidateBERElement(tooMany, WithDecodeLimits(DecodeLimits{MaxElements: 5})); err != nil {
		t.Fatalf("raised element limit: %v", err)
	}
	if err := ValidateBERElement(tooMany, WithDecodeLimits(DecodeLimits{MaxWork: len(tooMany) - 1})); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("work limit error = %v", err)
	}
	for _, invalid := range [][]byte{{}, {0, 0}, {0x30, 0x80, 0x05, 0x00}, {0x30, 0x02, 0x05, 0x00, 0x05, 0x00}} {
		if err := ValidateBERElement(invalid); err == nil {
			t.Fatalf("accepted malformed BER %x", invalid)
		}
	}
}

func FuzzValidateBERElement(f *testing.F) {
	for _, wire := range [][]byte{
		EncodeNull(), nestedOctets(f, 65, []byte{'A'}), {0x30, 0x80, 0x05, 0x00, 0, 0},
		{}, {0, 0}, {0x30, 0x80, 0x05, 0x00},
		{0x04, 0x84, 0x7f, 0xff, 0xff, 0xff},
		{0x30, 0x80, 0x04, 0x84, 0x7f, 0xff, 0xff, 0xff, 0, 0},
	} {
		f.Add(wire)
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		if err := ValidateBERElement(wire); err != nil {
			return
		}
		_, n, _, err := DecodeTLV(wire)
		if err != nil || n != len(wire) {
			t.Fatalf("validated BER rejected by DecodeTLV: %x n=%d err=%v", wire, n, err)
		}
	})
}

func BenchmarkConstructedBEROctetString(b *testing.B) {
	wire := nestedOctets(b, 32, bytes.Repeat([]byte{0x5a}, 4096))
	b.SetBytes(int64(len(wire)))
	for range b.N {
		if _, _, err := DecodeOctetString(wire); err != nil {
			b.Fatal(err)
		}
	}
}

// X.690 (02/2021) §§8.1.3.6, 8.1.5. The outer identifier, length
// and EOC belong to the value. A following sibling does not.
func TestIndefinitePrefixLimits(t *testing.T) {
	wire := []byte{0xbf, 0x1f, 0x80, 0x30, 0x80, 0, 0, 0, 0, 5, 0}
	const end = 9
	exact := DecodeLimits{MaxWork: end, MaxDepth: 2, MaxElements: 2}
	if _, n, v, err := DecodeTLV(wire, WithDecodeLimits(exact)); err != nil || n != end || len(v) != 4 || cap(v) != len(v) {
		t.Fatalf("prefix n=%d value=%x cap=%d err=%v", n, v, cap(v), err)
	}
	for _, limits := range []DecodeLimits{{MaxWork: end - 1}, {MaxWork: 2}, {MaxDepth: 1}, {MaxElements: 1}} {
		if _, _, _, err := DecodeTLV(wire, WithDecodeLimits(limits)); !errors.Is(err, ErrResourceLimit) {
			t.Errorf("limits %+v: %v", limits, err)
		}
	}
}

func TestDEREmptyConstructedDepth(t *testing.T) {
	wire := []byte{0x30, 0}
	for range DefaultDecodeLimits().MaxDepth - 1 {
		wire = mustEncode(t)(EncodeSequence(wire))
	}
	if err := ValidateDERElement(wire); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDERElement(mustEncode(t)(EncodeSequence(wire))); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("extra empty SEQUENCE: %v", err)
	}
}

// X.690 (02/2021) §§8.1.3.6, 8.1.5, 8.6.2 and 11.2.1.
// Zero octets in a primitive child cannot terminate the enclosing value.
func FuzzIndefiniteBitString(f *testing.F) {
	f.Add([]byte{}, uint8(0))
	f.Add([]byte{0, 0, 0xff}, uint8(5))
	f.Add(bytes.Repeat([]byte{0}, 127), uint8(7))
	f.Fuzz(func(t *testing.T, data []byte, tail uint8) {
		if len(data) > 65536 {
			t.Skip()
		}
		unused := int(tail & 7)
		if len(data) == 0 {
			unused = 0
		}
		want := bytes.Clone(data)
		if unused != 0 {
			want[len(want)-1] &= 0xff << unused
		}
		child, err := EncodeBitString(data, unused)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateDEREncodedElement(child); err != nil {
			t.Fatal(err)
		}
		wire := append([]byte{0x23, 0x80}, child...)
		wire = append(wire, 0, 0, 5, 0)
		end := len(wire) - 2
		if _, _, _, err := DecodeTLV(wire, WithDecodeLimits(DecodeLimits{MaxWork: end - 1})); !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("short work budget: %v", err)
		}
		got, u, n, err := DecodeBitString(wire)
		if err != nil || n != end || u != unused || !bytes.Equal(got, want) {
			t.Fatalf("consumed %d/%d unused %d/%d err %v", n, end, u, unused, err)
		}
		if _, _, _, err := DecodeTLV(wire[:end-1]); !errors.Is(err, ErrTruncated) {
			t.Fatalf("truncated EOC: %v", err)
		}
	})
}

// A budget equal to the input cannot turn a missing EOC into a limit error.
func TestTruncatedIndefiniteIsNotALimit(t *testing.T) {
	wire := []byte{0x30, 0x80, 0x04, 0x01, 0xaa}
	if _, _, _, err := DecodeEncodedTLV(wire); !errors.Is(err, ErrTruncated) {
		t.Errorf("DecodeEncodedTLV: %v", err)
	}
	if _, _, _, err := DecodeTLV(wire, WithDecodeLimits(DecodeLimits{MaxWork: len(wire)})); !errors.Is(err, ErrTruncated) {
		t.Errorf("DecodeTLV: %v", err)
	}
}
