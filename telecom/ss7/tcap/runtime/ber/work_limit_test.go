// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/ber/work_limit_test.go; SHA-256 260544dc8fcd9b749cda594b59995b5b51819138c5e6f22fa565c482e45013f4.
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
