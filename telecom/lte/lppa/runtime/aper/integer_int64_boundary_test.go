// Code generated from LPPa runtime source. DO NOT EDIT.

// Runtime source: runtime/aper/integer_int64_boundary_test.go; SHA-256 94d75f1e8e22ec27cc0b5659b6264f0fb39180ee74bb00d80b3c69bb804ca181.
package aper

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"testing"
)

// X.691 (02/2021) §11.8: an unconstrained INTEGER may exceed int64.
func TestUnconstrainedInt64Boundary(t *testing.T) {
	for _, aligned := range []bool{true} {
		for _, tc := range []struct {
			name  string
			value *big.Int
			fits  bool
		}{
			{"minimum", big.NewInt(math.MinInt64), true},
			{"maximum", big.NewInt(math.MaxInt64), true},
			{"positive overflow", new(big.Int).Lsh(big.NewInt(1), 63), false},
			{"negative overflow", new(big.Int).Sub(big.NewInt(math.MinInt64), big.NewInt(1)), false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wire := NewBitBuffer()
				var err error
				if aligned {
					err = encodeIntegerBigForTest(wire, tc.value, nil, nil, false)
				} else {
					err = encodeIntegerBigForTest(wire, tc.value, nil, nil, false)
				}
				if err != nil {
					t.Fatal(err)
				}
				reader := NewBitBufferFromBytes(wire.Bytes())
				var got int64
				if aligned {
					got, err = DecodeUnconstrainedWholeNumberAligned(reader)
				} else {
					got, err = DecodeUnconstrainedWholeNumberAligned(reader)
				}
				if !tc.fits {
					if !errors.Is(err, ErrLimit) {
						t.Fatalf("out-of-range %s decoded as %d, error %v", tc.value, got, err)
					}
					return
				}
				if err != nil || got != tc.value.Int64() {
					t.Fatalf("decoded=%d error=%v want=%s", got, err, tc.value)
				}
				reencoded := NewBitBuffer()
				if aligned {
					err = EncodeUnconstrainedWholeNumberAligned(reencoded, got)
				} else {
					err = EncodeUnconstrainedWholeNumberAligned(reencoded, got)
				}
				if err != nil || !bytes.Equal(wire.Bytes(), reencoded.Bytes()) {
					t.Fatalf("round trip %x -> %x: %v", wire.Bytes(), reencoded.Bytes(), err)
				}
			})
		}
	}
}

func TestExtensionInt64Boundary(t *testing.T) {
	low, high := int64(0), int64(1)
	for _, aligned := range []bool{true} {
		for _, tc := range []struct {
			value *big.Int
			fits  bool
		}{
			{big.NewInt(math.MinInt64), true},
			{big.NewInt(math.MaxInt64), true},
			{new(big.Int).Lsh(big.NewInt(1), 63), false},
			{new(big.Int).Sub(big.NewInt(math.MinInt64), big.NewInt(1)), false},
		} {
			wire := NewBitBuffer()
			var err error
			if aligned {
				err = encodeIntegerBigForTest(wire, tc.value, &low, &high, true)
			} else {
				err = encodeIntegerBigForTest(wire, tc.value, &low, &high, true)
			}
			if err != nil {
				t.Fatal(err)
			}
			reader := NewBitBufferFromBytes(wire.Bytes())
			var got int64
			if aligned {
				got, err = DecodeIntegerAligned(reader, &low, &high, true)
			} else {
				got, err = DecodeIntegerAligned(reader, &low, &high, true)
			}
			if !tc.fits {
				if !errors.Is(err, ErrLimit) {
					t.Fatalf("extension %s decoded as %d, error %v", tc.value, got, err)
				}
				continue
			}
			if err != nil || got != tc.value.Int64() {
				t.Fatalf("extension decoded=%d error=%v want=%s", got, err, tc.value)
			}
		}
	}
}

// X.691 (02/2021) §§11.5.2–3, 13.1. The root must be a valid
// interval before either side can interpret the extension bit.
func FuzzIntegerAlignedExtension(f *testing.F) {
	f.Add(int64(0), int64(7), int64(3))
	f.Add(int64(7), int64(0), int64(3))
	f.Add(int64(math.MinInt64), int64(math.MaxInt64), int64(0))
	f.Add(int64(0), int64(65536), int64(-1))
	f.Fuzz(func(t *testing.T, lo, hi, v int64) {
		w := NewBitBuffer()
		err := EncodeIntegerAligned(w, v, &lo, &hi, true)
		if lo > hi {
			if !errors.Is(err, ErrInvalidValue) || w.BitPos() != 0 {
				t.Errorf("reversed range encoded %x, err %v", w.Bytes(), err)
			}
			r := NewBitBufferFromBytes([]byte{0x80, 1, 3})
			if _, err := DecodeIntegerAligned(r, &lo, &hi, true); !errors.Is(err, ErrInvalidValue) || r.BitPos() != 0 {
				t.Errorf("reversed range consumed %d bits, err %v", r.BitPos(), err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		wire := w.Bytes()
		if len(wire) == 0 || (wire[0]&0x80 != 0) != (v < lo || v > hi) {
			t.Fatalf("incorrect extension bit in %x", wire)
		}
		r := NewBitBufferFromBytes(wire)
		if got, err := DecodeIntegerAligned(r, &lo, &hi, true); err != nil || got != v || r.BitPos() != w.BitPos() {
			t.Fatalf("decoded %d, want %d, err %v", got, v, err)
		}
	})
}
