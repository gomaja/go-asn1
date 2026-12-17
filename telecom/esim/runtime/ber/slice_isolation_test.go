// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/slice_isolation_test.go; SHA-256 e948c71fb70a7733d2b201ae0a5dd5b77d29e222300f9375bc72607721d2c9ca.
package ber

import (
	"bytes"
	"testing"
)

func TestPrimitiveSliceCapacityAndMixedOptionReplayIsolation(t *testing.T) {
	t.Run("universal-octet-string-capacity", func(t *testing.T) {
		wire := []byte{0x30, 0x06, 0x04, 0x01, 0x41, 0x04, 0x01, 0x42}
		_, _, body, err := DecodeTLV(wire)
		if err != nil {
			t.Fatal(err)
		}
		a, n1, err := DecodeOctetString(body)
		if err != nil {
			t.Fatal(err)
		}
		b, _, err := DecodeOctetString(body[n1:])
		if err != nil {
			t.Fatal(err)
		}
		if cap(a) != len(a) || cap(b) != len(b) {
			t.Fatalf("capacities not capped: cap(a)=%d len(a)=%d cap(b)=%d len(b)=%d", cap(a), len(a), cap(b), len(b))
		}
		a = append(a, 0, 0, 'X')
		_ = a
		if len(b) != 1 || b[0] != 0x42 {
			t.Fatalf("appending to a corrupted b: got %x, want 42", b)
		}
	})

	t.Run("universal-bit-string-capacity", func(t *testing.T) {
		wire := []byte{0x30, 0x08, 0x03, 0x02, 0x00, 0x41, 0x03, 0x02, 0x00, 0x42}
		_, _, body, err := DecodeTLV(wire)
		if err != nil {
			t.Fatal(err)
		}
		a, _, n1, err := DecodeBitString(body)
		if err != nil {
			t.Fatal(err)
		}
		b, _, _, err := DecodeBitString(body[n1:])
		if err != nil {
			t.Fatal(err)
		}
		if cap(a) != len(a) || cap(b) != len(b) {
			t.Fatalf("capacities not capped: cap(a)=%d len(a)=%d cap(b)=%d len(b)=%d", cap(a), len(a), cap(b), len(b))
		}
		a = append(a, 0, 0, 0, 'X')
		_ = a
		if len(b) != 1 || b[0] != 0x42 {
			t.Fatalf("appending to a corrupted b: got %x, want 42", b)
		}
	})

	t.Run("decode-tlv-and-sequence-children-capacity", func(t *testing.T) {
		t.Run("adjacent-definite-children", func(t *testing.T) {
			body := []byte{0x04, 0x01, 0x41, 0x04, 0x01, 0x42}
			_, n1, v1, err := DecodeTLV(body)
			if err != nil {
				t.Fatal(err)
			}
			_, _, v2, err := DecodeTLV(body[n1:])
			if err != nil {
				t.Fatal(err)
			}
			if cap(v1) != len(v1) || cap(v2) != len(v2) {
				t.Fatalf("DecodeTLV definite capacities not capped: cap(v1)=%d len(v1)=%d cap(v2)=%d len(v2)=%d", cap(v1), len(v1), cap(v2), len(v2))
			}
			v1 = append(v1, 0xFF, 0xFF, 0x58)
			_ = v1
			if !bytes.Equal(v2, []byte{0x42}) {
				t.Fatalf("appending to DecodeTLV first value corrupted second: got %x, want 42", v2)
			}

			children, err := DecodeSequenceChildren(body)
			if err != nil {
				t.Fatal(err)
			}
			if len(children) != 2 {
				t.Fatalf("got %d children, want 2", len(children))
			}
			if cap(children[0]) != len(children[0]) || cap(children[1]) != len(children[1]) {
				t.Fatalf("DecodeSequenceChildren capacities not capped: cap(c0)=%d len(c0)=%d cap(c1)=%d len(c1)=%d", cap(children[0]), len(children[0]), cap(children[1]), len(children[1]))
			}
			children[0] = append(children[0], 0xFF, 0xFF, 0x58)
			if !bytes.Equal(children[1], []byte{0x04, 0x01, 0x42}) {
				t.Fatalf("appending to first sequence child corrupted second: got %x, want 040142", children[1])
			}
		})

		t.Run("indefinite-length-contents", func(t *testing.T) {
			wire := []byte{0x30, 0x80, 0x04, 0x01, 0x41, 0x00, 0x00, 0x04, 0x01, 0x42}
			_, total, val, err := DecodeTLV(wire)
			if err != nil {
				t.Fatal(err)
			}
			if cap(val) != len(val) {
				t.Fatalf("DecodeTLV indefinite capacity not capped: cap(val)=%d len(val)=%d", cap(val), len(val))
			}
			val = append(val, 0xFF, 0xFF, 0x58)
			_ = val
			if !bytes.Equal(wire[total-2:], []byte{0x00, 0x00, 0x04, 0x01, 0x42}) {
				t.Fatalf("appending to indefinite TLV contents corrupted trailing bytes: got %x", wire[total-2:])
			}
		})
	})

	t.Run("mixed-options-implicit-octet-and-bit-string", func(t *testing.T) {
		for _, wrap := range []struct {
			name  string
			build func(ctxOpts []DecodeOption) []DecodeOption
		}{
			{
				name: "prepended-limits",
				build: func(ctxOpts []DecodeOption) []DecodeOption {
					return append([]DecodeOption{WithDecodeLimits(DecodeLimits{MaxWork: 1024})}, ctxOpts...)
				},
			},
			{
				name: "nested-diagnostic-child",
				build: func(ctxOpts []DecodeOption) []DecodeOption {
					return []DecodeOption{diagnosticChildOption{options: ctxOpts, component: "field"}}
				},
			},
		} {
			t.Run(wrap.name+"/octet-string", func(t *testing.T) {
				wire := []byte{0x30, 0x07, 0x80, 0x01, 0x41, 0x81, 0x81, 0x01, 0x42}
				opts := TrackBERForm(nil)
				owned, err := OwnGeneratedBERInput(wire, opts)
				if err != nil {
					t.Fatal(err)
				}
				prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
				if err != nil {
					t.Fatal(err)
				}
				mixed := wrap.build(ctxOpts)
				_, _, body, err := DecodeTLV(prepared, mixed...)
				if err != nil {
					t.Fatal(err)
				}
				_, _, v1, err := DecodeTLV(body, mixed...)
				if err != nil {
					t.Fatal(err)
				}
				a, err := DecodeImplicitOctetStringValue(false, v1, mixed...)
				if err != nil {
					t.Fatal(err)
				}
				a[0] = 'Z'
				if !bytes.Equal(prepared, wire) {
					t.Fatalf("mutating implicit OCTET STRING corrupted prepared buffer: got %x, want %x", prepared, wire)
				}
			})

			t.Run(wrap.name+"/bit-string", func(t *testing.T) {
				wire := []byte{0x30, 0x09, 0x80, 0x02, 0x00, 0x41, 0x81, 0x81, 0x02, 0x00, 0x42}
				opts := TrackBERForm(nil)
				owned, err := OwnGeneratedBERInput(wire, opts)
				if err != nil {
					t.Fatal(err)
				}
				prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
				if err != nil {
					t.Fatal(err)
				}
				mixed := wrap.build(ctxOpts)
				_, _, body, err := DecodeTLV(prepared, mixed...)
				if err != nil {
					t.Fatal(err)
				}
				_, _, v1, err := DecodeTLV(body, mixed...)
				if err != nil {
					t.Fatal(err)
				}
				a, _, err := DecodeImplicitBitStringValue(false, v1, mixed...)
				if err != nil {
					t.Fatal(err)
				}
				a[0] = 'Z'
				if !bytes.Equal(prepared, wire) {
					t.Fatalf("mutating implicit BIT STRING corrupted prepared buffer: got %x, want %x", prepared, wire)
				}
			})
		}
	})
}
