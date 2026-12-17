// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/ber_real_validation_test.go; SHA-256 0e74708a2f31585deb219014d77988b56d20623c684f5f97a3b6d6981cf2ef6f.
package ber

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// X.690 (02/2021) §8.5 governs BER REAL contents; §11.3 adds DER-only canonical rules.
func TestValidateBERRealContents(t *testing.T) {
	cases := []struct {
		name      string
		wire      string
		berErr    error
		derErr    error
		berSubstr string
		derSubstr string
	}{
		{"binary-reserved-base", "0903b00001", ErrInvalidValue, ErrInvalidValue, "reserved REAL binary base", "reserved REAL binary base"},
		{"binary-exp-len-truncated", "090183", ErrTruncated, ErrTruncated, "exponent length truncated", "exponent length truncated"},
		{"binary-exp-len-zero", "0903830001", ErrInvalidValue, ErrInvalidValue, "exponent length is zero", "exponent length is zero"},
		{"binary-mantissa-truncated", "09028000", ErrTruncated, ErrTruncated, "truncated", "truncated"},
		{"binary-long-exp-first-9-bits-zero", "09058302000101", ErrInvalidValue, ErrInvalidValue, "first-nine-bits", "first-nine-bits"},
		{"binary-long-exp-first-9-bits-ones", "09058302ff8001", ErrInvalidValue, ErrInvalidValue, "first-nine-bits", "first-nine-bits"},
		{"binary-zero-mantissa", "0903800000", ErrInvalidValue, ErrInvalidValue, "mantissa is zero", "mantissa is zero"},
		{"decimal-reserved-form-0", "090100", ErrInvalidValue, ErrInvalidValue, "reserved REAL decimal form 0", "reserved REAL decimal form 0"},
		{"decimal-reserved-form-4", "09020431", ErrInvalidValue, ErrInvalidValue, "reserved REAL decimal form 4", "reserved REAL decimal form 4"},
		{"decimal-nr1-zero", "09020130", ErrInvalidValue, ErrInvalidValue, "invalid REAL decimal form", ""},
		{"decimal-nr2-missing-mark", "09020231", ErrInvalidValue, ErrInvalidValue, "invalid REAL decimal form", ""},
		{"decimal-nr3-zero-exp-no-plus", "090503312e4530", ErrInvalidValue, ErrInvalidValue, "invalid REAL decimal form", ""},
		{"special-reserved-0x44", "090144", ErrInvalidValue, ErrInvalidValue, "invalid REAL special value", "reserved REAL special value"},
		{"special-extra-byte", "09024000", ErrInvalidValue, ErrInvalidValue, "invalid REAL special value", ""},
		{"valid-zero", "0900", nil, nil, "", ""},
		{"valid-plus-infinity", "090140", nil, nil, "", ""},
		{"valid-minus-infinity", "090141", nil, nil, "", ""},
		{"valid-nan", "090142", nil, nil, "", ""},
		{"valid-minus-zero", "090143", nil, nil, "", ""},
		{"valid-binary-base2", "0903800001", nil, nil, "", ""},
		{"valid-binary-base8-ber-only", "0903900001", nil, ErrInvalidValue, "", "not in distinguished encoding"},
		{"valid-decimal-nr1-ber-only", "0903013432", nil, ErrInvalidValue, "", "not in distinguished encoding"},
		{"valid-decimal-nr2-ber-only", "090502312e3235", nil, ErrInvalidValue, "", "not in distinguished encoding"},
		{"valid-decimal-nr3-canonical", "090603312e452b30", nil, nil, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.wire)
			if err != nil {
				t.Fatal(err)
			}
			berGot := ValidateBERElement(wire)
			if tc.berErr == nil {
				if berGot != nil {
					t.Fatalf("ValidateBERElement(%s) = %v, want nil", tc.wire, berGot)
				}
			} else if !errors.Is(berGot, tc.berErr) || (tc.berSubstr != "" && !strings.Contains(berGot.Error(), tc.berSubstr)) {
				t.Fatalf("ValidateBERElement(%s) = %v, want %v (%q)", tc.wire, berGot, tc.berErr, tc.berSubstr)
			}
			derGot := ValidateDERElement(wire)
			if tc.derErr == nil {
				if derGot != nil {
					t.Fatalf("ValidateDERElement(%s) = %v, want nil", tc.wire, derGot)
				}
			} else if !errors.Is(derGot, tc.derErr) || (tc.derSubstr != "" && !strings.Contains(derGot.Error(), tc.derSubstr)) {
				t.Fatalf("ValidateDERElement(%s) = %v, want %v (%q)", tc.wire, derGot, tc.derErr, tc.derSubstr)
			}
		})
	}
	// Verify validateBERRealContents performs zero heap allocations on valid inputs.
	for _, sample := range [][]byte{{}, {0x40}, {0x80, 0x00, 0x01}, {0x03, '1', '.', 'E', '+', '0'}} {
		allocs := testing.AllocsPerRun(50, func() {
			if err := validateBERRealContents(sample, 0); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("validateBERRealContents(%x) allocated %.0f times, want 0", sample, allocs)
		}
	}
}
