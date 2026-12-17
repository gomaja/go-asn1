// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/utf8_encode_test.go; SHA-256 8a7bb687112454b8ec3448583b82d5fdac1795b9816e6b654eb402ab83156e61.
package ber

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// TestEncodeUTF8StringRejectsInvalidContents verifies go-asn1#182 across every
// strict UTF8String encoder entry point and option-aware BER tolerant encoding.
func TestEncodeUTF8StringRejectsInvalidContents(t *testing.T) {
	invalid := []struct {
		name        string
		value       string
		wantReports int
		wantOffsets []int
	}{
		{"single-ff", "\xff", 1, []int{0}},
		{"overlong-nul", "\xc0\x80", 2, []int{0, 1}},
		{"surrogate", "\xed\xa0\x80", 3, []int{0, 1, 2}},
		{"truncated-3byte", "\xe2\x82", 2, []int{0, 1}},
		{"mixed-valid-invalid", "A\xffB\xfe", 2, []int{1, 3}},
		{"noncharacter-U+FDD0", "\ufdd0", 1, []int{0}},
		{"noncharacter-U+10FFFF", "\U0010ffff", 1, []int{0}},
		{"forbidden-escape", "A\x1b(B", 1, []int{3}},
		{"forbidden-SO-shift", "A\x0eB", 1, []int{1}},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := EncodeUTF8String(tc.value); !errors.Is(err, ErrInvalidValue) || got != nil {
				t.Errorf("EncodeUTF8String(%x) = %x, %v; want nil, ErrInvalidValue", tc.value, got, err)
			}
			if got, err := EncodeStringTag(tag.TagUTF8String, tc.value); !errors.Is(err, ErrInvalidValue) || got != nil {
				t.Errorf("EncodeStringTag(12, %x) = %x, %v; want nil, ErrInvalidValue", tc.value, got, err)
			}
			if got, err := EncodeStringTagChecked(tag.TagUTF8String, tc.value); !errors.Is(err, ErrInvalidValue) || got != nil {
				t.Errorf("EncodeStringTagChecked(12, %x) = %x, %v; want nil, ErrInvalidValue", tc.value, got, err)
			}
			if got, err := EncodeStringValueTagChecked(tag.TagUTF8String, tc.value); !errors.Is(err, ErrInvalidValue) || got != nil {
				t.Errorf("EncodeStringValueTagChecked(12, %x) = %x, %v; want nil, ErrInvalidValue", tc.value, got, err)
			}
			if got, err := EncodeBERUTF8String(tc.value); !errors.Is(err, ErrInvalidValue) || got != nil {
				t.Errorf("strict EncodeBERUTF8String(%x) = %x, %v; want nil, ErrInvalidValue", tc.value, got, err)
			}
			if got, err := EncodeBERUTF8String(tc.value, WithoutBERReplay()); !errors.Is(err, ErrInvalidValue) || got != nil {
				t.Errorf("strict WithoutBERReplay EncodeBERUTF8String(%x) = %x, %v; want nil, ErrInvalidValue", tc.value, got, err)
			}

			// Tolerant BER encoding preserves raw octets and records each violation
			// with its qualified path and logical octet offset.
			for _, withoutReplay := range []bool{false, true} {
				var reports ViolationLog
				opts := ChildEncodeOptions([]EncodeOption{WithTolerance(&reports)}, "utf8String")
				if withoutReplay {
					opts = append(opts, WithoutBERReplay())
				}
				encoded, err := EncodeBERUTF8String(tc.value, opts...)
				if err != nil {
					t.Fatalf("tolerant EncodeBERUTF8String(withoutReplay=%t): %v", withoutReplay, err)
				}
				wantWire := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagUTF8String}, []byte(tc.value)))
				if !bytes.Equal(encoded, wantWire) {
					t.Fatalf("tolerant wire = %x, want %x", encoded, wantWire)
				}
				got := reports.Snapshot()
				if len(got) != tc.wantReports {
					t.Fatalf("tolerant reports = %+v, want %d", got, tc.wantReports)
				}
				for i, rec := range got {
					if rec.Path != "utf8String" || rec.OctetOffset == nil || *rec.OctetOffset != tc.wantOffsets[i] {
						t.Errorf("report[%d] = %+v, want path=utf8String offset=%d", i, rec, tc.wantOffsets[i])
					}
					if !strings.Contains(rec.Constraint, "UTF8String") && !strings.Contains(rec.Constraint, "UCS") {
						t.Errorf("report[%d] unexpected constraint %q", i, rec.Constraint)
					}
				}
			}
		})
	}
}
