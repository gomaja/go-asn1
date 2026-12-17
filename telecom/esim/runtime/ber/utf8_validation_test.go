// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/utf8_validation_test.go; SHA-256 5586230d23d69d490a2fe54a4da8478d3b5f5f27b63017ee8259f58be8f81b3e.
package ber

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// X.690 (02/2021) §§8.23.3, 8.23.10: fragments are OCTET STRINGs,
// and their concatenation must be shortest-form UTF-8 scalar text.
func TestUTF8StringRejectsInvalidContents(t *testing.T) {
	for _, text := range []string{"ff", "80", "c080", "e08080", "f0808080", "eda080", "edbfbf", "f4908080", "e282", "f09f92", "fe", "ff4142"} {
		t.Run(text, func(t *testing.T) {
			contents := structureWire(t, text)
			primitive := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagUTF8String}, contents))
			fragments := mustEncode(t)(EncodeOctetString(contents))
			constructed := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagUTF8String, Constructed: true}, fragments))
			for _, wire := range [][]byte{primitive, constructed} {
				if err := ValidateBERElement(wire); !errors.Is(err, ErrInvalidValue) {
					t.Errorf("validator %x: %v", wire, err)
				}
				if _, _, err := DecodeString(wire, tag.TagUTF8String); !errors.Is(err, ErrInvalidValue) {
					t.Errorf("typed %x: %v", wire, err)
				}
			}
			for _, form := range []bool{false, true} {
				value := contents
				if form {
					value = fragments
				}
				if _, err := DecodeImplicitStringValue(tag.TagUTF8String, form, value); !errors.Is(err, ErrInvalidValue) {
					t.Errorf("implicit constructed=%t: %v", form, err)
				}
			}
			if _, err := DecodeStringValueTag(tag.TagUTF8String, contents); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("contents: %v", err)
			}
		})
	}
}

func TestUTF8StringToleranceRetainsOctets(t *testing.T) {
	for _, wireText := range []string{"0c01ff", "0c02c080", "0c03eda080", "0c02e282", "2c070401e2040282ff", "2c800401ff0000"} {
		wantReports := map[string]int{"0c01ff": 1, "0c02c080": 2, "0c03eda080": 3, "0c02e282": 2, "2c070401e2040282ff": 3, "2c800401ff0000": 1}[wireText]
		wire := structureWire(t, wireText)
		_, _, contents, err := DecodeTLV(wire)
		if err != nil {
			t.Fatal(err)
		}
		constructed := wire[0]&0x20 != 0
		want := contents
		if constructed {
			want, err = DecodeImplicitOctetStringValue(true, contents)
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, entry := range []string{"preflight", "typed", "implicit"} {
			t.Run(wireText+"/"+entry, func(t *testing.T) {
				var reports ViolationLog
				options := TrackBERForm(ChildDecodeOptions([]DecodeOption{WithTolerance(&reports)}, "message"))
				options = ChildDecodeOptions(options, "text")
				switch entry {
				case "preflight":
					err = ValidateBERElement(wire, options...)
				case "typed":
					var got string
					var n int
					got, n, err = DecodeString(wire, tag.TagUTF8String, options...)
					if n != len(wire) || !bytes.Equal([]byte(got), want) {
						t.Errorf("decoded %x n=%d want %x", got, n, want)
					}
					if _, encodeErr := EncodeUTF8String(got); !errors.Is(encodeErr, ErrInvalidValue) {
						t.Errorf("strict EncodeUTF8String(%x) err = %v, want ErrInvalidValue", got, encodeErr)
					}
					var encodeReports ViolationLog
					replay, encodeErr := EncodeBERUTF8String(got, WithTolerance(&encodeReports))
					if encodeErr != nil {
						t.Fatal(encodeErr)
					}
					if !bytes.Equal(replay[2:], want) {
						t.Errorf("octets changed: %x", replay)
					}
					if len(encodeReports.Snapshot()) != wantReports {
						t.Errorf("tolerant encode reports = %+v, want %d", encodeReports.Snapshot(), wantReports)
					}
				case "implicit":
					var got string
					got, err = DecodeImplicitStringValue(tag.TagUTF8String, constructed, contents, options...)
					if !bytes.Equal([]byte(got), want) {
						t.Errorf("decoded %x want %x", got, want)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				records := reports.Snapshot()
				if len(records) != wantReports || records[0].Path != "message.text" || !strings.Contains(records[0].Constraint, "UTF8String") {
					t.Errorf("reports: %+v", records)
				}
				if !BERNeedsPreservation(options) {
					t.Error("tolerated text did not retain received-form marker")
				}
			})
		}
	}
	// Tolerance never admits a malformed segment structure.
	var reports ViolationLog
	if err := ValidateBERElement(structureWire(t, "2c030c01ff"), WithTolerance(&reports)); !errors.Is(err, ErrInvalidTag) {
		t.Fatalf("invalid segment: %v", err)
	}
	if len(reports.Snapshot()) != 0 {
		t.Fatal("failed scan published reports")
	}
}

func TestUTF8StringAcceptsSplitScalars(t *testing.T) {
	// U+10FFFD (f48fbfbd) is the highest valid Unicode scalar outside the
	// permanently reserved noncharacter range (U+10FFFE–U+10FFFF).
	for _, wireText := range []string{"0c00", "0c07efbfbdf48fbfbd", "2c090401e20401820401ac", "2c800401f0248004019004018000000401800000", "2c0404002400"} {
		wire := structureWire(t, wireText)
		if err := ValidateBERElement(wire); err != nil {
			t.Fatalf("%s: %v", wireText, err)
		}
		text, n, err := DecodeString(wire, tag.TagUTF8String)
		if err != nil || n != len(wire) || !utf8.ValidString(text) {
			t.Fatalf("%s: %x n=%d err=%v", wireText, text, n, err)
		}
	}
	// Permanently reserved noncharacter U+10FFFF (f48fbfbf) is rejected.
	if err := ValidateBERElement(structureWire(t, "0c04f48fbfbf")); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("noncharacter U+10FFFF: got %v, want ErrInvalidValue", err)
	}
	// OCTET STRING does not impose a character repertoire.
	if err := ValidateBERElement(structureWire(t, "0401ff")); err != nil {
		t.Fatal(err)
	}
}

// independentUTF8ReportCount checks UTF-8 validity, Unicode noncharacters, and
// UTF8String code-extension prohibitions without reusing production helpers.
func independentUTF8ReportCount(contents []byte) int {
	reports := 0
	escState := 0 // 0 none, 1 after ESC, 2 after ESC+intermediates
	for offset := 0; offset < len(contents); {
		r, size := utf8.DecodeRune(contents[offset:])
		if r == utf8.RuneError && size == 1 {
			escState = 0
			reports++
			offset++
			continue
		}
		badNonchar := (r >= 0xfdd0 && r <= 0xfdef) || (r >= 0 && r <= utf8.MaxRune && (r&0xffff) >= 0xfffe)
		badControl := false
		if r == 0x0e || r == 0x0f || r == 0x8e || r == 0x8f {
			escState = 0
			badControl = true
		} else if escState == 1 || escState == 2 {
			if r >= 0x20 && r <= 0x2f {
				escState = 2
			} else if r >= 0x30 && r <= 0x7e {
				escState = 0
				badControl = true
			} else if r == 0x1b {
				escState = 1
			} else {
				escState = 0
			}
		} else if r == 0x1b {
			escState = 1
		}
		if badNonchar || badControl {
			reports++
		}
		offset += size
	}
	return reports
}

func FuzzUTF8StringValidation(f *testing.F) {
	for _, text := range []string{"", "ff", "c080", "eda080", "e282", "e282ac", "f48fbfbd", "f48fbfbf", "1b2842", "0e"} {
		f.Add(structureWire(f, text))
	}
	f.Fuzz(func(t *testing.T, contents []byte) {
		if len(contents) > 4096 {
			t.Skip()
		}
		wantReports := independentUTF8ReportCount(contents)
		wantValid := wantReports == 0
		wire := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagUTF8String}, contents))
		scanErr := ValidateBERElement(wire)
		got, _, decodeErr := DecodeString(wire, tag.TagUTF8String)
		if (scanErr == nil) != wantValid || (decodeErr == nil) != wantValid {
			t.Fatalf("UTF-8 agreement: wantValid=%t scan=%v typed=%v", wantValid, scanErr, decodeErr)
		}
		if decodeErr == nil && !bytes.Equal([]byte(got), contents) {
			t.Fatal("valid text changed")
		}
		split := len(contents) / 2
		fragments := append(mustEncode(t)(EncodeOctetString(contents[:split])), mustEncode(t)(EncodeOctetString(contents[split:]))...)
		wire = mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagUTF8String, Constructed: true}, fragments))
		if err := ValidateBERElement(wire); (err == nil) != wantValid {
			t.Fatalf("segmented text: %v", err)
		}
		var reports ViolationLog
		options, finish := StageDecodeReports([]DecodeOption{WithTolerance(&reports), WithDiagnosticLimits(DiagnosticLimits{MaxRecords: max(1, len(contents))})})
		if err := ValidateBERElement(wire, options...); err != nil {
			t.Fatal(err)
		}
		got, _, err := DecodeString(wire, tag.TagUTF8String, ChildDecodeOptions(options, "text")...)
		if err != nil || !bytes.Equal([]byte(got), contents) {
			t.Fatalf("tolerant text: %v", err)
		}
		finish(true)
		if len(reports.Snapshot()) != wantReports {
			t.Fatalf("wrong report count: got %d want %d", len(reports.Snapshot()), wantReports)
		}
		for _, record := range reports.Snapshot() {
			if record.Path != "text" || record.OctetOffset == nil {
				t.Fatal("preflight and typed decoding did not share the qualified record")
			}
		}
	})
}
