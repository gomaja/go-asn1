// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/restricted_string_contents_test.go; SHA-256 166c6c062953eddbf7ce068e8df101878ab996e874c0c9986aa0a4bf1f9f44ea.
package ber

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gomaja/go-asn1/telecom/esim/runtime"
	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// TestRestrictedStringAndTimeValidation covers every restricted character
// string and time vector from ITU-T X.680 (02/2021) §§41, 46–47 and
// X.690 (02/2021) §§8.23, 8.25, 11.7–11.8 (including go-asn1#264).
func TestRestrictedStringAndTimeValidation(t *testing.T) {
	invalidVectors := []struct {
		name   string
		tagNum int
		hex    string
	}{
		{"BMPString odd length", tag.TagBMPString, "1e0100"},
		{"BMPString surrogate U+D800", tag.TagBMPString, "1e02d800"},
		{"BMPString surrogate U+DFFF", tag.TagBMPString, "1e02dfff"},
		{"BMPString noncharacter U+FDD0", tag.TagBMPString, "1e02fdd0"},
		{"BMPString noncharacter U+FDEF", tag.TagBMPString, "1e02fdef"},
		{"BMPString noncharacter U+FFFE", tag.TagBMPString, "1e02fffe"},
		{"BMPString noncharacter U+FFFF", tag.TagBMPString, "1e02ffff"},
		{"UniversalString length not divisible by 4", tag.TagUniversalString, "1c020041"},
		{"UniversalString out of range U+110000", tag.TagUniversalString, "1c0400110000"},
		{"UniversalString surrogate U+D800", tag.TagUniversalString, "1c040000d800"},
		{"UniversalString noncharacter U+FDD0", tag.TagUniversalString, "1c040000fdd0"},
		{"UniversalString noncharacter U+10FFFE", tag.TagUniversalString, "1c040010fffe"},
		{"UniversalString noncharacter U+10FFFF", tag.TagUniversalString, "1c040010ffff"},
		{"NumericString letter A", tag.TagNumericString, "120141"},
		{"NumericString hyphen", tag.TagNumericString, "12012d"},
		{"PrintableString exclamation", tag.TagPrintableString, "130121"},
		{"PrintableString underscore", tag.TagPrintableString, "13015f"},
		{"IA5String non-ASCII 0xff", tag.TagIA5String, "1601ff"},
		{"IA5String escape ESC ( B", tag.TagIA5String, "16031b2842"},
		{"VisibleString NUL 0x00", tag.TagVisibleString, "1a0100"},
		{"VisibleString DEL 0x7f", tag.TagVisibleString, "1a017f"},
		{"UTCTime garbage", tag.TagUTCTime, "170141"},
		{"UTCTime invalid month 13", tag.TagUTCTime, "170d3236313330313030303030305a"},
		{"UTCTime Feb 30", tag.TagUTCTime, "170d3236303233303030303030305a"},
		{"GeneralizedTime garbage", tag.TagGeneralizedTime, "180141"},
		{"GeneralizedTime Feb 30", tag.TagGeneralizedTime, "180f32303236303233303030303030305a"},
		{"GeneralizedTime trailing dot", tag.TagGeneralizedTime, "181032303236303130313030303030302e5a"},
		{"UTF8String noncharacter U+FDD0", tag.TagUTF8String, "0c03efb790"},
		{"UTF8String noncharacter U+FFFE", tag.TagUTF8String, "0c03efbfbe"},
		{"UTF8String noncharacter U+10FFFF", tag.TagUTF8String, "0c04f48fbfbf"},
		{"UTF8String SO shift 0x0e", tag.TagUTF8String, "0c010e"},
		{"UTF8String SI shift 0x0f", tag.TagUTF8String, "0c010f"},
		{"UTF8String SS2 0x8e", tag.TagUTF8String, "0c02c28e"},
		{"UTF8String ESC ( B", tag.TagUTF8String, "0c031b2842"},
	}

	for _, tc := range invalidVectors {
		t.Run(tc.name, func(t *testing.T) {
			wire := structureWire(t, tc.hex)
			if err := ValidateBERElement(wire); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("ValidateBERElement(%s) = %v, want ErrInvalidValue", tc.hex, err)
			}
			if err := ValidateDEREncodedElement(wire); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("ValidateDEREncodedElement(%s) = %v, want ErrInvalidValue", tc.hex, err)
			}
			if _, _, err := DecodeString(wire, tc.tagNum); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("DecodeString(%s, %d) = %v, want ErrInvalidValue", tc.hex, tc.tagNum, err)
			}
			_, _, contents, err := DecodeTLV(wire)
			if err != nil {
				t.Fatalf("DecodeTLV(%s): %v", tc.hex, err)
			}
			if _, err := DecodeStringValueTag(tc.tagNum, contents); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("DecodeStringValueTag(%d, %x) = %v, want ErrInvalidValue", tc.tagNum, contents, err)
			}
			if _, err := DecodeImplicitStringValue(tc.tagNum, false, contents); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("DecodeImplicitStringValue(%d, false, %x) = %v, want ErrInvalidValue", tc.tagNum, contents, err)
			}
			// Split across two OCTET STRING segments in a constructed BER string.
			split := len(contents) / 2
			fragments := append(
				mustEncode(t)(EncodeOctetString(contents[:split])),
				mustEncode(t)(EncodeOctetString(contents[split:]))...,
			)
			constructed := mustEncode(t)(EncodeTLV(tag.Tag{Number: tc.tagNum, Constructed: true}, fragments))
			if err := ValidateBERElement(constructed); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("ValidateBERElement(constructed %s) = %v, want ErrInvalidValue", tc.hex, err)
			}
			if _, _, err := DecodeString(constructed, tc.tagNum); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("DecodeString(constructed %s) = %v, want ErrInvalidValue", tc.hex, err)
			}
			if _, err := DecodeImplicitStringValue(tc.tagNum, true, fragments); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("DecodeImplicitStringValue(constructed %s) = %v, want ErrInvalidValue", tc.hex, err)
			}
		})
	}
}

func TestRestrictedStringSplitValidSegments(t *testing.T) {
	// A 2-byte BMP character (U+00E9), 4-byte UCS character (U+1F600),
	// IA5String with NUL/DEL/SI/SO and trailing incomplete ESC, and split times.
	cases := []struct {
		name   string
		tagNum int
		parts  [][]byte
		want   string
	}{
		{"BMPString split code unit", tag.TagBMPString, [][]byte{{0x00}, {0xe9}}, "é"},
		{"UniversalString split 4-octet unit", tag.TagUniversalString, [][]byte{{0x00, 0x01}, {0xf6}, {0x00}}, "😀"},
		{"NumericString valid digits+space", tag.TagNumericString, [][]byte{[]byte("0123"), []byte(" 456789")}, "0123 456789"},
		{"PrintableString full repertoire", tag.TagPrintableString, [][]byte{[]byte("AZaz09 '()+"), []byte(",-./:=?")}, "AZaz09 '()+,-./:=?"},
		{"IA5String C0 NUL/SO/SI/DEL and incomplete trailing ESC", tag.TagIA5String, [][]byte{{0x00, 0x0e, 0x0f, 0x7f}, {0x1b}}, "\x00\x0e\x0f\x7f\x1b"},
		{"VisibleString space to tilde", tag.TagVisibleString, [][]byte{[]byte(" !"), []byte("~")}, " !~"},
		{"UTCTime split across segments", tag.TagUTCTime, [][]byte{[]byte("260101"), []byte("120000Z")}, "260101120000Z"},
		{"GeneralizedTime split fraction", tag.TagGeneralizedTime, [][]byte{[]byte("20260101120000."), []byte("125Z")}, "20260101120000.125Z"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var fragments []byte
			var flat []byte
			for _, p := range tc.parts {
				fragments = append(fragments, mustEncode(t)(EncodeOctetString(p))...)
				flat = append(flat, p...)
			}
			constructed := mustEncode(t)(EncodeTLV(tag.Tag{Number: tc.tagNum, Constructed: true}, fragments))
			if err := ValidateBERElement(constructed); err != nil {
				t.Fatalf("ValidateBERElement(constructed): %v", err)
			}
			got, _, err := DecodeString(constructed, tc.tagNum)
			if err != nil || got != tc.want {
				t.Fatalf("DecodeString(constructed) = %q, %v; want %q", got, err, tc.want)
			}
			primitive := mustEncode(t)(EncodeTLV(tag.Tag{Number: tc.tagNum}, flat))
			if err := ValidateBERElement(primitive); err != nil {
				t.Fatalf("ValidateBERElement(primitive): %v", err)
			}
			if err := ValidateDEREncodedElement(primitive); err != nil {
				t.Fatalf("ValidateDEREncodedElement(primitive): %v", err)
			}
			encoded, err := EncodeStringTagChecked(tc.tagNum, tc.want)
			if err != nil {
				t.Fatalf("EncodeStringTagChecked(%d, %q): %v", tc.tagNum, tc.want, err)
			}
			if !bytes.Equal(encoded, primitive) {
				t.Fatalf("EncodeStringTagChecked = %x, want %x", encoded, primitive)
			}
		})
	}
}

func TestAll66UnicodeNoncharactersRejected(t *testing.T) {
	var noncharacters []rune
	for r := rune(0xfdd0); r <= 0xfdef; r++ {
		noncharacters = append(noncharacters, r)
	}
	for plane := rune(0); plane <= 16; plane++ {
		noncharacters = append(noncharacters, (plane<<16)|0xfffe, (plane<<16)|0xffff)
	}
	if len(noncharacters) != 66 {
		t.Fatalf("expected 66 noncharacters, got %d", len(noncharacters))
	}
	for _, r := range noncharacters {
		utf8Bytes := utf8.AppendRune(nil, r)
		utf8Wire := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagUTF8String}, utf8Bytes))
		if err := ValidateBERElement(utf8Wire); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("UTF8String U+%04X BER err = %v", r, err)
		}
		if err := ValidateDEREncodedElement(utf8Wire); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("UTF8String U+%04X DER err = %v", r, err)
		}
		if _, err := EncodeUTF8String(string(r)); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("EncodeUTF8String(U+%04X) err = %v", r, err)
		}
		var ucs4 [4]byte
		binary.BigEndian.PutUint32(ucs4[:], uint32(r))
		ucsWire := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagUniversalString}, ucs4[:]))
		if err := ValidateBERElement(ucsWire); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("UniversalString U+%04X BER err = %v", r, err)
		}
		if err := ValidateDEREncodedElement(ucsWire); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("UniversalString U+%04X DER err = %v", r, err)
		}
		if _, err := EncodeStringTagChecked(tag.TagUniversalString, string(r)); !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("EncodeStringTagChecked(Universal, U+%04X) err = %v", r, err)
		}
		if r <= 0xffff {
			var ucs2 [2]byte
			binary.BigEndian.PutUint16(ucs2[:], uint16(r))
			bmpWire := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagBMPString}, ucs2[:]))
			if err := ValidateBERElement(bmpWire); !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("BMPString U+%04X BER err = %v", r, err)
			}
			if err := ValidateDEREncodedElement(bmpWire); !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("BMPString U+%04X DER err = %v", r, err)
			}
			if _, err := EncodeStringTagChecked(tag.TagBMPString, string(r)); !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("EncodeStringTagChecked(BMP, U+%04X) err = %v", r, err)
			}
		}
	}
}

func TestBMPAndUniversalCodeExtensionControls(t *testing.T) {
	forbidden := []string{
		"\x0e",        // SO (locking shift)
		"\x0f",        // SI (locking shift)
		"\u008e",      // SS2
		"\u008f",      // SS3
		"\x1b(B",      // designate G0 (ISO 2022)
		"\x1bN",       // SS2 7-bit
		"\x1b[1 m",    // IUCS identification sequence (ISO 10646 §16.3)
		"\u009b1;2 m", // 8-bit CSI IUCS
	}
	allowed := []string{
		"\x1b",         // incomplete ESC
		"\x1b#8",       // 3F single control function (ISO 2022 Table 3.b)
		"\x1b[31m",     // SGR, not IUCS (no SP m)
		"hello\nworld", // ordinary C0 newline
	}
	for _, number := range []int{tag.TagBMPString, tag.TagUniversalString} {
		for _, text := range forbidden {
			if _, err := EncodeStringTagChecked(number, text); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("tag %d encode %q: got %v, want ErrInvalidValue", number, text, err)
			}
			var raw []byte
			for _, r := range text {
				if number == tag.TagBMPString {
					raw = binary.BigEndian.AppendUint16(raw, uint16(r))
				} else {
					raw = binary.BigEndian.AppendUint32(raw, uint32(r))
				}
			}
			wire := mustEncode(t)(EncodeTLV(tag.Tag{Number: number}, raw))
			if err := ValidateBERElement(wire); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("tag %d ValidateBERElement(%q): got %v, want ErrInvalidValue", number, text, err)
			}
			if err := ValidateDEREncodedElement(wire); !errors.Is(err, ErrInvalidValue) {
				t.Errorf("tag %d ValidateDEREncodedElement(%q): got %v, want ErrInvalidValue", number, text, err)
			}
		}
		for _, text := range allowed {
			wire, err := EncodeStringTagChecked(number, text)
			if err != nil {
				t.Errorf("tag %d encode allowed %q: %v", number, text, err)
				continue
			}
			if err := ValidateBERElement(wire); err != nil {
				t.Errorf("tag %d ValidateBERElement(allowed %q): %v", number, text, err)
			}
			if err := ValidateDEREncodedElement(wire); err != nil {
				t.Errorf("tag %d ValidateDEREncodedElement(allowed %q): %v", number, text, err)
			}
		}
	}
}

func TestStandaloneTolerantAlphabetReporting(t *testing.T) {
	wire := structureWire(t, "12024130") // NumericString "A0"
	var reports ViolationLog
	if err := ValidateBERElement(wire, WithTolerance(&reports)); err != nil {
		t.Fatalf("tolerant ValidateBERElement(NumericString): %v", err)
	}
	got := reports.Snapshot()
	if len(got) != 1 || got[0].ObservedValue != "41" || got[0].OctetOffset == nil || *got[0].OctetOffset != 0 || !strings.Contains(got[0].Constraint, "NumericString") {
		t.Fatalf("reports = %+v", got)
	}
	// Constructed split invalid IA5String under standalone tolerance.
	constructed := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagIA5String, Constructed: true}, append(
		mustEncode(t)(EncodeOctetString([]byte{'A', 0x1b})),
		mustEncode(t)(EncodeOctetString([]byte{'(', 'B', 0xff}))...,
	)))
	reports.Reset()
	if err := ValidateBERElement(constructed, WithTolerance(&reports)); err != nil {
		t.Fatalf("tolerant ValidateBERElement(constructed IA5String): %v", err)
	}
	got = reports.Snapshot()
	if len(got) != 2 {
		t.Fatalf("constructed IA5String reports = %+v, want 2 (escape final + 0xff)", got)
	}
	if got[0].OctetOffset == nil || *got[0].OctetOffset != 3 || got[0].ObservedValue != "42" || got[0].Constraint != "IA5String forbids explicit escape sequences (X.690 (02/2021) §8.23.5.3/Table 3)" {
		t.Fatalf("report[0] = %+v, want exact IA5 escape violation at offset 3 observed 42", got[0])
	}
	if got[1].OctetOffset == nil || *got[1].OctetOffset != 4 || got[1].ObservedValue != "ff" || got[1].Constraint != "IA5String repertoire (X.680 (02/2021) Table 8; X.690 (02/2021) §8.23.5 Table 3)" {
		t.Fatalf("report[1] = %+v, want exact IA5 repertoire violation at offset 4 observed ff", got[1])
	}
}

// TestStandaloneTrackBERFormStillEnforcesAlphabets guards against H1: calling
// standalone DecodeString/DecodeImplicitStringValue with TrackBERForm must not
// skip alphabet validation.
func TestStandaloneTrackBERFormStillEnforcesAlphabets(t *testing.T) {
	wire := []byte{0x12, 0x01, 'A'} // NumericString "A"
	opts := TrackBERForm(nil)
	if _, _, err := DecodeString(wire, tag.TagNumericString, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("standalone DecodeString with TrackBERForm err = %v, want ErrInvalidValue", err)
	}
	if _, err := DecodeImplicitStringValue(tag.TagNumericString, false, []byte{'A'}, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("standalone DecodeImplicitStringValue with TrackBERForm err = %v, want ErrInvalidValue", err)
	}
	implicitTagged := []byte{0x80, 0x01, 'A'}
	if _, err := DecodeTaggedCollectionElement(implicitTagged, tag.Tag{Class: tag.ClassContextSpecific, Number: 0}, false, tag.Tag{Class: tag.ClassUniversal, Number: tag.TagNumericString}, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("standalone DecodeTaggedCollectionElement with TrackBERForm err = %v, want ErrInvalidValue", err)
	}
}

// TestTimePreflightPreservesErrTimeSyntax guards M7 across primitive,
// constructed, and implicit paths.
func TestTimePreflightPreservesErrTimeSyntax(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tagNum int
		hex    string
	}{
		{"UTCTime garbage", tag.TagUTCTime, "170141"},
		{"GeneralizedTime garbage", tag.TagGeneralizedTime, "180141"},
		{"GeneralizedTime impossible UTC leap", tag.TagGeneralizedTime, "180f32303236303131353132303036305a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := structureWire(t, tc.hex)
			if err := ValidateBERElement(wire); !errors.Is(err, ErrInvalidValue) || !errors.Is(err, runtime.ErrTimeSyntax) {
				t.Fatalf("ValidateBERElement(%s) = %v, want ErrInvalidValue + ErrTimeSyntax", tc.hex, err)
			}
			_, _, contents, err := DecodeTLV(wire)
			if err != nil {
				t.Fatal(err)
			}
			constructed := mustEncode(t)(EncodeTLV(tag.Tag{Number: tc.tagNum, Constructed: true}, mustEncode(t)(EncodeOctetString(contents))))
			if err := ValidateBERElement(constructed); !errors.Is(err, ErrInvalidValue) || !errors.Is(err, runtime.ErrTimeSyntax) {
				t.Fatalf("ValidateBERElement(constructed %s) = %v, want ErrInvalidValue + ErrTimeSyntax", tc.hex, err)
			}
		})
	}
}

// TestValidateBERElementEnforcesMaxRealDecimalDigits guards M4.
func TestValidateBERElementEnforcesMaxRealDecimalDigits(t *testing.T) {
	wire := structureWire(t, "0903013432") // NR1 "42" (2 decimal digits)
	if err := ValidateBERElement(wire, WithDecodeLimits(DecodeLimits{MaxRealDecimalDigits: 1})); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("ValidateBERElement(MaxRealDecimalDigits=1) = %v, want ErrResourceLimit", err)
	}
	if err := ValidateBERElement(wire, WithDecodeLimits(DecodeLimits{MaxRealDecimalDigits: 2})); err != nil {
		t.Fatalf("ValidateBERElement(MaxRealDecimalDigits=2) = %v, want nil", err)
	}
}

// TestDiagnosePreflightOpaquePathWithCallerPrefix guards M2: schema prefix
// depth must not strip BER child indexes inside an opaque value.
func TestDiagnosePreflightOpaquePathWithCallerPrefix(t *testing.T) {
	// SEQUENCE { OID 1.2.3, SEQUENCE { invalid UTF8String(ff) } }
	wire := structureWire(t, "300906022a0330030c01ff")
	original := ValidateBERElement(wire)
	if original == nil {
		t.Fatal("expected preflight error")
	}
	opts := ChildDecodeOptions(nil, "envelope")
	err := DiagnosePreflight(original, wire, opts, "child", func(probeOpts []DecodeOption) error {
		MarkPreflightOpaque(probeOpts, "extType", wire[6:], 5)
		return nil
	})
	var pathErr interface{ ASN1BERPath() string }
	if !errors.As(err, &pathErr) || pathErr.ASN1BERPath() != "envelope.extType.child[0]" {
		t.Fatalf("DiagnosePreflight opaque path with caller prefix = %v, want envelope.extType.child[0]", err)
	}
}
