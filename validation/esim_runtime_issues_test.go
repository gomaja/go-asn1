package validation

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"

	esimruntime "github.com/gomaja/go-asn1/telecom/esim/runtime"
	esimber "github.com/gomaja/go-asn1/telecom/esim/runtime/ber"
	esimtag "github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
	"github.com/gomaja/go-asn1/telecom/esim/sgp22"
	"github.com/gomaja/go-asn1/telecom/esim/sgp32"
	"github.com/gomaja/go-asn1/telecom/ss7/gsm_map"
	mapber "github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime/ber"
	maptag "github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime/tag"
	tcapber "github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/ber"
	tcaptag "github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/tag"
)

const esimUTF8Constraint = "UTF8String shortest-form UTF-8 scalar text (X.690 (02/2021) §8.23.10)"

// go-asn1 #175: ValidateDEREncodedElement in the eSIM runtime/ber must
// refuse a universal SET whose components satisfy neither SET ascending tag
// order (X.690 (02/2021) §10.3; X.680 §8.6) nor SET OF ascending octet order
// (X.690 §11.6). End-to-end eSIM opaque values preserve received BER on exact
// replay while MarshalDER and WithoutBERReplay refuse invalid universal SETs.
func TestESIMBERDERRefusesUniversalSetInNeitherOrder(t *testing.T) {
	for _, tc := range []struct {
		hex   string
		valid bool
	}{
		{"3106020102020101", false}, // equal tags, descending octets
		{"31060201010101ff", false}, // descending tags and descending octets
		{"3106020101020102", true},  // sorted SET OF
		{"31060101ff020101", true},  // ascending tags
	} {
		data := mustHex(t, tc.hex)
		err := esimber.ValidateDEREncodedElement(data)
		if (err == nil) != tc.valid {
			t.Fatalf("%s: ValidateDEREncodedElement = %v, want valid=%v", tc.hex, err, tc.valid)
		}
		if !tc.valid && !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("%s: ValidateDEREncodedElement = %v, want ErrInvalidValue", tc.hex, err)
		}

		// End-to-end eSIM Attribute carrying the universal SET as an opaque AttributeValue:
		// SEQUENCE { OID 1.2.3 (06 02 2a 03), SET OF ANY { <set> } }
		// SET wrapper length = len(data) = 8 -> 31 08 <data>; SEQUENCE length = 4 + 10 = 14 (0x0e).
		wire := append(mustHex(t, "300e06022a033108"), data...)
		var attr sgp22.Attribute
		if err := attr.UnmarshalBER(wire); err != nil {
			t.Fatalf("%s: sgp22.Attribute UnmarshalBER = %v", tc.hex, err)
		}
		if replay, err := attr.MarshalBER(); err != nil || !bytes.Equal(replay, wire) {
			t.Fatalf("%s: sgp22.Attribute BER replay = %x, %v; want %x", tc.hex, replay, err, wire)
		}
		if derOut, err := attr.MarshalDER(); (err == nil) != tc.valid {
			t.Fatalf("%s: decoded sgp22.Attribute MarshalDER = %x, %v; want valid=%v", tc.hex, derOut, err, tc.valid)
		} else if !tc.valid && !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("%s: decoded sgp22.Attribute MarshalDER = %v, want ErrInvalidValue", tc.hex, err)
		}
		if out, err := attr.MarshalBER(esimber.WithoutBERReplay()); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("%s: decoded sgp22.Attribute MarshalBER(WithoutBERReplay) = %x, %v; want ErrInvalidValue", tc.hex, out, err)
		}

		// Fresh opaque AttributeValues: ordinary BER encoding preserves the SET,
		// DER encoding refuses non-DER universal SETs, and WithoutBERReplay refuses
		// all present opaque open values (including valid DER controls).
		freshValues := sgp22.AttributeValues{Values: []sgp22.AttributeValue{{Bytes: append([]byte(nil), data...)}}}
		fresh := sgp22.Attribute{
			Type:   esimruntime.MustObjectIdentifier("1.2.3"),
			Values: &freshValues,
		}
		if berOut, err := fresh.MarshalBER(); err != nil || !bytes.Equal(berOut, wire) {
			t.Fatalf("%s: fresh sgp22.Attribute MarshalBER = %x, %v; want %x", tc.hex, berOut, err, wire)
		}
		if derOut, err := fresh.MarshalDER(); (err == nil) != tc.valid {
			t.Fatalf("%s: fresh sgp22.Attribute MarshalDER = %x, %v; want valid=%v", tc.hex, derOut, err, tc.valid)
		} else if !tc.valid && !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("%s: fresh sgp22.Attribute MarshalDER = %v, want ErrInvalidValue", tc.hex, err)
		}
		if out, err := fresh.MarshalBER(esimber.WithoutBERReplay()); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("%s: fresh sgp22.Attribute MarshalBER(WithoutBERReplay) = %x, %v; want ErrInvalidValue", tc.hex, out, err)
		}
	}
}

// go-asn1 #176: Tolerance records for invalid UTF8String carry the exact
// element path, and nested open values record one violation per invalid element.
func TestInvalidUTF8StringTolerancePathAndSingleReport(t *testing.T) {
	t.Run("gsm_map LCSCancelDeferredLocationArg", func(t *testing.T) {
		var log mapber.ViolationLog
		var arg gsm_map.LCSCancelDeferredLocationArg
		if err := arg.UnmarshalBER(mustHex(t, "30068001018201ff"), mapber.WithTolerance(&log)); err != nil {
			t.Fatalf("tolerant decode: %v", err)
		}
		records := log.Snapshot()
		if len(records) != 1 || records[0].Path != "h-gmlc-callBackUri" || !strings.Contains(records[0].Constraint, "8.23.10") {
			t.Fatalf("records = %+v, want 1 §8.23.10 record at h-gmlc-callBackUri", records)
		}
	})

	t.Run("gsm_map PrivateExtension standalone", func(t *testing.T) {
		var log mapber.ViolationLog
		var ext gsm_map.PrivateExtension
		if err := ext.UnmarshalBER(mustHex(t, "300706022a030c01ff"), mapber.WithTolerance(&log)); err != nil {
			t.Fatalf("tolerant decode: %v", err)
		}
		records := log.Snapshot()
		if len(records) != 1 || records[0].Path != "extType" || !strings.Contains(records[0].Constraint, "8.23.10") {
			t.Fatalf("records = %+v, want 1 §8.23.10 record at extType", records)
		}
	})

	t.Run("gsm_map ExtensionContainer nested open value", func(t *testing.T) {
		var log mapber.ViolationLog
		var container gsm_map.ExtensionContainer
		if err := container.UnmarshalBER(mustHex(t, "300ba009300706022a030c01ff"), mapber.WithTolerance(&log)); err != nil {
			t.Fatalf("tolerant decode: %v", err)
		}
		records := log.Snapshot()
		if len(records) != 1 || records[0].Path != "privateExtensionList.element[0].extType" || !strings.Contains(records[0].Constraint, "8.23.10") {
			t.Fatalf("records = %+v, want 1 §8.23.10 record at privateExtensionList.element[0].extType", records)
		}
	})

	t.Run("sgp22 UpdateMetadataRequest implicit UTF8String", func(t *testing.T) {
		// UpdateMetadataRequest ::= [42] SEQUENCE { serviceProviderName [17] IMPLICIT UTF8String OPTIONAL, ... }
		// Tag [CONTEXT 42 CONSTRUCTED] = bf 2a; [17 PRIMITIVE] = 91 01 ff.
		wire := mustHex(t, "bf2a039101ff")
		var strict sgp22.UpdateMetadataRequest
		if err := strict.UnmarshalBER(wire); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("strict decode = %v, want ErrInvalidValue", err)
		}
		var log esimber.ViolationLog
		var tolerant sgp22.UpdateMetadataRequest
		if err := tolerant.UnmarshalBER(wire, esimber.WithTolerance(&log)); err != nil {
			t.Fatalf("tolerant decode: %v", err)
		}
		records := log.Snapshot()
		if len(records) != 1 || records[0].Path != "serviceProviderName" || records[0].Constraint != esimUTF8Constraint {
			t.Fatalf("records = %+v, want 1 record at serviceProviderName with %q", records, esimUTF8Constraint)
		}
	})

	t.Run("sgp22 Attribute nested open value", func(t *testing.T) {
		// Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
		// 30 09  06 02 2a 03  31 03 0c 01 ff
		wire := mustHex(t, "300906022a0331030c01ff")
		var strict sgp22.Attribute
		if err := strict.UnmarshalBER(wire); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("strict decode = %v, want ErrInvalidValue", err)
		}
		var log esimber.ViolationLog
		var tolerant sgp22.Attribute
		if err := tolerant.UnmarshalBER(wire, esimber.WithTolerance(&log)); err != nil {
			t.Fatalf("tolerant decode: %v", err)
		}
		records := log.Snapshot()
		if len(records) != 1 || records[0].Path != "values.element[0]" || records[0].Constraint != esimUTF8Constraint {
			t.Fatalf("records = %+v, want 1 record at values.element[0] with %q", records, esimUTF8Constraint)
		}
	})

	t.Run("sgp32 ProfileDownloadData implicit UTF8String", func(t *testing.T) {
		// ProfileDownloadData ::= CHOICE { activationCode [0] IMPLICIT UTF8String (SIZE (0..255)), ... }
		wire := mustHex(t, "8001ff")
		var strict sgp32.ProfileDownloadData
		if err := strict.UnmarshalBER(wire); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("strict decode = %v, want ErrInvalidValue", err)
		}
		var log esimber.ViolationLog
		var tolerant sgp32.ProfileDownloadData
		if err := tolerant.UnmarshalBER(wire, esimber.WithTolerance(&log)); err != nil {
			t.Fatalf("tolerant decode: %v", err)
		}
		records := log.Snapshot()
		if len(records) != 1 || records[0].Path != "activationCode" || records[0].Constraint != esimUTF8Constraint {
			t.Fatalf("records = %+v, want 1 record at activationCode with %q", records, esimUTF8Constraint)
		}
	})
}

// go-asn1 #179: ParseUTCTime preserves the parsed offset across century shifts
// even when local time is Europe/Paris (DST in 2050, no DST in 1950).
func TestUTCTimeCenturyShiftInEuropeParis(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Fatalf("LoadLocation(Europe/Paris): %v", err)
	}
	origLocal := time.Local
	time.Local = paris
	t.Cleanup(func() { time.Local = origLocal })

	got, err := esimruntime.ParseUTCTime("500601003000+0200")
	if err != nil {
		t.Fatalf("ParseUTCTime: %v", err)
	}
	gotTime, err := got.Time()
	if err != nil {
		t.Fatalf("got.Time(): %v", err)
	}
	want := time.Date(1950, 6, 1, 0, 30, 0, 0, time.FixedZone("", 2*3600))
	if !gotTime.Equal(want) {
		t.Fatalf("ParseUTCTime(\"500601003000+0200\").Time() = %v, want %v", gotTime, want)
	}
}

// go-asn1 #182: Strict BER, WithoutBERReplay(), and DER encoding refuse
// invalid UTF-8 in UTF8String; tolerant encoding emits the octets and records
// the violation (X.690 (02/2021) §8.23.10).
func TestBEREncodingRefusesInvalidUTF8String(t *testing.T) {
	bad := "\xff"

	t.Run("gsm_map implicit UTF8String", func(t *testing.T) {
		arg := gsm_map.LCSCancelDeferredLocationArg{
			ReferenceNumberExt: []byte{0x01},
			HGmlcCallBackUri:   bad,
		}
		if _, err := arg.MarshalBER(); !errors.Is(err, mapber.ErrInvalidValue) {
			t.Fatalf("MarshalBER = %v, want ErrInvalidValue", err)
		}
		if _, err := arg.MarshalBER(mapber.WithoutBERReplay()); !errors.Is(err, mapber.ErrInvalidValue) {
			t.Fatalf("MarshalBER(WithoutBERReplay) = %v, want ErrInvalidValue", err)
		}
		if _, err := arg.MarshalDER(); !errors.Is(err, mapber.ErrInvalidValue) {
			t.Fatalf("MarshalDER = %v, want ErrInvalidValue", err)
		}
		var log mapber.ViolationLog
		out, err := arg.MarshalBER(mapber.WithTolerance(&log))
		if err != nil || !bytes.Equal(out, mustHex(t, "30068001018201ff")) {
			t.Fatalf("tolerant MarshalBER = %x, %v; want 30068001018201ff", out, err)
		}
		if records := log.Snapshot(); len(records) != 1 || records[0].Path != "h-gmlc-callBackUri" || !strings.Contains(records[0].Constraint, "8.23.10") {
			t.Fatalf("tolerant MarshalBER records = %+v, want 1 §8.23.10 record at h-gmlc-callBackUri", records)
		}
	})

	t.Run("sgp22 DisplayText untagged UTF8String", func(t *testing.T) {
		dt := sgp22.DisplayText{
			Choice:     sgp22.DisplayTextChoiceUtf8String,
			Utf8String: &bad,
		}
		if _, err := dt.MarshalBER(); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalBER = %v, want ErrInvalidValue", err)
		}
		if _, err := dt.MarshalBER(esimber.WithoutBERReplay()); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalBER(WithoutBERReplay) = %v, want ErrInvalidValue", err)
		}
		if _, err := dt.MarshalDER(); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalDER = %v, want ErrInvalidValue", err)
		}
		var log esimber.ViolationLog
		out, err := dt.MarshalBER(esimber.WithTolerance(&log))
		if err != nil || !bytes.Equal(out, mustHex(t, "0c01ff")) {
			t.Fatalf("tolerant MarshalBER = %x, %v; want 0c01ff", out, err)
		}
		if records := log.Snapshot(); len(records) != 1 || records[0].Path != "utf8String" || records[0].Constraint != esimUTF8Constraint {
			t.Fatalf("tolerant MarshalBER records = %+v, want 1 record at utf8String with %q", records, esimUTF8Constraint)
		}
	})

	t.Run("sgp22 UpdateMetadataRequest implicit UTF8String", func(t *testing.T) {
		req := sgp22.UpdateMetadataRequest{ServiceProviderName: &bad}
		if _, err := req.MarshalBER(); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalBER = %v, want ErrInvalidValue", err)
		}
		if _, err := req.MarshalBER(esimber.WithoutBERReplay()); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalBER(WithoutBERReplay) = %v, want ErrInvalidValue", err)
		}
		if _, err := req.MarshalDER(); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalDER = %v, want ErrInvalidValue", err)
		}
		var log esimber.ViolationLog
		out, err := req.MarshalBER(esimber.WithTolerance(&log))
		if err != nil || !bytes.Equal(out, mustHex(t, "bf2a039101ff")) {
			t.Fatalf("tolerant MarshalBER = %x, %v; want bf2a039101ff", out, err)
		}
		if records := log.Snapshot(); len(records) != 1 || records[0].Path != "serviceProviderName" || records[0].Constraint != esimUTF8Constraint {
			t.Fatalf("tolerant MarshalBER records = %+v, want 1 record at serviceProviderName with %q", records, esimUTF8Constraint)
		}
	})

	t.Run("sgp32 ProfileDownloadData implicit UTF8String", func(t *testing.T) {
		pdd := sgp32.NewProfileDownloadDataActivationCode(bad)
		if _, err := pdd.MarshalBER(); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalBER = %v, want ErrInvalidValue", err)
		}
		if _, err := pdd.MarshalBER(esimber.WithoutBERReplay()); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalBER(WithoutBERReplay) = %v, want ErrInvalidValue", err)
		}
		if _, err := pdd.MarshalDER(); !errors.Is(err, esimber.ErrInvalidValue) {
			t.Fatalf("MarshalDER = %v, want ErrInvalidValue", err)
		}
		var log esimber.ViolationLog
		out, err := pdd.MarshalBER(esimber.WithTolerance(&log))
		if err != nil || !bytes.Equal(out, mustHex(t, "8001ff")) {
			t.Fatalf("tolerant MarshalBER = %x, %v; want 8001ff", out, err)
		}
		if records := log.Snapshot(); len(records) != 1 || records[0].Path != "activationCode" || records[0].Constraint != esimUTF8Constraint {
			t.Fatalf("tolerant MarshalBER records = %+v, want 1 record at activationCode with %q", records, esimUTF8Constraint)
		}
	})
}

// go-asn1 #247: ValidateBERElement checks REAL contents per X.690 (02/2021)
// §8.5 without applying DER-only §11.3 canonical rules.
func TestESIMBERValidateRealContents(t *testing.T) {
	for _, tc := range []struct {
		hex      string
		berValid bool
		derValid bool
	}{
		{"0903b00001", false, false}, // reserved binary base bits 11 (§8.5.7.2)
		{"090183", false, false},     // truncated exponent length (§8.5.7.4 d)
		{"090100", false, false},     // reserved decimal NR bits 000000 (§8.5.8)
		{"090144", false, false},     // reserved special value 0x44 (§8.5.9)
		{"090140", true, true},       // PLUS-INFINITY
		{"0903800001", true, true},   // binary 1 * 2^0
		{"0903900001", true, false},  // binary base 8 (valid BER, non-DER §11.3.1)
	} {
		data := mustHex(t, tc.hex)
		if err := esimber.ValidateBERElement(data); (err == nil) != tc.berValid {
			t.Fatalf("%s: ValidateBERElement = %v, want valid=%v", tc.hex, err, tc.berValid)
		}
		if err := esimber.ValidateDERElement(data); (err == nil) != tc.derValid {
			t.Fatalf("%s: ValidateDERElement = %v, want valid=%v", tc.hex, err, tc.derValid)
		}
	}
}

// go-asn1 #264: ValidateBERElement and ValidateDEREncodedElement in the eSIM
// runtime/ber reject restricted strings of wrong length or outside their
// alphabets and invalid BER time contents (X.690 §§8.23.3-8.23.8, 8.25).
func TestESIMBERValidateRestrictedStringsAndTimes(t *testing.T) {
	for _, tc := range []struct {
		hex   string
		valid bool
	}{
		{"1e0100", false},                         // BMPString 1 octet
		{"1e03004100", false},                     // BMPString 3 octets
		{"1e02d800", false},                       // BMPString lone surrogate
		{"1c03000000", false},                     // UniversalString 3 octets
		{"1c0400110000", false},                   // UniversalString > U+10FFFF
		{"120141", false},                         // NumericString 'A'
		{"130121", false},                         // PrintableString '!'
		{"1601ff", false},                         // IA5String 0xff
		{"1a011f", false},                         // VisibleString 0x1f
		{"1701ff", false},                         // UTCTime 0xff
		{"170d3236313330353132303030305a", false}, // UTCTime month 13
		{"1801ff", false},                         // GeneralizedTime 0xff
		{"0c01ff", false},                         // UTF8String 0xff
		{"1e020041", true},                        // BMPString 'A'
		{"1c0400000041", true},                    // UniversalString 'A'
	} {
		data := mustHex(t, tc.hex)
		if err := esimber.ValidateBERElement(data); (err == nil) != tc.valid {
			t.Fatalf("%s: ValidateBERElement = %v, want valid=%v", tc.hex, err, tc.valid)
		}
		if err := esimber.ValidateDEREncodedElement(data); (err == nil) != tc.valid {
			t.Fatalf("%s: ValidateDEREncodedElement = %v, want valid=%v", tc.hex, err, tc.valid)
		}
	}
}

// go-asn1 #286: LinearEncoder.Append with indefinite tag override refuses
// primitive children (X.690 (02/2021) §§8.1.3.2 a), 8.1.3.6) and BeginDERSet
// refuses pending indefinite overrides (§10.1) across eSIM, TCAP, and MAP.
func TestLinearEncoderIndefiniteOverrideGuardsAcrossRuntimes(t *testing.T) {
	primitive := []byte{0x04, 0x01, 0xaa}
	constructed := []byte{0x30, 0x03, 0x04, 0x01, 0xaa}
	wantConstructed := mustHex(t, "a1800401aa0000")

	if _, err := esimber.EncodeLinear(func(e *esimber.LinearEncoder) error {
		e.OverrideNextTag(esimtag.Tag{Class: esimtag.ClassContextSpecific, Number: 1}, true)
		e.Append(primitive)
		return nil
	}); !errors.Is(err, esimber.ErrInvalidValue) {
		t.Fatalf("esim ber primitive indefinite override = %v, want ErrInvalidValue", err)
	}
	if out, err := esimber.EncodeLinear(func(e *esimber.LinearEncoder) error {
		e.OverrideNextTag(esimtag.Tag{Class: esimtag.ClassContextSpecific, Number: 1}, true)
		e.Append(constructed)
		return nil
	}); err != nil || !bytes.Equal(out, wantConstructed) {
		t.Fatalf("esim ber constructed indefinite override = %x, %v; want %x", out, err, wantConstructed)
	}
	if _, err := esimber.EncodeLinear(func(e *esimber.LinearEncoder) error {
		e.OverrideNextTag(esimtag.Tag{Class: esimtag.ClassContextSpecific, Number: 1}, true)
		f := e.BeginDERSet(esimtag.Tag{Class: esimtag.ClassUniversal, Number: esimtag.TagSet})
		return e.End(f)
	}); !errors.Is(err, esimber.ErrInvalidValue) {
		t.Fatalf("esim ber BeginDERSet indefinite override = %v, want ErrInvalidValue", err)
	}

	if _, err := tcapber.EncodeLinear(func(e *tcapber.LinearEncoder) error {
		e.OverrideNextTag(tcaptag.Tag{Class: tcaptag.ClassContextSpecific, Number: 1}, true)
		e.Append(primitive)
		return nil
	}); !errors.Is(err, tcapber.ErrInvalidValue) {
		t.Fatalf("tcap ber primitive indefinite override = %v, want ErrInvalidValue", err)
	}
	if _, err := mapber.EncodeLinear(func(e *mapber.LinearEncoder) error {
		e.OverrideNextTag(maptag.Tag{Class: maptag.ClassContextSpecific, Number: 1}, true)
		e.Append(primitive)
		return nil
	}); !errors.Is(err, mapber.ErrInvalidValue) {
		t.Fatalf("map ber primitive indefinite override = %v, want ErrInvalidValue", err)
	}
}

// Verify owned eSIM BER length encoding contracts (X.690 (02/2021) §§8.1.3.4–8.1.3.6):
// EncodeLength rejects negative inputs by returning nil, EncodeLengthChecked returns
// ErrInvalidValue on negative inputs, and EncodeIndefiniteLength emits 0x80.
func TestESIMBEREncodeLengthIndefiniteAndChecked(t *testing.T) {
	for _, negative := range []int{-1, -128} {
		if got := esimber.EncodeLength(negative); got != nil {
			t.Fatalf("EncodeLength(%d) = %x, want nil", negative, got)
		}
		if got, err := esimber.EncodeLengthChecked(negative); !errors.Is(err, esimber.ErrInvalidValue) || got != nil {
			t.Fatalf("EncodeLengthChecked(%d) = %x, %v; want nil, ErrInvalidValue", negative, got, err)
		}
	}

	indef := esimber.EncodeIndefiniteLength()
	if !bytes.Equal(indef, []byte{0x80}) {
		t.Fatalf("EncodeIndefiniteLength() = %x, want 80", indef)
	}
	if length, indefinite, n, err := esimber.DecodeLength(indef); err != nil || length != 0 || !indefinite || n != 1 {
		t.Fatalf("DecodeLength(80) = %d, %v, %d, %v; want 0, true, 1, nil", length, indefinite, n, err)
	}

	for _, length := range []int{0, 127, 128, 256, 65536} {
		unchecked := esimber.EncodeLength(length)
		checked, err := esimber.EncodeLengthChecked(length)
		if err != nil {
			t.Fatalf("EncodeLengthChecked(%d) unexpected error: %v", length, err)
		}
		if !bytes.Equal(unchecked, checked) {
			t.Fatalf("length %d: EncodeLength=%x != EncodeLengthChecked=%x", length, unchecked, checked)
		}
		decoded, indefinite, n, err := esimber.DecodeLength(checked)
		if err != nil || decoded != length || indefinite || n != len(checked) {
			t.Fatalf("DecodeLength(%x) = %d, %v, %d, %v; want %d, false, %d, nil", checked, decoded, indefinite, n, err, length, len(checked))
		}
	}
}
