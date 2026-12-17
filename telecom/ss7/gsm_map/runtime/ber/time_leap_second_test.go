// Code generated from MAP runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/time_leap_second_test.go; SHA-256 1df78857d9570f8c7f3d6867d8b5b43b863cf7e8dfef403ed2504b9700a9ced9.
package ber

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime"
	"github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime/tag"
)

func constructedTimeParts(number int, parts ...string) []byte {
	var body []byte
	for _, part := range parts {
		body = append(body, byte(tag.TagOctetString), byte(len(part)))
		body = append(body, part...)
	}
	out := []byte{byte(0x20 | number), byte(len(body))}
	return append(out, body...)
}

func TestBERGeneralizedTimeLeapSecond(t *testing.T) {
	// Synthetic issue vectors; DER keeps second 60 (X.690 (02/2021) §11.7).
	for _, tc := range []struct {
		wire          string
		utc, ber, der bool
	}{
		{"180f32303136313233313233353936305a", false, true, true},
		{"181332303136313233313233353936302e3530305a", false, true, false},
		{"180f32303136313233313233353935395a", false, true, true},
		{"170d3136313233313233353936305a", true, false, false},
	} {
		wire, err := hex.DecodeString(tc.wire)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateBERElement(wire); (err == nil) != tc.ber {
			t.Errorf("BER %s: %v", tc.wire, err)
		}
		if err := ValidateDEREncodedElement(wire); (err == nil) != tc.der {
			t.Errorf("DER %s: %v", tc.wire, err)
		}
		if tc.utc {
			if _, _, err := DecodeUTCTime(wire); !errors.Is(err, ErrInvalidValue) || !errors.Is(err, runtime.ErrTimeSyntax) {
				t.Errorf("UTC leap second = %v, want ErrInvalidValue and runtime.ErrTimeSyntax", err)
			}
			continue
		}
		g, n, err := DecodeGeneralizedTime(wire)
		if err != nil || n != len(wire) || g.String() != string(wire[2:]) {
			t.Fatalf("typed decode = %q, %d, %v", g, n, err)
		}
		encoded, err := EncodeGeneralizedTime(g)
		if err != nil || !bytes.Equal(encoded, wire) {
			t.Fatalf("BER re-encode = %x, %v", encoded, err)
		}
	}
	for _, text := range []string{"20161231235960Z", "20161231235960.5Z", "20161230123460", "20161230123460,5", "20170101005960+01", "20161231182960.5-0530"} {
		wire := primitiveTime(tag.TagGeneralizedTime, text)
		for _, input := range [][]byte{wire, constructedTimeParts(tag.TagGeneralizedTime, text[:13], text[13:])} {
			if err := ValidateBERElement(input); err != nil {
				t.Fatalf("scanner %q: %v", text, err)
			}
			g, n, err := DecodeGeneralizedTime(input)
			if err != nil || n != len(input) || g.String() != text {
				t.Fatalf("typed %q = %q, %d, %v", text, g, n, err)
			}
		}
		g, err := runtime.ParseGeneralizedTime(text)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := EncodeGeneralizedTime(g)
		if err != nil || !bytes.Equal(encoded, wire) {
			t.Fatalf("lexical BER %q = %x, %v", text, encoded, err)
		}
		canonical, err := g.Canonical()
		if err == nil {
			encoded, err := EncodeGeneralizedTimeDER(g)
			if err != nil || !bytes.Equal(encoded, primitiveTime(tag.TagGeneralizedTime, canonical.String())) || ValidateDEREncodedElement(encoded) != nil {
				t.Fatalf("DER %q = %x, %v", text, encoded, err)
			}
		}
	}
	// Constructed encodings split across fractional and differential boundaries.
	for _, parts := range [][]string{
		{"20161231235960.", "500Z"},
		{"20161231235960.5", "00Z"},
		{"20170101005960+", "0100"},
		{"20170101005960+01", "00"},
		{"20161231182960.", "5-", "05", "30"},
	} {
		want := strings.Join(parts, "")
		wire := constructedTimeParts(tag.TagGeneralizedTime, parts...)
		if err := ValidateBERElement(wire); err != nil {
			t.Fatalf("constructed valid split %v: %v", parts, err)
		}
		g, n, err := DecodeGeneralizedTime(wire)
		if err != nil || n != len(wire) || g.String() != want {
			t.Fatalf("constructed decode %v = %q, %d, %v", parts, g, n, err)
		}
	}
	for _, tc := range []struct {
		number int
		parts  []string
	}{
		{tag.TagGeneralizedTime, []string{"20161231235961Z"}},
		{tag.TagGeneralizedTime, []string{"20161230123461.5"}},
		{tag.TagGeneralizedTime, []string{"20161230123460Z"}},
		{tag.TagGeneralizedTime, []string{"20161231235960+0100"}},
		{tag.TagGeneralizedTime, []string{"20161231235960.", "5+0100"}},
		{tag.TagGeneralizedTime, []string{"20161231235960+", "01", "00"}},
		{tag.TagUTCTime, []string{"161231235960Z"}},
		{tag.TagUTCTime, []string{"161231235960+", "0000"}},
	} {
		text := strings.Join(tc.parts, "")
		inputs := [][]byte{primitiveTime(tc.number, text)}
		if len(tc.parts) > 1 {
			inputs = append(inputs, constructedTimeParts(tc.number, tc.parts...))
		}
		for _, wire := range inputs {
			err := ValidateBERElement(wire)
			if !errors.Is(err, ErrInvalidValue) || !errors.Is(err, runtime.ErrTimeSyntax) {
				t.Errorf("ValidateBERElement(%q, %x) = %v, want ErrInvalidValue and runtime.ErrTimeSyntax", text, wire, err)
			}
			if tc.number == tag.TagGeneralizedTime {
				if _, _, err := DecodeGeneralizedTime(wire); !errors.Is(err, ErrInvalidValue) || !errors.Is(err, runtime.ErrTimeSyntax) {
					t.Errorf("DecodeGeneralizedTime(%q, %x) = %v, want ErrInvalidValue and runtime.ErrTimeSyntax", text, wire, err)
				}
			} else {
				if _, _, err := DecodeUTCTime(wire); !errors.Is(err, ErrInvalidValue) || !errors.Is(err, runtime.ErrTimeSyntax) {
					t.Errorf("DecodeUTCTime(%q, %x) = %v, want ErrInvalidValue and runtime.ErrTimeSyntax", text, wire, err)
				}
			}
			if err := ValidateDEREncodedElement(wire); err == nil {
				t.Errorf("DER accepted %q (%x)", text, wire)
			}
		}
	}
}

func TestBERForbiddenControlsVsInvalidRepertoire(t *testing.T) {
	controlCases := []struct {
		name string
		wire []byte
	}{
		{
			name: "ia5-escape-primitive",
			wire: []byte{byte(tag.TagIA5String), 0x03, 'a', 0x1b, 'b'},
		},
		{
			name: "ia5-escape-constructed-split",
			wire: []byte{byte(0x20 | tag.TagIA5String), 0x07, 0x04, 0x02, 'a', 0x1b, 0x04, 0x01, 'b'},
		},
		{
			name: "bmp-escape-primitive",
			wire: []byte{byte(tag.TagBMPString), 0x06, 0x00, 'a', 0x00, 0x1b, 0x00, 'N'},
		},
		{
			name: "bmp-shift-out-primitive",
			wire: []byte{byte(tag.TagBMPString), 0x04, 0x00, 'a', 0x00, 0x0e},
		},
		{
			name: "universal-escape-primitive",
			wire: []byte{byte(tag.TagUniversalString), 0x0c, 0x00, 0x00, 0x00, 'a', 0x00, 0x00, 0x00, 0x1b, 0x00, 0x00, 0x00, 'N'},
		},
	}
	for _, tc := range controlCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateBERElement(tc.wire)
			if !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("ValidateBERElement = %v, want ErrInvalidValue", err)
			}
			if !strings.Contains(err.Error(), "forbidden code-extension controls") {
				t.Fatalf("ValidateBERElement = %q, want forbidden code-extension controls", err)
			}
		})
	}

	repertoireCases := []struct {
		name     string
		wire     []byte
		wantText string
	}{
		{
			name:     "ia5-high-bit",
			wire:     []byte{byte(tag.TagIA5String), 0x02, 'a', 0x80},
			wantText: "IA5String repertoire",
		},
		{
			name:     "bmp-noncharacter",
			wire:     []byte{byte(tag.TagBMPString), 0x02, 0xff, 0xfe},
			wantText: "BMPString requires whole two-octet values in its repertoire",
		},
		{
			name:     "universal-noncharacter",
			wire:     []byte{byte(tag.TagUniversalString), 0x04, 0x00, 0x00, 0xff, 0xfe},
			wantText: "UniversalString requires whole four-octet values in its repertoire",
		},
	}
	for _, tc := range repertoireCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateBERElement(tc.wire)
			if !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("ValidateBERElement = %v, want ErrInvalidValue", err)
			}
			if !strings.Contains(err.Error(), tc.wantText) || strings.Contains(err.Error(), "forbidden code-extension controls") {
				t.Fatalf("ValidateBERElement = %q, want repertoire error %q", err, tc.wantText)
			}
		})
	}
}
