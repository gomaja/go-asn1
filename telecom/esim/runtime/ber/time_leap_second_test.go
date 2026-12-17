// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/time_leap_second_test.go; SHA-256 950c4a200f842d566fc54c4a16a7f9990752e88f2d52d00d2a8cb4bfdca97125.
package ber

import (
	"bytes"
	"errors"
	"testing"

	"github.com/gomaja/go-asn1/telecom/esim/runtime"
	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

func TestBERDERGeneralizedTimeLeapSeconds(t *testing.T) {
	validCanonical := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagGeneralizedTime}, []byte("20161231235960Z")))
	validFraction := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagGeneralizedTime}, []byte("20161231235960.5Z")))
	validNonCanon := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagGeneralizedTime}, []byte("20170101005960+0100")))
	validSplit := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagGeneralizedTime, Constructed: true}, append(
		mustEncode(t)(EncodeOctetString([]byte("201612312359"))),
		mustEncode(t)(EncodeOctetString([]byte("60.500Z")))...,
	)))

	for _, wire := range [][]byte{validCanonical, validFraction} {
		if err := ValidateBERElement(wire); err != nil {
			t.Fatalf("ValidateBERElement(%x): %v", wire, err)
		}
		if err := ValidateDEREncodedElement(wire); err != nil {
			t.Fatalf("ValidateDEREncodedElement(%x): %v", wire, err)
		}
		got, n, err := DecodeGeneralizedTime(wire)
		if err != nil || n != len(wire) {
			t.Fatalf("DecodeGeneralizedTime(%x): %v, n=%d", wire, err, n)
		}
		derWire, err := EncodeGeneralizedTimeDER(got)
		if err != nil {
			t.Fatalf("EncodeGeneralizedTimeDER(%q): %v", got, err)
		}
		if !bytes.Equal(derWire, wire) {
			t.Fatalf("DER round-trip = %x, want %x", derWire, wire)
		}
	}

	if err := ValidateBERElement(validNonCanon); err != nil {
		t.Fatalf("ValidateBERElement(offset leap): %v", err)
	}
	if err := ValidateDEREncodedElement(validNonCanon); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("ValidateDEREncodedElement(offset leap) = %v, want ErrInvalidValue", err)
	}
	gotOffset, _, err := DecodeGeneralizedTime(validNonCanon)
	if err != nil {
		t.Fatalf("DecodeGeneralizedTime(offset leap): %v", err)
	}
	derOffset, err := EncodeGeneralizedTimeDER(gotOffset)
	if err != nil {
		t.Fatalf("EncodeGeneralizedTimeDER(offset leap): %v", err)
	}
	if !bytes.Equal(derOffset, validCanonical) {
		t.Fatalf("DER offset leap = %x, want %x", derOffset, validCanonical)
	}

	if err := ValidateBERElement(validSplit); err != nil {
		t.Fatalf("ValidateBERElement(constructed leap): %v", err)
	}
	if err := ValidateDEREncodedElement(validSplit); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("ValidateDEREncodedElement(constructed leap) = %v, want ErrInvalidValue", err)
	}
	gotSplit, _, err := DecodeGeneralizedTime(validSplit)
	if err != nil {
		t.Fatalf("DecodeGeneralizedTime(constructed leap): %v", err)
	}
	derSplit, err := EncodeGeneralizedTimeDER(gotSplit)
	if err != nil || !bytes.Equal(derSplit, validFraction) {
		t.Fatalf("DER split leap = %x, %v, want %x", derSplit, err, validFraction)
	}

	// UTCTime leap second is rejected by both BER and DER.
	utcLeap := mustEncode(t)(EncodeTLV(tag.Tag{Number: tag.TagUTCTime}, []byte("161231235960Z")))
	if err := ValidateBERElement(utcLeap); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("ValidateBERElement(UTCTime leap) = %v, want ErrInvalidValue", err)
	}
	if err := ValidateDEREncodedElement(utcLeap); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("ValidateDEREncodedElement(UTCTime leap) = %v, want ErrInvalidValue", err)
	}
	if _, _, err := DecodeUTCTime(utcLeap); !errors.Is(err, ErrInvalidValue) || !errors.Is(err, runtime.ErrTimeSyntax) {
		t.Fatalf("DecodeUTCTime(leap) = %v, want ErrInvalidValue + ErrTimeSyntax", err)
	}
}
