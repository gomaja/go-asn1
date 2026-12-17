// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/ber/time_leap_second_test.go; SHA-256 f22ec70d2d8d33aed59294ded0bdd4e6c95d5019c608943d69166217ceed1718.
package ber

import (
	"errors"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/tag"
	"strings"
	"testing"
)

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
