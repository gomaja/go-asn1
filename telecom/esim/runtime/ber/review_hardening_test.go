// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/review_hardening_test.go; SHA-256 948148b838ef06c5a985dfb017eff833041e2db1438894e6c5b52568e65f6c6f.
package ber

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/gomaja/go-asn1/telecom/esim/runtime"
)

func TestValidatedProofDecodeTLVCapsSiblingSliceCapacity(t *testing.T) {
	// Indefinite SEQUENCE containing two short OCTET STRINGs:
	//   30 80  04 01 41  04 01 42  00 00
	// Appending to the decoded first child value must never mutate the second
	// child's tag or contents in the validated backing buffer.
	wire, err := hex.DecodeString("30800401410401420000")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		opts []DecodeOption
	}{
		{name: "forced-proof", opts: []DecodeOption{ForceGeneratedBERProofForTesting()}},
		{name: "adaptive-proof", opts: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := TrackBERForm(tc.opts)
			owned, err := OwnGeneratedBERInput(bytes.Clone(wire), opts)
			if err != nil {
				t.Fatalf("OwnGeneratedBERInput: %v", err)
			}
			prepared, genOpts, err := PrepareGeneratedBERInput(owned, opts)
			if err != nil {
				t.Fatalf("PrepareGeneratedBERInput: %v", err)
			}
			_, seqTotal, seqContent, err := DecodeTLV(prepared, genOpts...)
			if err != nil {
				t.Fatalf("DecodeTLV(outer): %v", err)
			}
			if seqTotal != len(wire) {
				t.Fatalf("outer total = %d, want %d", seqTotal, len(wire))
			}
			if cap(seqContent) != len(seqContent) {
				t.Fatalf("outer content cap = %d, len = %d; want cap == len", cap(seqContent), len(seqContent))
			}

			_, n1, val1, err := DecodeTLV(seqContent, genOpts...)
			if err != nil {
				t.Fatalf("DecodeTLV(child1): %v", err)
			}
			if !bytes.Equal(val1, []byte{0x41}) {
				t.Fatalf("child1 value = %x, want 41", val1)
			}
			if cap(val1) != len(val1) {
				t.Fatalf("child1 cap = %d, len = %d; want cap == len (must not expose sibling bytes)", cap(val1), len(val1))
			}

			// Mutating an appended slice derived from val1 must allocate a fresh
			// backing array and leave sibling bytes completely untouched.
			_ = append(val1, 0xff, 0xfe, 0xfd)

			_, n2, val2, err := DecodeTLV(seqContent[n1:], genOpts...)
			if err != nil {
				t.Fatalf("DecodeTLV(child2): %v", err)
			}
			if n1+n2 != len(seqContent) || !bytes.Equal(val2, []byte{0x42}) {
				t.Fatalf("child2 after append to child1 = (%d, %x), want (3, 42)", n2, val2)
			}
			if cap(val2) != len(val2) {
				t.Fatalf("child2 cap = %d, len = %d; want cap == len", cap(val2), len(val2))
			}
		})
	}
}

func TestDecodeTLVIndefiniteMaxWorkCountsHeaderAndEOC(t *testing.T) {
	cases := []struct {
		name  string
		hex   string
		exact int
	}{
		{name: "definite-seq-null", hex: "30020500", exact: 4},
		{name: "indefinite-seq-null", hex: "308005000000", exact: 6},
		{name: "indefinite-empty", hex: "30800000", exact: 4},
		{name: "nested-indefinite", hex: "30803080050000000000", exact: 10},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.hex)
			if err != nil {
				t.Fatal(err)
			}
			if len(wire) != tc.exact {
				t.Fatalf("fixture len = %d, want %d", len(wire), tc.exact)
			}
			// Exact limit must succeed.
			_, total, _, err := DecodeTLV(wire, WithDecodeLimits(DecodeLimits{MaxWork: tc.exact}))
			if err != nil || total != tc.exact {
				t.Fatalf("MaxWork=%d got total=%d err=%v, want total=%d nil", tc.exact, total, err, tc.exact)
			}
			// One byte under limit and much smaller limits must fail with ErrResourceLimit.
			for _, limit := range []int{tc.exact - 1, 2, 1} {
				_, _, _, err := DecodeTLV(wire, WithDecodeLimits(DecodeLimits{MaxWork: limit}))
				if !errors.Is(err, ErrResourceLimit) {
					t.Fatalf("MaxWork=%d got err=%v, want ErrResourceLimit", limit, err)
				}
			}
		})
	}
}

func TestViolationRuleRefAttributionExact(t *testing.T) {
	t.Run("size-constraint", func(t *testing.T) {
		err := CheckDecodedLength(nil, "payload", "SIZE (1..4)", 8)
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("err = %v, want *ValidationError", err)
		}
		want := RuleRef{Document: "ITU-T X.680", Edition: "02/2021", Clause: "51.5"}
		if ve.Rule != want || ve.Kind != ASN1Constraint || ve.Path != "payload" {
			t.Fatalf("got rule=%+v kind=%v path=%q, want rule=%+v kind=%v path=%q", ve.Rule, ve.Kind, ve.Path, want, ASN1Constraint, "payload")
		}
	})

	t.Run("ia5-escape-decode-and-encode", func(t *testing.T) {
		want := RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.23.5.3"}
		// Decode IA5String containing ESC (0x1b) under tolerant reporting.
		wire := []byte{0x16, 0x02, 0x1b, 0x41}
		var reports ViolationLog
		_, _, err := DecodeString(wire, 22, WithTolerance(&reports))
		if err != nil {
			t.Fatalf("tolerant DecodeString(IA5): %v", err)
		}
		if got := reports.Snapshot(); len(got) != 1 || got[0].Rule != want {
			t.Fatalf("decode IA5 escape reports = %+v, want 1 report with rule %+v", got, want)
		}

		var encReports ViolationLog
		if err := CheckEncodedIA5Controls([]EncodeOption{WithTolerance(&encReports)}, "host", "\x1bA"); err != nil {
			t.Fatalf("tolerant CheckEncodedIA5Controls: %v", err)
		}
		if got := encReports.Snapshot(); len(got) != 1 || got[0].Rule != want || got[0].Path != "host" {
			t.Fatalf("encode IA5 escape reports = %+v, want 1 report at host with rule %+v", got, want)
		}
	})

	t.Run("utf8-invalid-and-noncharacter", func(t *testing.T) {
		var reports ViolationLog
		// Invalid UTF-8 byte 0xff followed by permanently reserved noncharacter U+FDD0 (ef b7 90).
		wire := []byte{0x0c, 0x04, 0xff, 0xef, 0xb7, 0x90}
		_, _, err := DecodeString(wire, 12, WithTolerance(&reports))
		if err != nil {
			t.Fatalf("tolerant UTF8String decode: %v", err)
		}
		wantUTF8 := RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.23.10"}
		wantNonChar := RuleRef{Document: "ISO/IEC 10646", Edition: "2003", Clause: "7 a), 8"}
		got := reports.Snapshot()
		if len(got) != 2 || got[0].Rule != wantUTF8 || got[1].Rule != wantNonChar {
			t.Fatalf("UTF8String decode reports = %+v, want [%+v, %+v]", got, wantUTF8, wantNonChar)
		}
	})

	t.Run("explicit-sequence-order-and-set-tag-rules", func(t *testing.T) {
		seqRule := RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.9.2-8.9.3"}
		err := CheckDecodedRule(nil, seqRule, "ExtData_[0]", "SEQUENCE component order (X.690 (02/2021) §§8.9.2–8.9.3)", "[0]")
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Rule != seqRule || ve.Path != "ExtData_[0]" {
			t.Fatalf("sequence order err = %v (%+v), want rule %+v", err, ve, seqRule)
		}
		setRule := RuleRef{Document: "ITU-T X.680", Edition: "02/2021", Clause: "27.3, 52.7.3"}
		var encReports ViolationLog
		if err := CheckEncodedRule([]EncodeOption{WithTolerance(&encReports)}, setRule, "ExtData_[1]", "SET component tags (X.680 (02/2021) §§27.3, 52.7.3)", "[1]"); err != nil {
			t.Fatalf("tolerant SET rule: %v", err)
		}
		got := encReports.Snapshot()
		if len(got) != 1 || got[0].Rule != setRule || got[0].Path != "ExtData_[1]" {
			t.Fatalf("SET rule reports = %+v, want rule %+v", got, setRule)
		}
	})
}

func TestReplayComparatorTimeTypesMatchOracle(t *testing.T) {
	u1, err := runtime.ParseUTCTime("261217120000Z")
	if err != nil {
		t.Fatal(err)
	}
	u2, err := runtime.ParseUTCTime("261217120001Z")
	if err != nil {
		t.Fatal(err)
	}
	g1, err := runtime.ParseGeneralizedTime("20261217120000Z")
	if err != nil {
		t.Fatal(err)
	}
	g2, err := runtime.ParseGeneralizedTime("20261217120001Z")
	if err != nil {
		t.Fatal(err)
	}
	type timeRecord struct {
		U    runtime.UTCTime
		G    runtime.GeneralizedTime
		OptU *runtime.UTCTime         `asn1:"optional"`
		OptG *runtime.GeneralizedTime `asn1:"optional"`
	}
	cmp := func(a, b *timeRecord, nodes *BERReplayComparisons) BERReplayVerdict {
		return CompareBERReplayRoot(a, b, nodes, func(a, b *timeRecord, depth int, accessible bool, _ *BERReplayComparisons) BERReplayVerdict {
			r := BERReplayEqual
			r = MergeBERReplayVerdict(r, CompareBERReplayFieldUTCTime(a.U, b.U, depth, accessible), true)
			if r == BERReplayDifferent {
				return BERReplayDifferent
			}
			r = MergeBERReplayVerdict(r, CompareBERReplayFieldGeneralizedTime(a.G, b.G, depth, accessible), true)
			if r == BERReplayDifferent {
				return BERReplayDifferent
			}
			r = MergeBERReplayVerdict(r, CompareBERReplayFieldPtrUTCTime(a.OptU, b.OptU, depth, accessible, true), true)
			if r == BERReplayDifferent {
				return BERReplayDifferent
			}
			r = MergeBERReplayVerdict(r, CompareBERReplayFieldPtrGeneralizedTime(a.OptG, b.OptG, depth, accessible, true), true)
			return r
		})
	}
	u1Copy, g1Copy := u1, g1
	base := &timeRecord{U: u1, G: g1, OptU: &u1, OptG: &g1}
	same := &timeRecord{U: u1, G: g1, OptU: &u1Copy, OptG: &g1Copy}
	diffU := &timeRecord{U: u2, G: g1, OptU: &u1Copy, OptG: &g1Copy}
	diffG := &timeRecord{U: u1, G: g2, OptU: &u1Copy, OptG: &g1Copy}
	nilOpt := &timeRecord{U: u1, G: g1, OptU: nil, OptG: &g1Copy}
	for _, tc := range []struct {
		name string
		b    *timeRecord
		want BERReplayVerdict
	}{
		{"equal", same, BERReplayEqual},
		{"diff-utc", diffU, BERReplayDifferent},
		{"diff-gen", diffG, BERReplayDifferent},
		{"opt-presence", nilOpt, BERReplayDifferent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckBERReplayComparatorForTesting(base, tc.b, cmp); err != nil {
				t.Fatalf("oracle mismatch: %v", err)
			}
			if got := cmp(base, tc.b, nil); got != tc.want {
				t.Fatalf("got verdict %d, want %d", got, tc.want)
			}
		})
	}
}

func TestStrictValidationErrorBoundsAndRecordsObservedValueLength(t *testing.T) {
	longVal := string(bytes.Repeat([]byte("A"), MaxObservedValueBytes+25))
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"strict decode", CheckDecodedValue(nil, "field", "test", longVal)},
		{"strict encode", CheckEncodedValue(nil, "field", "test", longVal)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ve *ValidationError
			if !errors.As(tc.err, &ve) {
				t.Fatalf("err = %v (%T), want *ValidationError", tc.err, tc.err)
			}
			if ve.ObservedValueLength != len(longVal) {
				t.Fatalf("ObservedValueLength = %d, want %d", ve.ObservedValueLength, len(longVal))
			}
			if len(ve.ObservedValue) != MaxObservedValueBytes {
				t.Fatalf("len(ObservedValue) = %d, want cap %d", len(ve.ObservedValue), MaxObservedValueBytes)
			}
		})
	}
}
