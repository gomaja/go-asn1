// Code generated from S1AP runtime source. DO NOT EDIT.

// Runtime source: runtime/time_leap_second_test.go; SHA-256 b1797e5b9c19aaa3be5309811ce3568fbb092c49cee1df0fc219c3bd4cf80b88.
package runtime

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// X.680 (02/2021) §46.3 imports ISO 8601's positive leap second;
// X.690 (02/2021) §11.7 canonicalizes its zone without changing second 60;
// ITU-R TF.460-6 Annex 1 §§2.1–2.2 constrains UTC leap seconds to 23:59:60 UTC
// on the last day of a UTC month.
func TestGeneralizedTimeLeapSecond(t *testing.T) {
	for _, tc := range []struct {
		text, canonical string
		zone            TimeZoneKind
		offset, digits  int
	}{
		{"20161231235960Z", "20161231235960Z", TimeZoneUTC, 0, 0},
		{"20150630235960Z", "20150630235960Z", TimeZoneUTC, 0, 0},
		{"20000229235960Z", "20000229235960Z", TimeZoneUTC, 0, 0},
		{"20161231235960.500Z", "20161231235960.5Z", TimeZoneUTC, 0, 3},
		{"20161231235960,500Z", "20161231235960.5Z", TimeZoneUTC, 0, 3},
		{"20161231235960,000Z", "20161231235960Z", TimeZoneUTC, 0, 3},
		{"20161231235960.1234567890123Z", "20161231235960.1234567890123Z", TimeZoneUTC, 0, 13},
		{"20170101005960+0100", "20161231235960Z", TimeZoneOffset, 60, 0},
		{"20170101052960+0530", "20161231235960Z", TimeZoneOffset, 330, 0},
		{"20170101005960+01", "20161231235960Z", TimeZoneOffset, 60, 0},
		{"20170301005960+01", "20170228235960Z", TimeZoneOffset, 60, 0},
		{"20160301005960+0100", "20160229235960Z", TimeZoneOffset, 60, 0},
		{"20160101005960.5+0100", "20151231235960.5Z", TimeZoneOffset, 60, 1},
		{"20161231185960.250-0500", "20161231235960.25Z", TimeZoneOffset, -300, 3},
		{"00000131235960Z", "00000131235960Z", TimeZoneUTC, 0, 0},
		{"99991231225960-0100", "99991231235960Z", TimeZoneOffset, -60, 0},
		{"20161231235960", "", TimeZoneLocal, 0, 0},
		{"20161230123460", "", TimeZoneLocal, 0, 0},
		{"20161230123460.5", "", TimeZoneLocal, 0, 1},
	} {
		t.Run(tc.text, func(t *testing.T) {
			g, err := ParseGeneralizedTime(tc.text)
			if err != nil {
				t.Fatal(err)
			}
			if g.IsZero() || g.String() != tc.text {
				t.Fatalf("lexical value = %q", g)
			}
			if zone, offset := g.Zone(); zone != tc.zone || offset != tc.offset {
				t.Fatalf("Zone() = %d, %d; want %d, %d", zone, offset, tc.zone, tc.offset)
			}
			if unit, digits := g.Accuracy(); unit != TimeUnitSecond || digits != tc.digits {
				t.Fatalf("Accuracy() = %d, %d; want %d, %d", unit, digits, TimeUnitSecond, tc.digits)
			}
			text, err := g.MarshalText()
			var back GeneralizedTime
			if err != nil || string(text) != tc.text || back.UnmarshalText(text) != nil || back != g || !back.Equal(g) {
				t.Fatalf("text round trip = %q, %v", text, err)
			}
			for _, convert := range []func() (time.Time, error){
				g.Time,
				func() (time.Time, error) { return g.TimeIn(time.UTC) },
				func() (time.Time, error) { return g.TimeIn(nil) },
			} {
				instant, err := convert()
				if !errors.Is(err, ErrTimeRange) || !instant.IsZero() || !strings.Contains(err.Error(), "leap second") {
					t.Fatalf("conversion = %v, %v; want explicit leap second error", instant, err)
				}
			}
			canonical, err := g.Canonical()
			if tc.canonical == "" {
				if !errors.Is(err, ErrNoCanonicalTime) || g.IsCanonical() {
					t.Fatalf("local Canonical() = %q, %v", canonical, err)
				}
			} else {
				if err != nil || canonical.String() != tc.canonical || g.IsCanonical() != (tc.text == tc.canonical) || !canonical.IsCanonical() {
					t.Fatalf("Canonical() = %q, %v; want %q", canonical, err, tc.canonical)
				}
				if again, err := canonical.Canonical(); err != nil || again != canonical {
					t.Fatalf("canonical not idempotent: %q, %v", again, err)
				}
			}
		})
	}
	// Reject seconds > 60 and impossible UTC leap-second positions (ITU-R TF.460-6 Annex 1 §§2.1–2.2).
	for _, bad := range []string{
		"20161231235961Z",
		"20161231235999Z",
		"20161230123461.5",
		"20161230123461-05",
		"20260115120060Z",
		"20261231235860Z",
		"20261230235960Z",
		"20260228235960+0100",
		"00000101000060Z",
	} {
		if _, err := ParseGeneralizedTime(bad); !errors.Is(err, ErrTimeSyntax) {
			t.Errorf("ParseGeneralizedTime(%q) = %v, want ErrTimeSyntax", bad, err)
		}
	}
	// UTCTime strictly forbids second 60 (X.680 (02/2021) §47.3 b) 2)).
	if _, err := ParseUTCTime("161231235960Z"); !errors.Is(err, ErrTimeSyntax) {
		t.Fatalf("UTCTime second 60: %v", err)
	}
	// Leap second must never equate with the following minute.
	for _, pair := range [][2]string{
		{"20161231235960Z", "20170101000000Z"},
		{"20161231235960.5Z", "20170101000000.5Z"},
		{"20161230123460", "20161230123500"},
	} {
		a, errA := ParseGeneralizedTime(pair[0])
		b, errB := ParseGeneralizedTime(pair[1])
		if errA != nil || errB != nil || a.Equal(b) || b.Equal(a) {
			t.Fatalf("leap second equated with next minute: %q, %q (%v, %v)", a, b, errA, errB)
		}
	}
	a, errA := ParseGeneralizedTime("20170101005960.5+01")
	b, errB := ParseGeneralizedTime("20170101005960,5+0100")
	if errA != nil || errB != nil || !a.Equal(b) || !b.Equal(a) {
		t.Fatalf("decimal sign and differential spelling changed abstract value (%v, %v)", errA, errB)
	}
	// Year-0000 canonicalization underflow preserves ErrNoCanonicalTime.
	for _, text := range []string{"00000101005960+0100", "00000101225960+2300"} {
		g, err := ParseGeneralizedTime(text)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.Canonical(); !errors.Is(err, ErrNoCanonicalTime) {
			t.Fatalf("out of range Canonical(%q): %v", text, err)
		}
	}
}

func TestGeneralizedTimeLeapSecondOracleBounds(t *testing.T) {
	for _, text := range []string{
		"00000101005960+0100",
		"00000101000060+0001",
		"00000101000060-0001",
		"00000131235960Z",
		"99991231225960-0100",
		"99991231235960Z",
	} {
		checkGeneralizedTime(t, text)
	}
}
