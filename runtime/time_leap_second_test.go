package runtime

import (
	"errors"
	"testing"
	"time"
)

func TestGeneralizedTimeLeapSeconds(t *testing.T) {
	cases := []struct {
		name          string
		input         string
		wantCanonical string
		wantCanonErr  error
	}{
		{"utc-canonical", "20161231235960Z", "20161231235960Z", nil},
		{"utc-june-end", "20150630235960Z", "20150630235960Z", nil},
		{"utc-leap-feb-29", "20000229235960Z", "20000229235960Z", nil},
		{"utc-fraction-trim", "20161231235960.500Z", "20161231235960.5Z", nil},
		{"utc-comma-zero-fraction", "20161231235960,000Z", "20161231235960Z", nil},
		{"offset-shift-prev-year", "20170101005960+0100", "20161231235960Z", nil},
		{"offset-half-hour", "20170101052960+0530", "20161231235960Z", nil},
		{"offset-hours-only", "20170101005960+01", "20161231235960Z", nil},
		{"negative-offset-shift", "20161231185960.250-0500", "20161231235960.25Z", nil},
		{"local-leap-second", "20161231235960", "", ErrNoCanonicalTime},
		{"local-any-minute", "20170101052960", "", ErrNoCanonicalTime},
		{"year-0000-underflow", "00000101005960+0100", "", ErrNoCanonicalTime},
		{"year-0000-valid-month-end", "00000131235960Z", "00000131235960Z", nil},
		{"year-9999-valid-month-end", "99991231225960-0100", "99991231235960Z", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, err := ParseGeneralizedTime(tc.input)
			if err != nil {
				t.Fatalf("ParseGeneralizedTime(%q): %v", tc.input, err)
			}
			if g.String() != tc.input {
				t.Fatalf("String() = %q, want %q", g.String(), tc.input)
			}
			if _, err := g.Time(); !errors.Is(err, ErrTimeRange) {
				t.Fatalf("Time() err = %v, want ErrTimeRange", err)
			}
			if _, err := g.TimeIn(time.UTC); !errors.Is(err, ErrTimeRange) {
				t.Fatalf("TimeIn() err = %v, want ErrTimeRange", err)
			}
			c, err := g.Canonical()
			if tc.wantCanonErr != nil {
				if !errors.Is(err, tc.wantCanonErr) {
					t.Fatalf("Canonical() err = %v, want %v", err, tc.wantCanonErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Canonical() unexpected error: %v", err)
			}
			if c.String() != tc.wantCanonical {
				t.Fatalf("Canonical() = %q, want %q", c.String(), tc.wantCanonical)
			}
			if !c.IsCanonical() {
				t.Fatalf("Canonical %q reported IsCanonical()=false", c.String())
			}
		})
	}
	// ITU-R TF.460-6 Annex 1 §§2.1–2.2: impossible UTC leap-second positions are rejected.
	for _, bad := range []string{
		"20260115120060Z",     // midday on the 15th
		"20261231235860Z",     // minute 58, not 59
		"20261230235960Z",     // not last day of December
		"20260228235960+0100", // shifts to 22:59 UTC
		"00000101000060Z",     // 00:00 on Jan 1
		"20161231235961Z",     // second 61
	} {
		if _, err := ParseGeneralizedTime(bad); !errors.Is(err, ErrTimeSyntax) {
			t.Errorf("ParseGeneralizedTime(%q) = %v, want ErrTimeSyntax", bad, err)
		}
	}
	// UTCTime strictly forbids second 60 (X.680 (02/2021) §47.3 b) 2)).
	if _, err := ParseUTCTime("161231235960Z"); !errors.Is(err, ErrTimeSyntax) {
		t.Fatalf("ParseUTCTime leap second err = %v, want ErrTimeSyntax", err)
	}
}
