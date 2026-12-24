// Code generated from MAP runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/generated_string_cost_test.go; SHA-256 fa887fa444e5653c0c3410fbb20c8908bdace4d68621ce6b15563c70db681d7e.
package ber

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func TestGeneratedStringLocationSkipsDeeperCandidates(t *testing.T) {
	wire := []byte{0x30, 8, 0x30, 3, 0x1a, 1, 0xff, 0x1a, 1, 0xff}
	origin := &decodeOrigin{root: wire, limits: DefaultDecodeLimits()}
	location := &decodeLocation{input: wire, origin: origin, source: "MAP-Test.Root"}
	inner := &deferredStringContents{position: Violation{Path: "outer.inner", schemaDepth: 2, ChildIndexes: []int{0, 0}}}
	next := new(deferredStringContents)
	contents := &deferredStringState{
		offsets:  []int{2, 4, 7},
		byOffset: map[int]*deferredStringContents{4: inner, 7: next},
	}
	config := decodeConfig{form: &berFormState{mapPending: &mapProfileState{contents: contents}}}
	locateGeneratedStringContents(config, location, wire[2:], wire[2:], "outer", 5, nil)
	if origin.search != nil || origin.ancestryVisits != 0 || inner.position.Path != "outer.inner" || next.position.Path != "" {
		t.Fatalf("outer wrapper visited %d identifiers, paths %q and %q", origin.ancestryVisits, inner.position.Path, next.position.Path)
	}
	locateGeneratedStringContents(config, location, wire[2:], wire[2:], "outer.field", 5, nil)
	if origin.ancestryVisits != 1 || inner.position.Path != "outer.field" || !slices.Equal(inner.pathChildren, []int{0}) {
		t.Fatalf("equal depth visited %d identifiers, path %q, children %v", origin.ancestryVisits, inner.position.Path, inner.pathChildren)
	}
}

// X.680 (02/2021) §41 Table 8 and X.690 (02/2021) §8.23.5 Table 3:
// 0xff lies outside the VisibleString repertoire. Each indefinite SEQUENCE
// adds four bytes, including its end-of-contents marker (X.690 §8.1.5).
const visibleStringDepth = 48

func malformedVisibleStrings() []byte {
	const count = (48<<10 - 4*visibleStringDepth) / 3
	wire := bytes.Repeat([]byte{0x30, 0x80}, visibleStringDepth)
	wire = append(wire, bytes.Repeat([]byte{0x1a, 1, 0xff}, count)...)
	return append(wire, make([]byte, 2*visibleStringDepth)...)
}

func rejectVisibleStrings(wire []byte, tolerant bool) error {
	var log ViolationLog
	var opts []DecodeOption
	if tolerant {
		opts = []DecodeOption{WithTolerance(&log)}
	}
	opts, finish := StageDecodeReports(opts)
	opts = TrackMAPForm(opts)
	data, err := OwnGeneratedBERInput(wire, opts)
	if err != nil {
		return err
	}
	data, opts, err = PrepareGeneratedBERInput(data, opts)
	if err != nil {
		return err
	}
	opts = LocateDecodedElement(data, "MAP-Test.Root", opts)
	err = LocateDecodeError(ErrUnexpectedElement, opts)
	finish(err == nil)
	return err
}

func TestMalformedVisibleStringBudget(t *testing.T) {
	wire := malformedVisibleStrings()
	for _, tc := range visibleStringChecks {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			n, allocs := allocationCost(t, 3, func() { err = tc.check(wire) })
			var element *ElementError
			indexes := make([]int, visibleStringDepth)
			if tc.want == ErrResourceLimit {
				indexes[visibleStringDepth-1] = DefaultDiagnosticLimits().MaxRecords
			}
			offset := 2*visibleStringDepth + 3*indexes[visibleStringDepth-1]
			if !errors.Is(err, tc.want) || !errors.As(err, &element) || element.Offset() != offset || !slices.Equal(element.ChildIndexes(), indexes) {
				t.Fatalf("wrong refusal: %v, want %v at %v", err, tc.want, indexes)
			}
			t.Logf("%d bytes, %d allocs", n, allocs)
			if n > tc.limit {
				t.Errorf("allocated %d bytes on a %d-byte rejection, limit %d", n, len(wire), tc.limit)
			}
		})
	}
}

type visibleStringCheck struct {
	name  string
	check func([]byte) error
	want  error
	limit uint64
}

var visibleStringChecks = []visibleStringCheck{
	{"opaque", func(w []byte) error { return CheckBEROpaqueElement(w) }, ErrInvalidValue, 256 << 10},
	{"opaque-source", func(w []byte) error { return CheckBEROpaqueElement(w, EncodeSource(nil, "MAP-Test.Root")...) }, ErrInvalidValue, 256 << 10},
	{"generated", func(w []byte) error { return rejectVisibleStrings(w, false) }, ErrResourceLimit, 2 << 20},
	{"generated-tolerant", func(w []byte) error { return rejectVisibleStrings(w, true) }, ErrResourceLimit, 2 << 20},
}

func BenchmarkMalformedVisibleStrings(b *testing.B) {
	wire := malformedVisibleStrings()
	for _, tc := range visibleStringChecks {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := tc.check(wire); !errors.Is(err, tc.want) {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestVisibleStringRefusalPrecedence(t *testing.T) {
	// A later structural error still takes precedence over a repertoire
	// finding. A work limit stops at the first identifier beyond the budget.
	wire := []byte{0x30, 6, 0x1a, 1, 0xff, 0x1a, 1, 0xff}
	for _, work := range []int{7, 8} {
		err := ValidateBERElement(wire, WithDecodeLimits(DecodeLimits{MaxWork: work}))
		want, offset := ErrInvalidValue, 2
		if work < len(wire) {
			want, offset = ErrResourceLimit, 5
		}
		var element *ElementError
		if !errors.Is(err, want) || !errors.As(err, &element) || element.Offset() != offset {
			t.Fatalf("MaxWork=%d: %v, want %v at %d", work, err, want, offset)
		}
	}
	wire[6] = 2
	if err := CheckBEROpaqueElement(wire); !errors.Is(err, ErrTruncated) {
		t.Fatalf("truncated sibling: %v", err)
	}
}
