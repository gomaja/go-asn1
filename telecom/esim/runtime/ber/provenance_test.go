// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/provenance_test.go; SHA-256 d304a03b605557b7827d69261ca4c4c1c39eb44f51e8a44d102bd9134ae54058.
package ber

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"unsafe"
	"weak"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

func TestWireProvenanceTreeFindsLiveIntervalPastDeadInteriorKeys(t *testing.T) {
	// Dead nodes at relative offsets 16 and 17 sit in the tree alongside live
	// intervals [0,1) and [1,64). Querying offset 16 or 17 must find live
	// [1,64) via the augmented maxEnd invariant.
	buf := make([]byte, 64)
	srcHdr := []byte{0xa0}
	srcBody := make([]byte, 63)
	for i := range srcBody {
		srcBody[i] = byte(i + 1)
	}
	base := uintptr(unsafe.Pointer(&buf[0]))
	var tree wireProvenanceTree
	tree.root = insertProvenanceNode(tree.root, base+16, 1, weak.Pointer[byte]{}, []byte{0xee}, false)
	tree.root.red = false
	tree.root = insertProvenanceNode(tree.root, base+17, 1, weak.Pointer[byte]{}, []byte{0xee}, false)
	tree.root.red = false
	tree.put(buf[:1], &buf[0], srcHdr, true)
	tree.put(buf[1:], &buf[0], srcBody, false)

	for _, off := range []int{1, 16, 17, 63} {
		node := tree.find(&buf[off])
		if node == nil {
			t.Fatalf("find(&buf[%d]) = nil, want live body interval", off)
		}
		if node.dstStart != base+1 || node.dstLen != 63 {
			t.Fatalf("find(&buf[%d]) = [%d, +%d), want [1, +63)", off, node.dstStart-base, node.dstLen)
		}
	}
	if node := tree.find(&buf[0]); node == nil || !node.collapseSrc || node.src[0] != 0xa0 {
		t.Fatalf("find(&buf[0]) = %+v, want collapsed header", node)
	}
}

func TestRecordWireClonePreservesDualTaggedChoiceProvenance(t *testing.T) {
	// Replacement-form dual-tagged CHOICE: outer [3] CONSTRUCTED wrapping
	// UTF8String 0c01ff, normalized into APPLICATION 1 CONSTRUCTED.
	root, err := hex.DecodeString("3005a3030c01ff")
	if err != nil {
		t.Fatal(err)
	}
	form := &berFormState{}
	form.setRootInput(root)
	opts := []DecodeOption{berFormOption{state: form}}
	rebuilt, err := DecodeDualTaggedChoiceElement(root[2:], tag.Tag{Class: tag.ClassContextSpecific, Number: 3, Constructed: true}, tag.Tag{Class: tag.ClassApplication, Number: 1, Constructed: true}, false, opts...)
	if err != nil {
		t.Fatalf("DecodeDualTaggedChoiceElement: %v", err)
	}
	cloned := bytes.Clone(rebuilt)
	recordWireClone(form, cloned, rebuilt)
	// Header byte maps back to outer tag &root[2], payload invalid byte maps to &root[6].
	if got := canonicalWireByte(form, &cloned[0]); got != &root[2] {
		t.Fatalf("cloned header canonical = %p, want &root[2] %p", got, &root[2])
	}
	if got := canonicalWireByte(form, &cloned[len(cloned)-1]); got != &root[len(root)-1] {
		t.Fatalf("cloned payload canonical = %p, want &root[%d] %p", got, len(root)-1, &root[len(root)-1])
	}
}

func TestReusedTrackBERFormStillEnforcesStandaloneStrings(t *testing.T) {
	// Simulate a generated preflight leaving generatedPreflight=true on a
	// caller-retained TrackBERForm option, followed by a standalone decode of
	// an unrelated NumericString buffer.
	opts := TrackBERForm(nil)
	rootWire := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	owned, err := OwnGeneratedBERInput(rootWire, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := PrepareGeneratedBERInput(owned, opts); err != nil {
		t.Fatal(err)
	}
	badNumeric := []byte{0x12, 0x01, 'A'}
	if _, _, err := DecodeString(badNumeric, tag.TagNumericString, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("standalone DecodeString after generated decode err = %v, want ErrInvalidValue", err)
	}
	if _, err := DecodeImplicitStringValue(tag.TagNumericString, false, []byte{'A'}, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("standalone DecodeImplicitStringValue after generated decode err = %v, want ErrInvalidValue", err)
	}
}

func TestStandaloneDecodeExternalRejectsInvalidSingleASN1Type(t *testing.T) {
	// Direct runtime DecodeExternal / DecodeExternalValue without enclosing
	// generated preflight must still validate single-ASN1-type contents.
	for _, tc := range []struct {
		name     string
		hexWire  string
		wantPath string
	}{
		{"invalid-utf8", "280906022a03a0030c01ff", "single-ASN1-type"},
		{"invalid-numeric", "280906022a03a003120141", "single-ASN1-type"},
		{"nested-utf8", "280e06022a03a00830060201010c01ff", "single-ASN1-type.child[1]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.hexWire)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := DecodeExternal(wire); !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("strict DecodeExternal err = %v, want ErrInvalidValue", err)
			}
			var log ViolationLog
			ext, _, err := DecodeExternal(wire, WithTolerance(&log))
			if err != nil {
				t.Fatalf("tolerant DecodeExternal: %v", err)
			}
			got := log.Snapshot()
			if len(got) != 1 || got[0].Path != tc.wantPath {
				t.Fatalf("tolerant DecodeExternal reports = %+v, want path %q", got, tc.wantPath)
			}
			if _, err := EncodeExternal(ext); !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("strict EncodeExternal on tolerated value err = %v, want ErrInvalidValue", err)
			}
		})
	}
}

func TestWideOpaqueSequenceChildPathQualificationLinear(t *testing.T) {
	const count = 2000
	inner := bytes.Repeat([]byte{0x12, 0x01, 'A'}, count)
	opaqueSeq, err := EncodeSequence(inner)
	if err != nil {
		t.Fatal(err)
	}
	rootWire, err := EncodeSequence(opaqueSeq)
	if err != nil {
		t.Fatal(err)
	}
	var log ViolationLog
	opts := []DecodeOption{
		WithTolerance(&log),
		WithDiagnosticLimits(DiagnosticLimits{MaxRecords: count, MaxObservedBytes: count * 8}),
		WithDecodeLimits(DecodeLimits{MaxElements: count + 16, MaxWork: len(rootWire) + 64}),
	}
	opts, commit := StageDecodeReports(opts)
	opts = TrackBERForm(opts)
	owned, err := OwnGeneratedBERInput(rootWire, opts)
	if err != nil {
		t.Fatal(err)
	}
	prepared, opts, err := PrepareGeneratedBERInput(owned, opts)
	if err != nil {
		t.Fatal(err)
	}
	content, _, err := DecodeSequenceContent(prepared, opts...)
	if err != nil {
		t.Fatal(err)
	}
	MarkPreflightOpaque(opts, "payload", content, len(content))
	if err := finishDeferredAlphabetStrings(opts, decodeFormState(opts)); err != nil {
		t.Fatal(err)
	}
	commit(true)
	got := log.Snapshot()
	if len(got) != count {
		t.Fatalf("reports = %d, want %d", len(got), count)
	}
	if got[0].Path != "payload.child[0]" || got[count-1].Path != fmt.Sprintf("payload.child[%d]", count-1) {
		t.Fatalf("boundary paths = %q .. %q", got[0].Path, got[count-1].Path)
	}
}

func TestWideProofCollectionSuffixDecodeLinear(t *testing.T) {
	const count = 2000
	elems := bytes.Repeat([]byte{0x02, 0x01, 0x01}, count)
	wire, err := EncodeSequence(elems)
	if err != nil {
		t.Fatal(err)
	}
	opts := []DecodeOption{
		ForceGeneratedBERProofForTesting(),
		WithDecodeLimits(DecodeLimits{MaxElements: count + 16, MaxWork: len(wire) + 64}),
	}
	opts = TrackBERForm(opts)
	owned, err := OwnGeneratedBERInput(wire, opts)
	if err != nil {
		t.Fatal(err)
	}
	prepared, opts, err := PrepareGeneratedBERInput(owned, opts)
	if err != nil {
		t.Fatal(err)
	}
	content, _, err := DecodeSequenceContent(prepared, opts...)
	if err != nil {
		t.Fatal(err)
	}
	offset := 0
	for i := range count {
		_, n, _, err := DecodeTLV(content[offset:], opts...)
		if err != nil {
			t.Fatalf("element %d: %v", i, err)
		}
		offset += n
	}
	if offset != len(content) {
		t.Fatalf("consumed %d of %d bytes", offset, len(content))
	}
}

func TestStageDecodeReportsProofDeferredAndNonLIFORollback(t *testing.T) {
	// 1. Forced proof child rollback frees MaxRecords=1 budget for a later sibling.
	t.Run("proof-child-rollback", func(t *testing.T) {
		wire := []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}
		var log ViolationLog
		opts := []DecodeOption{
			WithTolerance(&log),
			WithDiagnosticLimits(DiagnosticLimits{MaxRecords: 1}),
			ForceGeneratedBERProofForTesting(),
		}
		opts, rootCommit := StageDecodeReports(opts)
		opts = TrackBERForm(opts)
		owned, err := OwnGeneratedBERInput(wire, opts)
		if err != nil {
			t.Fatal(err)
		}
		_, opts, err = PrepareGeneratedBERInput(owned, opts)
		if err != nil {
			t.Fatal(err)
		}
		childOpts, childCommit := StageDecodeReports(ChildDecodeOptions(opts, "speculative"))
		if err := CheckDecodedValue(childOpts, "v", "range", "99"); err != nil {
			t.Fatalf("speculative child check: %v", err)
		}
		childCommit(false)
		// Sibling now fits inside MaxRecords=1 because proof child rolled back.
		sibOpts, sibCommit := StageDecodeReports(ChildDecodeOptions(opts, "real"))
		if err := CheckDecodedValue(sibOpts, "v", "range", "42"); err != nil {
			t.Fatalf("sibling after proof rollback failed: %v", err)
		}
		sibCommit(true)
		rootCommit(true)
		got := log.Snapshot()
		if len(got) != 1 || got[0].Path != "real.v" || got[0].ObservedValue != "42" {
			t.Fatalf("reports = %+v, want real.v=42", got)
		}
	})

	// 2. Deferred alphabet claim & path rolled back when nested child fails.
	t.Run("deferred-claim-rollback", func(t *testing.T) {
		wire := []byte{0x30, 0x03, 0x12, 0x01, 'A'}
		var log ViolationLog
		opts := []DecodeOption{WithTolerance(&log)}
		opts, rootCommit := StageDecodeReports(opts)
		opts = TrackBERForm(opts)
		owned, err := OwnGeneratedBERInput(wire, opts)
		if err != nil {
			t.Fatal(err)
		}
		prepared, opts, err := PrepareGeneratedBERInput(owned, opts)
		if err != nil {
			t.Fatal(err)
		}
		content, _, err := DecodeSequenceContent(prepared, opts...)
		if err != nil {
			t.Fatal(err)
		}
		childOpts, childCommit := StageDecodeReports(ChildDecodeOptions(opts, "failed"))
		if _, _, err := DecodeString(content, tag.TagNumericString, childOpts...); err != nil {
			t.Fatalf("child DecodeString: %v", err)
		}
		// Failed child must undo its deferred claim so root completion still reports it.
		childCommit(false)
		if err := finishDeferredAlphabetStrings(opts, decodeFormState(opts)); err != nil {
			t.Fatalf("finishDeferredAlphabetStrings: %v", err)
		}
		rootCommit(true)
		got := log.Snapshot()
		if len(got) != 1 || got[0].ObservedValue != "41" {
			t.Fatalf("reports after deferred rollback = %+v, want 1 report for 0x41", got)
		}
	})

	// 3. Successful grandchild rolled back when parent stage fails; overlapping
	// non-LIFO stages roll back cleanly by record ID.
	t.Run("grandchild-and-non-lifo-rollback", func(t *testing.T) {
		var log ViolationLog
		rootOpts, rootCommit := StageDecodeReports([]DecodeOption{
			WithTolerance(&log),
			WithDiagnosticLimits(DiagnosticLimits{MaxRecords: 2}),
		})
		parentOpts, parentCommit := StageDecodeReports(ChildDecodeOptions(rootOpts, "parent"))
		grandOpts, grandCommit := StageDecodeReports(ChildDecodeOptions(parentOpts, "grand"))
		if err := CheckDecodedValue(grandOpts, "a", "range", "1"); err != nil {
			t.Fatal(err)
		}
		grandCommit(true)
		// Start overlapping stage B before parent fails.
		stageBOpts, stageBCommit := StageDecodeReports(ChildDecodeOptions(rootOpts, "b"))
		if err := CheckDecodedValue(stageBOpts, "x", "range", "2"); err != nil {
			t.Fatal(err)
		}
		// Fail parent first (rolls back grandchild's record id=1), then fail B (rolls back id=2).
		parentCommit(false)
		stageBCommit(false)
		// Both slots must be free again (MaxRecords=2).
		if err := CheckDecodedValue(rootOpts, "k1", "range", "10"); err != nil {
			t.Fatalf("k1 after non-LIFO rollback: %v", err)
		}
		if err := CheckDecodedValue(rootOpts, "k2", "range", "20"); err != nil {
			t.Fatalf("k2 after non-LIFO rollback: %v", err)
		}
		rootCommit(true)
		got := log.Snapshot()
		if len(got) != 2 || got[0].Path != "k1" || got[1].Path != "k2" {
			t.Fatalf("reports = %+v, want k1 and k2", got)
		}
	})
}

func TestValidateBEROpaqueElementZeroAllocValidPrimitives(t *testing.T) {
	validPrim := []byte{0x04, 0x03, 'a', 'b', 'c'}
	if allocs := testing.AllocsPerRun(100, func() {
		if err := ValidateBEREncodedElement(validPrim); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("ValidateBEREncodedElement allocated %.0f times, want 0", allocs)
	}
	var log ViolationLog
	stagedOpts, commit := StageEncodeReports([]EncodeOption{WithTolerance(&log)})
	defer commit(true)
	if allocs := testing.AllocsPerRun(100, func() {
		if err := ValidateBEROpaqueElement(validPrim, "extType", stagedOpts...); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("ValidateBEROpaqueElement(staged tolerant) allocated %.0f times, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		if err := ValidateBEROpaqueElementIndex(validPrim, "ExtData_", 0, stagedOpts...); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("ValidateBEROpaqueElementIndex(staged tolerant) allocated %.0f times, want 0", allocs)
	}
}

func TestRepeatedStandaloneDecodeExternalSameBufferAlwaysRejects(t *testing.T) {
	opts := TrackBERForm(nil)
	wire, err := hex.DecodeString("280906022a03a0030c01ff")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeExternal(wire, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("first DecodeExternal err = %v, want ErrInvalidValue", err)
	}
	if _, _, err := DecodeExternal(wire, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("second DecodeExternal with same buffer & TrackBERForm err = %v, want ErrInvalidValue", err)
	}
	// A prior tolerant preflight on the same tracker & buffer must not exempt a
	// subsequent strict standalone DecodeExternal call.
	var log ViolationLog
	tolOpts := append(append([]DecodeOption(nil), opts...), WithTolerance(&log))
	if err := ValidateBERElement(wire, tolOpts...); err != nil {
		t.Fatalf("tolerant preflight: %v", err)
	}
	if _, _, err := DecodeExternal(wire, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("strict DecodeExternal after tolerant preflight on same buffer err = %v, want ErrInvalidValue", err)
	}
}

func TestDiagnosticChildOptionPreservesPrecedingLimits(t *testing.T) {
	var log ViolationLog
	ctx := ChildDecodeContext([]DecodeOption{WithTolerance(&log)}, "envelope")
	opts, commit := StageDecodeReports([]DecodeOption{
		WithDiagnosticLimits(DiagnosticLimits{MaxRecords: 1}),
		ctx,
	})
	defer commit(false)
	if err := CheckDecodedValue(opts, "a", "range", "1"); err != nil {
		t.Fatalf("first violation: %v", err)
	}
	if err := CheckDecodedValue(opts, "b", "range", "2"); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("second violation with preceding MaxRecords=1 err = %v, want ErrResourceLimit", err)
	}
	// Preceding WithDiagnosticLimits must also survive composition with a
	// prepared proof context (*generatedDecodeOption).
	wire := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	prepOpts := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput(wire, prepOpts)
	if err != nil {
		t.Fatal(err)
	}
	_, proofOpts, err := PrepareGeneratedBERInput(owned, prepOpts)
	if err != nil {
		t.Fatal(err)
	}
	var proofLog ViolationLog
	proofComposed, proofCommit := StageDecodeReports(append(
		[]DecodeOption{WithDiagnosticLimits(DiagnosticLimits{MaxRecords: 1}), WithTolerance(&proofLog)},
		proofOpts...,
	))
	defer proofCommit(false)
	if err := CheckDecodedValue(proofComposed, "a", "range", "1"); err != nil {
		t.Fatalf("proof first violation: %v", err)
	}
	if err := CheckDecodedValue(proofComposed, "b", "range", "2"); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("proof second violation with preceding MaxRecords=1 err = %v, want ErrResourceLimit", err)
	}
}

func TestOverlappingStagesSharedKeyPreservesBudgetOnFirstRollback(t *testing.T) {
	var log ViolationLog
	rootOpts, rootCommit := StageDecodeReports([]DecodeOption{
		WithTolerance(&log),
		WithDiagnosticLimits(DiagnosticLimits{MaxRecords: 1}),
	})
	stageA, commitA := StageDecodeReports(rootOpts)
	stageB, commitB := StageDecodeReports(rootOpts)
	if err := CheckDecodedValue(stageA, "dup", "range", "99"); err != nil {
		t.Fatalf("stage A reserve: %v", err)
	}
	if err := CheckDecodedValue(stageB, "dup", "range", "99"); err != nil {
		t.Fatalf("stage B shared reserve: %v", err)
	}
	// B commits first, then A rolls back; B's committed reservation must survive.
	commitB(true)
	commitA(false)
	if err := CheckDecodedValue(rootOpts, "other", "range", "77"); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("distinct violation after B committed err = %v, want ErrResourceLimit", err)
	}
	rootCommit(true)
	if got := log.Snapshot(); len(got) != 1 || got[0].Path != "dup" {
		t.Fatalf("reports = %+v, want 1 report for dup", got)
	}

	// Overlapping preflight stage A + replacing typed stage B: if B commits and
	// A rolls back, B's committed typed record must survive in the ledger.
	var repLog ViolationLog
	repRoot, repRootCommit := StageDecodeReports([]DecodeOption{
		WithTolerance(&repLog),
		WithDiagnosticLimits(DiagnosticLimits{MaxRecords: 1}),
	})
	wire := []byte{0x0c, 0x01, 0xff}
	stagePre, commitPre := StageDecodeReports(repRoot)
	stageTyped, commitTyped := StageDecodeReports(ChildDecodeOptions(repRoot, "label"))
	if err := ValidateBERElement(wire, stagePre...); err != nil {
		t.Fatalf("preflight stage: %v", err)
	}
	if _, _, err := DecodeString(wire, tag.TagUTF8String, stageTyped...); err != nil {
		t.Fatalf("typed stage: %v", err)
	}
	commitTyped(true)
	commitPre(false)
	if err := CheckDecodedValue(repRoot, "other", "range", "77"); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("distinct violation after committed replacement err = %v, want ErrResourceLimit", err)
	}
	repRootCommit(true)
	if got := repLog.Snapshot(); len(got) != 1 || got[0].Path != "label" {
		t.Fatalf("replacement reports = %+v, want 1 report for label", got)
	}
}

func TestDeferredPathRollbackAndInterleavedOffsetTree(t *testing.T) {
	// Verify deferred path modification rolls back cleanly on child failure.
	wire := []byte{0x30, 0x03, 0x12, 0x01, 'A'}
	var log ViolationLog
	opts, rootCommit := StageDecodeReports([]DecodeOption{WithTolerance(&log)})
	opts = TrackBERForm(opts)
	owned, err := OwnGeneratedBERInput(wire, opts)
	if err != nil {
		t.Fatal(err)
	}
	prepared, opts, err := PrepareGeneratedBERInput(owned, opts)
	if err != nil {
		t.Fatal(err)
	}
	content, _, err := DecodeSequenceContent(prepared, opts...)
	if err != nil {
		t.Fatal(err)
	}
	childOpts, childCommit := StageDecodeReports(ChildDecodeOptions(opts, "speculative"))
	MarkPreflightOpaque(childOpts, "badBranch", content, len(content))
	childCommit(false)
	// Fallback branch qualifies the same deferred entry cleanly.
	MarkPreflightOpaque(opts, "realField", content, len(content))
	if err := finishDeferredAlphabetStrings(opts, decodeFormState(opts)); err != nil {
		t.Fatal(err)
	}
	rootCommit(true)
	if got := log.Snapshot(); len(got) != 1 || got[0].Path != "realField" {
		t.Fatalf("reports after path rollback = %+v, want realField", got)
	}

	// Verify intOffsetTree handles interleaved out-of-order inserts and range queries.
	var tree intOffsetTree
	for i := 1000; i >= 0; i -= 2 {
		tree.add(i)
	}
	for i := 1; i < 1000; i += 2 {
		tree.add(i)
	}
	var got []int
	tree.visitRange(250, 260, func(k int) { got = append(got, k) })
	if len(got) != 10 || got[0] != 250 || got[9] != 259 {
		t.Fatalf("visitRange(250, 260) = %v, want 250..259", got)
	}
}

func TestNestedDualTaggedChoiceRetagPreservesRootProvenance(t *testing.T) {
	// Normalize replacement-form dual-tagged CHOICE (a3 03 0c 01 41 -> 61 03 0c 01 41)
	// whose first reconstruction collapses tag+length into the header, then
	// retag it again (a4 03 0c 01 41). Every byte must still resolve back to root.
	for _, spillFirst := range []bool{false, true} {
		name := "inline-then-nested"
		if spillFirst {
			name = "spilled-tree"
		}
		t.Run(name, func(t *testing.T) {
			root := []byte{0xa3, 0x03, 0x0c, 0x01, 0x41}
			var log ViolationLog
			opts := TrackBERForm([]DecodeOption{WithTolerance(&log)})
			form := decodeFormState(opts)
			form.setRootInput(root)
			if spillFirst {
				// Force diag.provenance tree active before nested reconstruction.
				form.ensureDiag()
			}
			outerContent := root[2:]
			rebuilt, err := decodeDualTaggedChoiceContent(root, outerContent, tag.Tag{Class: tag.ClassApplication, Number: 1, Constructed: true}, true, opts...)
			if err != nil {
				t.Fatalf("decodeDualTaggedChoiceContent: %v", err)
			}
			if !bytes.Equal(rebuilt, []byte{0x61, 0x03, 0x0c, 0x01, 0x41}) {
				t.Fatalf("rebuilt = %x, want 61030c0141", rebuilt)
			}
			retagged, err := ReconstructImplicitBERElement(tag.ClassContextSpecific, 4, rebuilt, opts...)
			if err != nil {
				t.Fatalf("ReconstructImplicitBERElement: %v", err)
			}
			if !bytes.Equal(retagged, []byte{0xa4, 0x03, 0x0c, 0x01, 0x41}) {
				t.Fatalf("retagged = %x, want a4030c0141", retagged)
			}

			// Verify canonical pointers, root offsets, mapping, deferred alphabet, and clone.
			if got := canonicalWireByte(form, &retagged[0]); got != &root[0] {
				t.Fatalf("retagged header canonical = %p, want %p", got, &root[0])
			}
			if got := canonicalWireByte(form, &retagged[1]); got != &root[0] {
				t.Fatalf("retagged collapsed length canonical = %p, want %p", got, &root[0])
			}
			if got := canonicalWireByte(form, &retagged[2]); got != &root[2] {
				t.Fatalf("retagged inner tag canonical = %p, want %p", got, &root[2])
			}
			if got := canonicalWireByte(form, &retagged[4]); got != &root[4] {
				t.Fatalf("retagged payload canonical = %p, want %p", got, &root[4])
			}
			if off, ok := wireByteOffsetInSpan(form, retagged, &root[4]); !ok || off != 4 {
				t.Fatalf("wireByteOffsetInSpan(payload) = (%d, %v), want (4, true)", off, ok)
			}
			mapping, ok := resolveRootSpanMapping(form, retagged)
			if !ok || mapping.rootStart != 0 || mapping.bodyRoot != 2 || mapping.bodyLocal != 2 {
				t.Fatalf("resolveRootSpanMapping = (%+v, %v), want rootStart=0 bodyRoot=2 bodyLocal=2", mapping, ok)
			}

			cloned := bytes.Clone(retagged)
			recordWireClone(form, cloned, retagged)
			if got := canonicalWireByte(form, &cloned[0]); got != &root[0] {
				t.Fatalf("cloned header canonical = %p, want %p", got, &root[0])
			}
			if got := canonicalWireByte(form, &cloned[4]); got != &root[4] {
				t.Fatalf("cloned payload canonical = %p, want %p", got, &root[4])
			}
			if off, ok := wireByteOffsetInSpan(form, cloned, &root[4]); !ok || off != 4 {
				t.Fatalf("cloned wireByteOffsetInSpan = (%d, %v), want (4, true)", off, ok)
			}

			// Deferred alphabet string inside nested retagged element must map to root offset 2 / payload byte 4.
			badRoot := []byte{0xa3, 0x03, 0x12, 0x01, 'A'}
			optsBad := TrackBERForm([]DecodeOption{WithTolerance(&log)})
			formBad := decodeFormState(optsBad)
			formBad.setRootInput(badRoot)
			if spillFirst {
				formBad.ensureDiag()
			}
			rebuiltBad, err := decodeDualTaggedChoiceContent(badRoot, badRoot[2:], tag.Tag{Class: tag.ClassApplication, Number: 1, Constructed: true}, true, optsBad...)
			if err != nil {
				t.Fatal(err)
			}
			retaggedBad, err := ReconstructImplicitBERElement(tag.ClassContextSpecific, 4, rebuiltBad, optsBad...)
			if err != nil {
				t.Fatal(err)
			}
			if err := deferAlphabetString(decodeConfig{form: formBad, diagnostics: DefaultDiagnosticLimits()}, retaggedBad[2:], 0, 3, &retaggedBad[4], tag.TagNumericString, nil, "choice.num"); err != nil {
				t.Fatal(err)
			}
			if formBad.diag == nil || len(formBad.diag.deferredOrder) != 1 {
				t.Fatal("missing deferred alphabet entry for nested dual-tagged CHOICE")
			}
			entry := formBad.diag.deferredOrder[0]
			if entry.elementStart != &badRoot[2] || entry.source != &badRoot[4] {
				t.Fatalf("deferred pointers = (%p, %p), want (%p, %p)", entry.elementStart, entry.source, &badRoot[2], &badRoot[4])
			}
			if _, ok := formBad.diag.deferredByOffset[2]; !ok {
				t.Fatalf("deferredByOffset missing root offset 2: %v", formBad.diag.deferredByOffset)
			}
		})
	}
}
