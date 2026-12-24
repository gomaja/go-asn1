// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/replay_compare_test.go; SHA-256 4d587a8645863a0470947bc87b29b59bbabce7e389e0cb9e89a1e75ff6d0fe35.
package ber

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/gomaja/go-asn1/telecom/esim/runtime"
	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

func TestNextBERReplayDepthAndMergeVerdict(t *testing.T) {
	for depth := 0; depth < maxBERReplayDepth; depth++ {
		next, ok := NextBERReplayDepth(depth)
		if !ok || next != depth+1 {
			t.Fatalf("NextBERReplayDepth(%d) = (%d, %v), want (%d, true)", depth, next, ok, depth+1)
		}
	}
	if _, ok := NextBERReplayDepth(maxBERReplayDepth); ok {
		t.Fatalf("NextBERReplayDepth(%d) succeeded, want false", maxBERReplayDepth)
	}
	if _, ok := NextBERReplayDepth(maxBERReplayDepth + 5); ok {
		t.Fatal("NextBERReplayDepth above max succeeded, want false")
	}

	cases := []struct {
		a, b BERReplayVerdict
		firm bool
		want BERReplayVerdict
	}{
		{BERReplayEqual, BERReplayEqual, true, BERReplayEqual},
		{BERReplayEqual, BERReplayUnknown, true, BERReplayUnknown},
		{BERReplayUnknown, BERReplayEqual, true, BERReplayUnknown},
		{BERReplayUnknown, BERReplayUnknown, true, BERReplayUnknown},
		{BERReplayEqual, BERReplayDifferent, true, BERReplayDifferent},
		{BERReplayEqual, BERReplayDifferent, false, BERReplayUnknown},
		{BERReplayDifferent, BERReplayEqual, true, BERReplayDifferent},
		{BERReplayUnknown, BERReplayDifferent, true, BERReplayDifferent},
		{BERReplayUnknown, BERReplayDifferent, false, BERReplayUnknown},
		{BERReplayDifferent, BERReplayUnknown, true, BERReplayDifferent},
		{BERReplayDifferent, BERReplayDifferent, true, BERReplayDifferent},
		{BERReplayDifferent, BERReplayDifferent, false, BERReplayDifferent},
	}
	for _, tc := range cases {
		if got := MergeBERReplayVerdict(tc.a, tc.b, tc.firm); got != tc.want {
			t.Fatalf("MergeBERReplayVerdict(%d, %d, %v) = %d, want %d", tc.a, tc.b, tc.firm, got, tc.want)
		}
	}
}

func TestBERReplayComparatorHelpersMatchReflection(t *testing.T) {
	oid1, err := runtime.ParseObjectIdentifier("1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	oid2, err := runtime.ParseObjectIdentifier("1.2.4")
	if err != nil {
		t.Fatal(err)
	}
	rel1, err := runtime.ParseRelativeObjectIdentifier("3.4")
	if err != nil {
		t.Fatal(err)
	}
	rel2, err := runtime.ParseRelativeObjectIdentifier("3.5")
	if err != nil {
		t.Fatal(err)
	}

	// Float comparisons (signed zeros, NaN, normal values).
	posZero := 0.0
	negZero := math.Copysign(0, -1)
	nan1, nan2 := math.NaN(), math.NaN()
	if got := CompareBERReplayFloat(posZero, negZero); got != BERReplayDifferent {
		t.Fatalf("CompareBERReplayFloat(+0, -0) = %d, want Different", got)
	}
	if got := CompareBERReplayFloat(nan1, nan2); got != BERReplayEqual {
		t.Fatalf("CompareBERReplayFloat(NaN, NaN) = %d, want Equal", got)
	}
	if got := CompareBERReplayFieldFloat(1.5, 1.5, 0); got != BERReplayEqual {
		t.Fatalf("CompareBERReplayFieldFloat(1.5, 1.5) = %d, want Equal", got)
	}
	if got := CompareBERReplayFieldFloat(1.5, 1.5, maxBERReplayDepth); got != BERReplayUnknown {
		t.Fatalf("CompareBERReplayFieldFloat at max depth = %d, want Unknown", got)
	}

	// BigInt, OID, RelOID, BitString, RawValue, Real, External.
	if got := CompareBERReplayBigInt(big.NewInt(10), big.NewInt(10), true); got != BERReplayEqual {
		t.Fatalf("BigInt equal = %d", got)
	}
	if got := CompareBERReplayBigInt(big.NewInt(10), big.NewInt(11), true); got != BERReplayDifferent {
		t.Fatalf("BigInt diff = %d", got)
	}
	if got := CompareBERReplayBigInt(big.NewInt(10), big.NewInt(10), false); got != BERReplayUnknown {
		t.Fatalf("BigInt inaccessible = %d", got)
	}
	if got := CompareBERReplayOID(oid1, oid2, true); got != BERReplayDifferent {
		t.Fatalf("OID diff = %d", got)
	}
	if got := CompareBERReplayRelOID(rel1, rel2, true); got != BERReplayDifferent {
		t.Fatalf("RelOID diff = %d", got)
	}
	bs1 := runtime.BitString{Bytes: []byte{0x80}, BitLength: 1}
	bsUnused := runtime.BitString{Bytes: []byte{0x81}, BitLength: 1}
	bsDiff := runtime.BitString{Bytes: []byte{0x00}, BitLength: 1}
	if got := CompareBERReplayBitString(bs1, bs1, true); got != BERReplayEqual {
		t.Fatalf("BitString equal = %d", got)
	}
	if got := CompareBERReplayBitString(bs1, bsUnused, true); got != BERReplayUnknown {
		t.Fatalf("BitString unused-bit diff = %d, want Unknown", got)
	}
	if got := CompareBERReplayBitString(bs1, bsDiff, true); got != BERReplayDifferent {
		t.Fatalf("BitString diff = %d, want Different", got)
	}

	rawA := runtime.RawValue{Class: 0, Tag: 4, Bytes: []byte{0x04, 0x01, 'A'}}
	rawB := runtime.RawValue{Class: 0, Tag: 4, Bytes: []byte{0x04, 0x01, 'B'}}
	rawRetagged := runtime.RawValue{Class: 2, Tag: 0, Bytes: []byte{0x80, 0x01, 'A'}}
	if got := CompareBERReplayRawValue(rawA, rawA, true); got != BERReplayEqual {
		t.Fatalf("RawValue equal = %d", got)
	}
	if got := CompareBERReplayRawValue(rawA, rawB, true); got != BERReplayDifferent {
		t.Fatalf("RawValue body diff = %d", got)
	}
	if got := CompareBERReplayRawValue(rawA, rawRetagged, true); got != BERReplayUnknown {
		t.Fatalf("RawValue tag-only diff = %d, want Unknown", got)
	}

	r1 := runtime.Real{Kind: runtime.RealFinite, Base: 2, Mantissa: big.NewInt(3), Exponent: big.NewInt(1)}
	r2 := runtime.Real{Kind: runtime.RealFinite, Base: 10, Mantissa: big.NewInt(6), Exponent: big.NewInt(0)}
	if got := CompareBERReplayReal(r1, r1, true); got != BERReplayEqual {
		t.Fatalf("Real equal = %d", got)
	}
	if got := CompareBERReplayReal(r1, r2, true); got != BERReplayDifferent {
		t.Fatalf("Real base diff = %d", got)
	}

	extA := runtime.External{Encoding: runtime.ExternalOctetAligned, OctetAligned: []byte{1, 2}}
	extB := runtime.External{Encoding: runtime.ExternalOctetAligned, OctetAligned: []byte{1, 3}}
	if got := CompareBERReplayExternal(&extA, &extA, 0, true); got != BERReplayEqual {
		t.Fatalf("External equal = %d", got)
	}
	if got := CompareBERReplayExternal(&extA, &extB, 0, true); got != BERReplayDifferent {
		t.Fatalf("External diff = %d", got)
	}

	// Pointer, zero-size struct*, and slice helpers.
	var emptyStructA, emptyStructB struct{}
	if got := CompareBERReplayPtrZero(&emptyStructA, &emptyStructB, 0, true); got != BERReplayEqual {
		t.Fatalf("PtrZero both non-nil = %d", got)
	}
	if got := CompareBERReplayPtrZero(&emptyStructA, nil, 0, true); got != BERReplayDifferent {
		t.Fatalf("PtrZero optional mismatch = %d", got)
	}
	if got := CompareBERReplayPtrZero(&emptyStructA, nil, 0, false); got != BERReplayUnknown {
		t.Fatalf("PtrZero non-optional mismatch = %d", got)
	}
	if got := CompareBERReplaySliceBytes([][]byte(nil), [][]byte{}, 0, true); got != BERReplayDifferent {
		t.Fatalf("SliceBytes optional nil vs empty = %d, want Different", got)
	}
	if got := CompareBERReplaySliceBytes([][]byte(nil), [][]byte{}, 0, false); got != BERReplayEqual {
		t.Fatalf("SliceBytes non-optional nil vs empty = %d, want Equal", got)
	}
	if got := CompareBERReplaySliceBytes([][]byte{{1}}, [][]byte{{2}}, 0, false); got != BERReplayDifferent {
		t.Fatalf("SliceBytes element diff = %d, want Different", got)
	}
	if got := CompareBERReplaySliceEq([]int{1, 2}, []int{1, 2}, 0, false); got != BERReplayEqual {
		t.Fatalf("SliceEq equal = %d", got)
	}
	if got := CompareBERReplaySliceEq([]int{1, 2}, []int{1, 3}, 0, false); got != BERReplayDifferent {
		t.Fatalf("SliceEq diff = %d", got)
	}
}

func TestCheckBERReplayComparatorForTestingInlineOverflowAndMismatch(t *testing.T) {
	type leaf struct {
		V              int
		berReplayNode_ *ReplayNode `asn1:"-"`
	}
	type container struct {
		Items          []leaf
		berReplayNode_ *ReplayNode `asn1:"-"`
	}

	compareLeaf := func(a, b *leaf, depth int, _ bool, nodes *BERReplayComparisons) BERReplayVerdict {
		if a == nil || b == nil {
			return BERReplayUnknown
		}
		if _, ok := NextBERReplayDepth(depth); !ok {
			return BERReplayUnknown
		}
		v := CompareBERReplayBool(a.V == b.V)
		nodeV := CompareBERReplayFieldNode(a.berReplayNode_, b.berReplayNode_, depth)
		v = MergeBERReplayVerdict(v, nodeV, false)
		nodes.Record(a.berReplayNode_, b.berReplayNode_, v)
		return v
	}
	compareContainer := func(a, b *container, nodes *BERReplayComparisons) BERReplayVerdict {
		return CompareBERReplayRoot(a, b, nodes, func(a, b *container, depth int, accessible bool, nodes *BERReplayComparisons) BERReplayVerdict {
			v := CompareBERReplaySlice(a.Items, b.Items, depth, accessible, false, nodes, compareLeaf)
			nodeV := CompareBERReplayFieldNode(a.berReplayNode_, b.berReplayNode_, depth)
			v = MergeBERReplayVerdict(v, nodeV, false)
			nodes.Record(a.berReplayNode_, b.berReplayNode_, v)
			return v
		})
	}

	// Exercise overflow storage (> 8 replay nodes: 1 root + 12 children = 13 nodes).
	rootNode := new(ReplayNode)
	base := container{berReplayNode_: rootNode, Items: make([]leaf, 12)}
	for i := range base.Items {
		base.Items[i] = leaf{V: i, berReplayNode_: new(ReplayNode)}
	}
	cur := container{berReplayNode_: rootNode, Items: append([]leaf(nil), base.Items...)}
	cur.Items[10].V = 999

	if err := CheckBERReplayComparatorForTesting(&cur, &base, compareContainer); err != nil {
		t.Fatalf("valid comparator failed check: %v", err)
	}

	// Nil comparator rejected.
	if err := CheckBERReplayComparatorForTesting(&cur, &base, nil); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("nil comparator error = %v, want ErrInvalidValue", err)
	}

	// Wrong root verdict detected.
	wrongRoot := func(a, b *container, nodes *BERReplayComparisons) BERReplayVerdict {
		_ = compareContainer(a, b, nodes)
		return BERReplayEqual
	}
	if err := CheckBERReplayComparatorForTesting(&cur, &base, wrongRoot); err == nil || !strings.Contains(err.Error(), "verdict mismatch") {
		t.Fatalf("wrong root comparator error = %v, want verdict mismatch", err)
	}

	// Missing descendant node detected.
	dropChild := func(a, b *container, nodes *BERReplayComparisons) BERReplayVerdict {
		return CompareBERReplayRoot(a, b, nodes, func(a, b *container, depth int, accessible bool, nodes *BERReplayComparisons) BERReplayVerdict {
			var scratch BERReplayComparisons
			v := CompareBERReplaySlice(a.Items, b.Items, depth, accessible, false, &scratch, compareLeaf)
			nodes.Record(a.berReplayNode_, b.berReplayNode_, v)
			return v
		})
	}
	if err := CheckBERReplayComparatorForTesting(&cur, &base, dropChild); err == nil || !strings.Contains(err.Error(), "node count mismatch") {
		t.Fatalf("drop-child comparator error = %v, want node count mismatch", err)
	}

	// Wrong overflow descendant verdict detected.
	flipOverflow := func(a, b *container, nodes *BERReplayComparisons) BERReplayVerdict {
		v := compareContainer(a, b, nodes)
		nodes.Record(a.Items[10].berReplayNode_, b.Items[10].berReplayNode_, BERReplayEqual)
		return v
	}
	if err := CheckBERReplayComparatorForTesting(&cur, &base, flipOverflow); err == nil || !strings.Contains(err.Error(), "overflow") {
		t.Fatalf("flip-overflow comparator error = %v, want overflow mismatch", err)
	}

	// Also confirm direct reflection vs comparator equality on unchanged overflow graph.
	curSame := container{berReplayNode_: rootNode, Items: append([]leaf(nil), base.Items...)}
	if err := CheckBERReplayComparatorForTesting(&curSame, &base, compareContainer); err != nil {
		t.Fatalf("unchanged overflow comparator failed check: %v", err)
	}
}

func TestCompleteGeneratedBERDecodeRejectsInvalidComparators(t *testing.T) {
	type sample struct{ X int }
	v := sample{X: 1}
	encode := func(s *sample, opts ...EncodeOption) ([]byte, error) {
		return EncodeInteger(int64(s.X)), nil
	}
	cmp := func(a, b *sample, nodes *BERReplayComparisons) BERReplayVerdict {
		return CompareBERReplayBool(a.X == b.X)
	}

	if err := CompleteGeneratedBERDecode(nil, &v, encode, nil); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("nil comparator error = %v, want ErrInvalidValue", err)
	}
	if err := CompleteGeneratedBERDecode(nil, &v, encode, cmp, cmp); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("multiple comparators error = %v, want ErrInvalidValue", err)
	}
}

func TestInlineWireProvenanceFastPathSpilloverNestedAndDeferred(t *testing.T) {
	// Root sequence containing two implicit-tagged elements and one nested implicit element.
	root := []byte{
		0x30, 0x0f,
		0x80, 0x03, 0x41, 0x42, 0x43, // elem 1: offset 2..7
		0x81, 0x03, 0x44, 0x45, 0x46, // elem 2: offset 7..12
		0xa2, 0x03, 0x83, 0x01, 0x47, // elem 3: offset 12..17
	}
	opts := TrackBERForm(nil)
	form := decodeFormState(opts)
	if form == nil || form.inlineProv != nil {
		t.Fatal("TrackBERForm(nil) should initialize form with lazy nil inlineProv")
	}
	form.setRootInput(root)

	// First two retags stay strictly inline (form.diag == nil) and resolve identically to the tree.
	r1, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagOctetString, root[2:7], opts...)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagOctetString, root[7:12], opts...)
	if err != nil {
		t.Fatal(err)
	}
	if form.diag != nil || form.inlineProvCount != 2 {
		t.Fatalf("expected 2 inline provenance entries with nil diag, got diag=%v count=%d", form.diag, form.inlineProvCount)
	}
	if got := canonicalWireByte(form, &r1[0]); got != &root[2] {
		t.Fatalf("inline r1 header canonical = %p, want %p", got, &root[2])
	}
	if got := canonicalWireByte(form, &r1[3]); got != &root[5] {
		t.Fatalf("inline r1 body canonical = %p, want %p", got, &root[5])
	}
	if !isByteInFormRoot(form, &r2[4]) {
		t.Fatal("inline r2 body not recognized in form root")
	}
	if off, ok := wireByteOffsetInSpan(form, r1, &root[6]); !ok || off != 4 {
		t.Fatalf("inline wireByteOffsetInSpan = (%d, %v), want (4, true)", off, ok)
	}
	mapping, ok := resolveRootSpanMapping(form, r1)
	if !ok || mapping.rootStart != 2 || mapping.bodyRoot != 3 || mapping.bodyLocal != 1 {
		t.Fatalf("inline resolveRootSpanMapping = (%+v, %v)", mapping, ok)
	}

	// Third retag plus an exact wire clone stay in inline storage.
	r3, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagSequence, root[12:17], opts...)
	if err != nil {
		t.Fatal(err)
	}
	r3Clone := bytes.Clone(r3)
	recordWireClone(form, r3Clone, r3)
	if form.diag != nil || form.inlineProvCount != 4 {
		t.Fatalf("expected 4 inline provenance entries with nil diag, got diag=%v count=%d", form.diag, form.inlineProvCount)
	}
	if got := canonicalWireByte(form, &r3Clone[0]); got != &root[12] {
		t.Fatalf("inline r3Clone header canonical = %p, want %p", got, &root[12])
	}
	if got := canonicalWireByte(form, &r3Clone[3]); got != &root[15] {
		t.Fatalf("inline r3Clone body canonical = %p, want %p", got, &root[15])
	}
	// Fill remaining inline slots so the next entry exceeds inlineWireProvCap and spills cleanly.
	for int(form.inlineProvCount) < inlineWireProvCap {
		if _, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagSequence, root[12:17], opts...); err != nil {
			t.Fatal(err)
		}
	}
	if form.diag != nil || int(form.inlineProvCount) != inlineWireProvCap {
		t.Fatalf("expected %d inline provenance entries before spill, got diag=%v count=%d", inlineWireProvCap, form.diag, form.inlineProvCount)
	}
	// Entry beyond inlineWireProvCap spills inline storage into form.diag.provenance and flushes cleanly.
	r4, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagSet, root[12:17], opts...)
	if err != nil {
		t.Fatal(err)
	}
	if form.diag == nil || form.inlineProvCount != 0 {
		t.Fatalf("expected provenance entry beyond inlineWireProvCap to spill cleanly, got diag=%v count=%d", form.diag, form.inlineProvCount)
	}
	// All entries (flushed r1..r3, r3Clone plus new r4) must resolve accurately after spillover.
	if got := canonicalWireByte(form, &r1[0]); got != &root[2] {
		t.Fatalf("post-spill r1 header canonical = %p, want %p", got, &root[2])
	}
	if got := canonicalWireByte(form, &r1[4]); got != &root[6] {
		t.Fatalf("post-spill r1 body canonical = %p, want %p", got, &root[6])
	}
	if got := canonicalWireByte(form, &r4[0]); got != &root[12] {
		t.Fatalf("post-spill r4 header canonical = %p, want %p", got, &root[12])
	}
	if got := canonicalWireByte(form, &r3Clone[3]); got != &root[15] {
		t.Fatalf("post-spill r3Clone body canonical = %p, want %p", got, &root[15])
	}
	if got := canonicalWireByte(form, &r2[2]); got != &root[9] {
		t.Fatalf("post-spill r2 body canonical = %p, want %p", got, &root[9])
	}
	if got := canonicalWireByte(form, &r3[0]); got != &root[12] {
		t.Fatalf("post-spill r3 header canonical = %p, want %p", got, &root[12])
	}
	if got := canonicalWireByte(form, &r3[4]); got != &root[16] {
		t.Fatalf("post-spill r3 body canonical = %p, want %p", got, &root[16])
	}

	// Nested retag + recordWireClone intersection while inline must flush and preserve every sub-range.
	opts2 := TrackBERForm(nil)
	form2 := decodeFormState(opts2)
	form2.setRootInput(root)
	nested1, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagSequence, root[12:17], opts2...)
	if err != nil {
		t.Fatal(err)
	}
	nested2, err := ReconstructImplicitBERElement(tag.ClassApplication, 5, nested1, opts2...)
	if err != nil {
		t.Fatal(err)
	}
	if form2.diag != nil || form2.inlineProvCount != 2 {
		t.Fatalf("nested retag should stay inline, got diag=%v count=%d", form2.diag, form2.inlineProvCount)
	}
	if got := canonicalWireByte(form2, &nested2[0]); got != &root[12] {
		t.Fatal("nested inline retag lost header canonical provenance")
	}
	if got := canonicalWireByte(form2, &nested2[4]); got != &root[16] {
		t.Fatal("nested inline retag lost body canonical provenance")
	}
	cloned := bytes.Clone(nested2)
	recordWireClone(form2, cloned, nested2)
	if got := canonicalWireByte(form2, &cloned[0]); got != &root[12] {
		t.Fatal("recordWireClone over inline retag lost header provenance")
	}
	if got := canonicalWireByte(form2, &cloned[4]); got != &root[16] {
		t.Fatal("recordWireClone over inline retag lost body provenance")
	}

	// Deferred alphabet string inside an inline-retagged IMPLICIT element must flush and resolve offset.
	opts3 := TrackBERForm(nil)
	form3 := decodeFormState(opts3)
	badIA5Root := []byte{0x30, 0x05, 0x80, 0x03, 0x41, 0xff, 0x42}
	form3.setRootInput(badIA5Root)
	retaggedIA5, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagIA5String, badIA5Root[2:7], opts3...)
	if err != nil {
		t.Fatal(err)
	}
	if form3.diag != nil {
		t.Fatal("single retag unexpectedly allocated diag")
	}
	if err := deferAlphabetString(decodeConfig{form: form3, diagnostics: DefaultDiagnosticLimits()}, retaggedIA5, 0, len(retaggedIA5), &retaggedIA5[2], tag.TagIA5String, nil, "field"); err != nil {
		t.Fatal(err)
	}
	if form3.diag == nil || len(form3.diag.deferredOrder) != 1 {
		t.Fatal("deferAlphabetString did not record deferred entry")
	}
	entry := form3.diag.deferredOrder[0]
	if entry.elementStart != &badIA5Root[2] || entry.source != &badIA5Root[4] {
		t.Fatalf("deferred entry pointers (%p, %p), want (%p, %p)", entry.elementStart, entry.source, &badIA5Root[2], &badIA5Root[4])
	}
	if _, ok := form3.diag.deferredByOffset[2]; !ok {
		t.Fatalf("deferredByOffset missing root offset 2: %v", form3.diag.deferredByOffset)
	}
	// Verify reflect sanity for CompareBERReplayReflectElem inaccessible path too.
	type unexportedHolder struct{ a int }
	u1, u2 := unexportedHolder{a: 1}, unexportedHolder{a: 1}
	var nodes BERReplayComparisons
	got := CompareBERReplayReflectElem(&u1, &u2, 0, false, &nodes)
	want := compareBERValueNodes(reflect.ValueOf(&inaccessibleBERValue[unexportedHolder]{v: u1}).Elem().Field(0), reflect.ValueOf(&inaccessibleBERValue[unexportedHolder]{v: u2}).Elem().Field(0), 0, nil)
	if got != want {
		t.Fatalf("inaccessible reflect elem verdict = %d, want %d", got, want)
	}
}

func TestBERReplayDepth1023To1025MatchesIndependentReference(t *testing.T) {
	type depthNode struct {
		Flag           bool
		Next           *depthNode  `asn1:"optional"`
		berReplayNode_ *ReplayNode `asn1:"-"`
	}
	type depthWrapper struct {
		N              depthNode
		berReplayNode_ *ReplayNode `asn1:"-"`
	}

	var compareNode func(a, b *depthNode, depth int, accessible bool, nodes *BERReplayComparisons) BERReplayVerdict
	compareNode = func(a, b *depthNode, depth int, accessible bool, nodes *BERReplayComparisons) BERReplayVerdict {
		if depth < 0 || depth >= 1024 {
			if depth != 1024 {
				return BERReplayUnknown
			}
			return CompareBERReplayReflectElem(a, b, depth, accessible, nodes)
		}
		r := BERReplayEqual
		if a.Flag != b.Flag {
			r = BERReplayDifferent
		}
		if r != BERReplayDifferent || nodes != nil {
			r = MergeBERReplayVerdict(r, CompareBERReplayPtr(a.Next, b.Next, depth, accessible, true, nodes, compareNode), true)
		}
		if r != BERReplayDifferent {
			r = MergeBERReplayVerdict(r, CompareBERReplayFieldNode(a.berReplayNode_, b.berReplayNode_, depth), false)
		}
		nodes.Record(a.berReplayNode_, b.berReplayNode_, r)
		return r
	}
	compareWrapper := func(a, b *depthWrapper, depth int, accessible bool, nodes *BERReplayComparisons) BERReplayVerdict {
		if depth < 0 || depth >= 1024 {
			if depth != 1024 {
				return BERReplayUnknown
			}
			return CompareBERReplayReflectElem(a, b, depth, accessible, nodes)
		}
		r := BERReplayEqual
		if r != BERReplayDifferent || nodes != nil {
			r = MergeBERReplayVerdict(r, CompareBERReplayFieldStruct(&a.N, &b.N, depth, accessible, nodes, compareNode), true)
		}
		if r != BERReplayDifferent {
			r = MergeBERReplayVerdict(r, CompareBERReplayFieldNode(a.berReplayNode_, b.berReplayNode_, depth), false)
		}
		nodes.Record(a.berReplayNode_, b.berReplayNode_, r)
		return r
	}
	compareRoot := func(a, b *depthWrapper, nodes *BERReplayComparisons) BERReplayVerdict {
		return CompareBERReplayRoot(a, b, nodes, compareWrapper)
	}

	// Build Wrapper -> N (depth 2) -> *N (depth 4) -> ... -> *N (depth 2 + 2*links).
	// Also test direct *depthNode root (depths 1, 3, ..., 1 + 2*links) so we hit
	// exact terminal struct depths 1023 (odd), 1024 (even), and 1025 (odd).
	buildWrapper := func(links int) (*depthWrapper, *depthNode) {
		w := &depthWrapper{berReplayNode_: new(ReplayNode)}
		cur := &w.N
		cur.berReplayNode_ = new(ReplayNode)
		for range links {
			nxt := &depthNode{berReplayNode_: new(ReplayNode)}
			cur.Next = nxt
			cur = nxt
		}
		return w, cur
	}
	cloneWrapper := func(src *depthWrapper) (*depthWrapper, *depthNode) {
		dst := &depthWrapper{berReplayNode_: src.berReplayNode_}
		dst.N = depthNode{Flag: src.N.Flag, berReplayNode_: src.N.berReplayNode_}
		sc, dc := &src.N, &dst.N
		for sc.Next != nil {
			sc = sc.Next
			nxt := &depthNode{Flag: sc.Flag, berReplayNode_: sc.berReplayNode_}
			dc.Next = nxt
			dc = nxt
		}
		return dst, dc
	}

	// 511 links puts terminal depthNode at exact depth 2 + 511*2 = 1024.
	// 510 links -> depth 1022; 512 links -> depth 1026.
	for _, links := range []int{510, 511, 512} {
		base, _ := buildWrapper(links)
		for _, mutation := range []string{"unchanged", "flag-changed", "optional-added"} {
			cur, leaf := cloneWrapper(base)
			switch mutation {
			case "flag-changed":
				leaf.Flag = true
			case "optional-added":
				leaf.Next = &depthNode{Flag: true}
			}
			var refNodes, planNodes, genNodes BERReplayComparisons
			ref := compareBERValueNodesReference(reflect.ValueOf(cur), reflect.ValueOf(base), 0, &refNodes)
			plan := compareBERValueNodes(reflect.ValueOf(cur), reflect.ValueOf(base), 0, &planNodes)
			gen := compareRoot(cur, base, &genNodes)
			if plan != ref || !sameReplayNodeVerdicts(planNodes, refNodes) {
				t.Fatalf("wrapper links=%d %s: plan=%v vs ref=%v", links, mutation, plan, ref)
			}
			if gen != ref || !sameReplayNodeVerdicts(genNodes, refNodes) {
				t.Fatalf("wrapper links=%d %s: gen=%v vs ref=%v", links, mutation, gen, ref)
			}
			if links == 511 && mutation == "flag-changed" && ref != BERReplayUnknown {
				t.Fatalf("wrapper links=511 (depth 1024) flag-changed = %v, want Unknown", ref)
			}
			if links == 511 && mutation == "optional-added" && ref != BERReplayDifferent {
				t.Fatalf("wrapper links=511 (depth 1024) optional-added = %v, want Different", ref)
			}
		}
	}

	// Direct *depthNode root hits odd depths: 511 links -> depth 1 + 511*2 = 1023, 512 links -> depth 1025.
	buildDirect := func(links int) (*depthNode, *depthNode) {
		root := &depthNode{berReplayNode_: new(ReplayNode)}
		cur := root
		for range links {
			nxt := &depthNode{berReplayNode_: new(ReplayNode)}
			cur.Next = nxt
			cur = nxt
		}
		return root, cur
	}
	cloneDirect := func(src *depthNode) (*depthNode, *depthNode) {
		dst := &depthNode{Flag: src.Flag, berReplayNode_: src.berReplayNode_}
		sc, dc := src, dst
		for sc.Next != nil {
			sc = sc.Next
			nxt := &depthNode{Flag: sc.Flag, berReplayNode_: sc.berReplayNode_}
			dc.Next = nxt
			dc = nxt
		}
		return dst, dc
	}
	compareDirectRoot := func(a, b *depthNode, nodes *BERReplayComparisons) BERReplayVerdict {
		return CompareBERReplayRoot(a, b, nodes, compareNode)
	}
	for _, links := range []int{511, 512} {
		base, _ := buildDirect(links)
		for _, mutation := range []string{"unchanged", "flag-changed", "optional-added"} {
			cur, leaf := cloneDirect(base)
			switch mutation {
			case "flag-changed":
				leaf.Flag = true
			case "optional-added":
				leaf.Next = &depthNode{Flag: true}
			}
			var refNodes, planNodes, genNodes BERReplayComparisons
			ref := compareBERValueNodesReference(reflect.ValueOf(cur), reflect.ValueOf(base), 0, &refNodes)
			plan := compareBERValueNodes(reflect.ValueOf(cur), reflect.ValueOf(base), 0, &planNodes)
			gen := compareDirectRoot(cur, base, &genNodes)
			if plan != ref || !sameReplayNodeVerdicts(planNodes, refNodes) {
				t.Fatalf("direct links=%d %s: plan=%v vs ref=%v", links, mutation, plan, ref)
			}
			if gen != ref || !sameReplayNodeVerdicts(genNodes, refNodes) {
				t.Fatalf("direct links=%d %s: gen=%v vs ref=%v", links, mutation, gen, ref)
			}
			if links == 511 && mutation == "flag-changed" && ref != BERReplayDifferent {
				t.Fatalf("direct links=511 (depth 1023) flag-changed = %v, want Different", ref)
			}
			if links == 512 && mutation == "optional-added" && ref != BERReplayUnknown {
				t.Fatalf("direct links=512 (depth 1025) optional-added = %v, want Unknown", ref)
			}
		}
	}
}

func TestBERReplayCopiedEditedChildRejectedInBothPaths(t *testing.T) {
	type child struct {
		N              int64
		berReplayNode_ *ReplayNode `asn1:"-"`
	}
	type parent struct {
		A              child
		B              *child      `asn1:"optional"`
		berReplayNode_ *ReplayNode `asn1:"-"`
	}
	encodeChild := func(c *child, opts ...EncodeOption) ([]byte, error) {
		opts, err := PrepareBERReplay(c.berReplayNode_, opts, nil, c)
		if err != nil {
			return nil, err
		}
		enc, err := EncodeSequence(EncodeInteger(c.N))
		if err != nil {
			return nil, err
		}
		return PreserveEncodedBERNode(enc, c.berReplayNode_, opts), nil
	}
	var encodeParent func(p *parent, opts ...EncodeOption) ([]byte, error)
	encodeParent = func(p *parent, opts ...EncodeOption) ([]byte, error) {
		opts, err := PrepareBERReplay(p.berReplayNode_, opts, func(mode EncodeOption) ([]byte, error) {
			return encodeParent(p, mode)
		}, p)
		if err != nil {
			return nil, err
		}
		if replay, ok := PreparedBERReplay(p.berReplayNode_, opts); ok {
			return replay, nil
		}
		var body []byte
		encA, err := encodeChild(&p.A, opts...)
		if err != nil {
			return nil, err
		}
		RecordGeneratedBERChildPlacement(opts, len(body), encA)
		body = append(body, encA...)
		if p.B != nil {
			encB, err := encodeChild(p.B, opts...)
			if err != nil {
				return nil, err
			}
			RecordGeneratedBERChildPlacement(opts, len(body), encB)
			body = append(body, encB...)
		}
		RecordGeneratedBERContainer(opts, body)
		enc, err := EncodeSequence(body)
		if err != nil {
			return nil, err
		}
		return PreserveEncodedBERNode(enc, p.berReplayNode_, opts), nil
	}

	// Wire: 30 81 05 30 03 02 01 01 (non-canonical outer length, child A = {N: 1}).
	wire := []byte{0x30, 0x81, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01}
	want := []byte{0x30, 0x0a, 0x30, 0x03, 0x02, 0x01, 0x01, 0x30, 0x03, 0x02, 0x01, 0x02}
	for _, withComparator := range []bool{true, false} {
		name := "byte-comparison"
		if withComparator {
			name = "typed-comparator"
		}
		t.Run(name, func(t *testing.T) {
			state := new(ReplayState)
			rootNode := &ReplayNode{state: state, original: bytes.Clone(wire)}
			childNode := &ReplayNode{state: state, original: bytes.Clone(wire[3:])}
			state.root = rootNode
			state.nodeCount = 2
			baseline := parent{A: child{N: 1, berReplayNode_: childNode}, berReplayNode_: rootNode}
			state.setBaseline(func(mode EncodeOption) ([]byte, error) {
				return encodeParent(&baseline, mode)
			})
			if withComparator {
				state.setSame(func(current any, nodes *replayNodeComparisons) berValueComparison {
					return compareBERValueNodes(reflect.ValueOf(current), reflect.ValueOf(&baseline), 0, nodes)
				})
			}
			cur := baseline
			copyC := cur.A
			copyC.N = 2
			cur.B = &copyC
			got, err := encodeParent(&cur)
			if err != nil {
				t.Fatalf("encodeParent: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("got %x, want %x", got, want)
			}
		})
	}
}

func TestQualifyBERExtensionReportsFastAndActivePaths(t *testing.T) {
	wire := []byte{0x30, 0x05, 0x12, 0x03, '1', 'A', '2'}
	// Without diagnostics active, QualifyBERExtensionReports must not allocate.
	plainOpts := TrackBERForm(nil)
	if allocs := testing.AllocsPerRun(50, func() {
		QualifyBERExtensionReports(plainOpts, 0, wire[2:], 5)
	}); allocs != 0 {
		t.Fatalf("QualifyBERExtensionReports fast path allocated %.0f objects, want 0", allocs)
	}

	// With tolerant diagnostics active, it must qualify the path identically to ExtData_[index].
	var log ViolationLog
	tolOpts := TrackBERForm([]DecodeOption{WithTolerance(&log)})
	owned, err := OwnGeneratedBERInput(wire, tolOpts)
	if err != nil {
		t.Fatal(err)
	}
	prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, tolOpts)
	if err != nil {
		t.Fatal(err)
	}
	QualifyBERExtensionReports(ctxOpts, 1, prepared[2:], 5)
	if err := finishDeferredAlphabetStrings(ctxOpts, decodeFormState(ctxOpts)); err != nil {
		t.Fatalf("finishDeferredAlphabetStrings: %v", err)
	}
	records := log.Snapshot()
	if len(records) == 0 || records[0].Path != "ExtData_[1]" {
		t.Fatalf("tolerant reports = %+v, want Path=ExtData_[1]", records)
	}
}

func TestCloneBERValueAndInPlaceEdgeCases(t *testing.T) {
	type customBytes []byte
	type elem struct {
		Data customBytes
	}
	type immutable struct {
		A    int64
		B    string
		Node *ReplayNode
	}
	imm := immutable{A: 7, B: "ok", Node: new(ReplayNode)}
	if allocs := testing.AllocsPerRun(50, func() {
		if err := cloneBERFieldsInPlace(&imm); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("cloneBERFieldsInPlace(immutable) allocated %.0f objects, want 0", allocs)
	}

	type rich struct {
		Raw     []byte
		Empty   []byte
		Named   customBytes
		BigVal  big.Int
		BigPtrA *big.Int
		BigPtrB *big.Int
		Arr     [2][]byte
		Elems   []elem
		Map     map[string][]byte
		Any     any
		Node    *ReplayNode
		Pad     [128]byte
	}
	sharedBig := big.NewInt(1234567890)
	node := new(ReplayNode)
	orig := rich{
		Raw:     []byte{1, 2, 3},
		Empty:   []byte{},
		Named:   customBytes{4, 5},
		BigVal:  *big.NewInt(42),
		BigPtrA: sharedBig,
		BigPtrB: sharedBig,
		Arr:     [2][]byte{{6}, {7}},
		Elems:   []elem{{Data: customBytes{8}}},
		Map:     map[string][]byte{"k": {9}},
		Any:     elem{Data: customBytes{10}},
		Node:    node,
	}
	baseline := orig
	if err := cloneBERFieldsInPlace(&orig); err != nil {
		t.Fatalf("cloneBERFieldsInPlace(rich): %v", err)
	}
	if orig.Empty == nil || len(orig.Empty) != 0 {
		t.Fatalf("Empty slice lost non-nil empty identity: %#v", orig.Empty)
	}
	if orig.BigPtrA != orig.BigPtrB || orig.BigPtrA == baseline.BigPtrA {
		t.Fatal("aliased *big.Int should stay aliased to each other while detached from baseline")
	}
	if orig.Node != node {
		t.Fatal("ReplayNode identity changed during clone")
	}
	orig.Raw[0] = 99
	orig.Named[0] = 99
	orig.BigVal.SetInt64(999)
	orig.BigPtrA.SetInt64(888)
	orig.Arr[0][0] = 99
	orig.Elems[0].Data[0] = 99
	orig.Map["k"][0] = 99
	orig.Any.(elem).Data[0] = 99
	if baseline.Raw[0] != 1 || baseline.Named[0] != 4 || baseline.BigVal.Int64() != 42 ||
		baseline.BigPtrA.Int64() != 1234567890 || baseline.Arr[0][0] != 6 ||
		baseline.Elems[0].Data[0] != 8 || baseline.Map["k"][0] != 9 ||
		baseline.Any.(elem).Data[0] != 10 {
		t.Fatalf("mutating cloned value corrupted baseline: %+v", baseline)
	}

	// Self-cycle via CloneBERValue must terminate and stay detached.
	type cycle struct {
		Data []byte
		Next *cycle
	}
	c := &cycle{Data: []byte{1}}
	c.Next = c
	clonedAny, err := CloneBERValue(c)
	if err != nil {
		t.Fatalf("CloneBERValue(cycle): %v", err)
	}
	cc := clonedAny.(*cycle)
	if cc == c || cc.Next != cc {
		t.Fatalf("CloneBERValue(cycle) did not preserve detached self-cycle")
	}
	cc.Data[0] = 2
	if c.Data[0] != 1 {
		t.Fatal("mutating cloned cycle corrupted original")
	}

	// Unsupported kinds must fail with ErrInvalidValue.
	type badFunc struct{ F func() }
	bf := badFunc{F: func() {}}
	if err := cloneBERFieldsInPlace(&bf); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("cloneBERFieldsInPlace(func) = %v, want ErrInvalidValue", err)
	}
	type badChan struct{ C chan int }
	bc := badChan{C: make(chan int)}
	if _, err := CloneBERValue(&bc); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("CloneBERValue(chan) = %v, want ErrInvalidValue", err)
	}
	type badUnsafe struct{ P unsafe.Pointer }
	bu := badUnsafe{P: unsafe.Pointer(&bf)}
	if _, err := CloneBERValue(&bu); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("CloneBERValue(unsafe.Pointer) = %v, want ErrInvalidValue", err)
	}

	// Fast-path allocation check: two byte slices on a wide struct => 2 allocs only.
	type wide struct {
		A   []byte
		B   []byte
		N   int64
		Pad [256]byte
	}
	srcA := []byte{1, 2}
	srcB := []byte{3, 4}
	w := &wide{N: 5}
	allocs := testing.AllocsPerRun(20, func() {
		w.A = srcA
		w.B = srcB
		if err := cloneBERFieldsInPlace(w); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 2 {
		t.Fatalf("cloneBERFieldsInPlace(wide) allocated %.0f objects, want <= 2", allocs)
	}

	// Slice cycle must terminate and detach.
	type sliceNode struct {
		Val      int
		Children []sliceNode
	}
	sn := make([]sliceNode, 1)
	sn[0].Val = 11
	sn[0].Children = sn
	clonedSNAny, err := CloneBERValue(sn)
	if err != nil {
		t.Fatalf("CloneBERValue(slice cycle): %v", err)
	}
	clonedSN := clonedSNAny.([]sliceNode)
	sn[0].Val = 99
	if clonedSN[0].Val != 11 || clonedSN[0].Children[0].Val != 11 {
		t.Fatalf("cloned slice cycle aliased original: %+v", clonedSN)
	}

	// Self-referential map must terminate and detach.
	selfMap := map[string]any{"k": 1}
	selfMap["self"] = selfMap
	clonedSelfMapAny, err := CloneBERValue(selfMap)
	if err != nil {
		t.Fatalf("CloneBERValue(map cycle): %v", err)
	}
	clonedSelfMap := clonedSelfMapAny.(map[string]any)
	selfMap["k"] = 2
	if clonedSelfMap["k"] != 1 {
		t.Fatalf("cloned map cycle aliased original: %+v", clonedSelfMap)
	}

	// Mutable map keys must be cloned so mutating original key does not mutate clone.
	origKey := big.NewInt(7)
	keyMap := map[*big.Int]int{origKey: 42}
	clonedKeyMapAny, err := CloneBERValue(keyMap)
	if err != nil {
		t.Fatalf("CloneBERValue(mutable map key): %v", err)
	}
	clonedKeyMap := clonedKeyMapAny.(map[*big.Int]int)
	origKey.SetInt64(999)
	for k, v := range clonedKeyMap {
		if k == origKey || k.Int64() != 7 || v != 42 {
			t.Fatalf("cloned map key aliased original: key=%v val=%d", k, v)
		}
	}

	// Defined pointer types inside interface map keys or struct fields must keep
	// their dynamic type while remaining detached from the original target.
	type definedIntPtr *int
	n := 1
	origDefMap := map[any]int{definedIntPtr(&n): 7}
	clonedDefMapAny, err := CloneBERValue(origDefMap)
	if err != nil {
		t.Fatalf("CloneBERValue(defined pointer key): %v", err)
	}
	n = 2
	for k, v := range clonedDefMapAny.(map[any]int) {
		dk, ok := k.(definedIntPtr)
		if !ok {
			t.Fatalf("cloned defined pointer key changed type to %T", k)
		}
		if *dk != 1 || v != 7 {
			t.Fatalf("cloned defined pointer key aliased original: *k=%d v=%d", *dk, v)
		}
	}
	type ifaceHolder struct{ K any }
	n2 := 10
	holder := ifaceHolder{K: definedIntPtr(&n2)}
	if err := cloneBERFieldsInPlace(&holder); err != nil {
		t.Fatalf("cloneBERFieldsInPlace(defined pointer field): %v", err)
	}
	n2 = 20
	dk2, ok := holder.K.(definedIntPtr)
	if !ok || *dk2 != 10 {
		t.Fatalf("cloned defined pointer field = %T (%v), want definedIntPtr(10)", holder.K, holder.K)
	}

	// Distinct pointers to zero-sized fields must not collapse when cloning map[any]int keys.
	type zeroPtr *struct{}
	var slots [2]struct {
		Key struct{}
		Pad byte
	}
	zeroMap := map[any]int{
		zeroPtr(&slots[0].Key): 1,
		zeroPtr(&slots[1].Key): 2,
	}
	clonedZeroAny, err := CloneBERValue(zeroMap)
	if err != nil {
		t.Fatalf("CloneBERValue(zero-size pointer keys): %v", err)
	}
	clonedZero := clonedZeroAny.(map[any]int)
	if len(clonedZero) != 2 || clonedZero[zeroPtr(&slots[0].Key)] != 1 || clonedZero[zeroPtr(&slots[1].Key)] != 2 {
		t.Fatalf("cloned zero-size pointer map collapsed or lost entries: %#v", clonedZero)
	}
}

func TestCheckBERReplayComparatorIdenticalRootPointers(t *testing.T) {
	type replayBox struct {
		A              int
		berReplayNode_ *ReplayNode
	}
	x := replayBox{A: 1, berReplayNode_: &ReplayNode{original: []byte{2, 1, 1}}}
	cmp := func(a, b *replayBox, nodes *BERReplayComparisons) BERReplayVerdict {
		return CompareBERReplayRoot(a, b, nodes, func(x, y *replayBox, depth int, nested bool, n *BERReplayComparisons) BERReplayVerdict {
			if x.A != y.A {
				return BERReplayDifferent
			}
			return BERReplayEqual
		})
	}
	for _, tc := range []struct {
		name string
		l, r *replayBox
	}{
		{"identical", &x, &x},
		{"left-only", &x, nil},
		{"right-only", nil, &x},
		{"both-nil", nil, nil},
	} {
		if err := CheckBERReplayComparatorForTesting(tc.l, tc.r, cmp); err != nil {
			t.Fatalf("CheckBERReplayComparatorForTesting(%s) = %v, want nil", tc.name, err)
		}
	}

	// Optional non-nil empty slice vs nil baseline must match reflection's uninspected flag.
	type optCollections struct {
		Vals []replayBox  `asn1:"optional"`
		Ptrs []*replayBox `asn1:"optional"`
	}
	valCmp := func(a, b *replayBox, depth int, _ bool, n *BERReplayComparisons) BERReplayVerdict {
		r := BERReplayEqual
		if a.A != b.A {
			r = BERReplayDifferent
		}
		return FinishBERReplayStruct(a.berReplayNode_, b.berReplayNode_, depth, r, n)
	}
	optCmp := func(a, b *optCollections, nodes *BERReplayComparisons) BERReplayVerdict {
		return CompareBERReplayRoot(a, b, nodes, func(l, r *optCollections, depth int, acc bool, n *BERReplayComparisons) BERReplayVerdict {
			res := BERReplayEqual
			res = MergeBERReplayVerdict(res, CompareBERReplaySlice(l.Vals, r.Vals, depth, acc, true, n, valCmp), true)
			res = MergeBERReplayVerdict(res, CompareBERReplaySlicePtr(l.Ptrs, r.Ptrs, depth, acc, true, n, valCmp), true)
			return res
		})
	}
	emptyVals := optCollections{Vals: []replayBox{}}
	emptyPtrs := optCollections{Ptrs: []*replayBox{}}
	nilColls := optCollections{}
	if err := CheckBERReplayComparatorForTesting(&emptyVals, &nilColls, optCmp); err != nil {
		t.Fatalf("optional empty []replayBox vs nil mismatch: %v", err)
	}
	if err := CheckBERReplayComparatorForTesting(&emptyPtrs, &nilColls, optCmp); err != nil {
		t.Fatalf("optional empty []*replayBox vs nil mismatch: %v", err)
	}
}

func TestTrackedFormStorageSizeAndDirectLightRoot(t *testing.T) {
	if sz := unsafe.Sizeof(trackedFormStorage{}); sz > 64 {
		t.Fatalf("sizeof(trackedFormStorage) = %d, want <= 64", sz)
	}
	wire := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	opts := TrackBERForm(nil)
	owned, err := OwnGeneratedBERInput(wire, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(ctxOpts) != 1 {
		t.Fatalf("len(ctxOpts) = %d, want 1", len(ctxOpts))
	}
	formOpt, ok := ctxOpts[0].(berFormOption)
	if !ok || formOpt.state == nil || !formOpt.state.hasFlag(formFlagLightActive) {
		t.Fatalf("expected direct light berFormOption root, got %T", ctxOpts[0])
	}
	if allocs := testing.AllocsPerRun(50, func() {
		if err := ValidateDecodeOptions(ctxOpts...); err != nil {
			t.Fatal(err)
		}
		if _, err := decodeOptions(ctxOpts); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("light root option resolution allocated %.0f objects, want 0", allocs)
	}
	childOpts := ChildDecodeOptions(ctxOpts, "field")
	grandOpts := ChildDecodeIndexOptions(childOpts, 3)
	if got := qualifyConstraintPath(grandOpts, "leaf"); got != "field.element[3].leaf" {
		t.Fatalf("qualifyConstraintPath = %q, want %q", got, "field.element[3].leaf")
	}
	parentSizeOpt := ParentCollectionSizeDecodeContext(ctxOpts, "items")
	cfg, err := decodeOptions([]DecodeOption{parentSizeOpt})
	if err != nil || !cfg.collectionSizeChecked || !cfg.hasPath {
		t.Fatalf("ParentCollectionSizeDecodeContext config = %+v, err = %v", cfg, err)
	}
	if got := qualifyConstraintPath([]DecodeOption{parentSizeOpt}, "x"); got != "items.x" {
		t.Fatalf("ParentCollectionSizeDecodeContext path = %q, want %q", got, "items.x")
	}
	idxCtx := ChildDecodeIndexContext(ctxOpts, 2)
	if got := qualifyConstraintPath([]DecodeOption{idxCtx}, "y"); got != "element[2].y" {
		t.Fatalf("ChildDecodeIndexContext path = %q, want %q", got, "element[2].y")
	}
	if err := ValidateDecodeOptions(ChildDecodeIndexOptions(ctxOpts, -1)...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("negative child index err = %v, want ErrInvalidValue", err)
	}
	if err := ValidateDecodeOptions(ChildDecodeOptions(ctxOpts, "bad.path")...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("invalid child component err = %v, want ErrInvalidValue", err)
	}
}
