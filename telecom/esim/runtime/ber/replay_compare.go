// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/replay_compare.go; SHA-256 2c167869e5b30918aea7ed430df8afb9d70c88a409f217c09889cd94cb7e4ac5.
package ber

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"unsafe"

	"github.com/gomaja/go-asn1/telecom/esim/runtime"
)

const maxBERReplayDepth = 1024

// BERReplayVerdict records the three-way outcome of comparing a decoded value
// against its decode-time baseline. Unknown defers to canonical byte-stream
// comparison; Equal proves replay safety; Different proves a semantic change.
type BERReplayVerdict uint8

const (
	BERReplayUnknown BERReplayVerdict = iota
	BERReplayEqual
	BERReplayDifferent
)

// BERReplayComparator compares a decoded value against its decode-time baseline
// and records verdicts for every shared replay node visited.
type BERReplayComparator[T any] func(current, baseline *T, nodes *BERReplayComparisons) BERReplayVerdict

// BERReplayComparisons records per-node replay verdicts for a single root
// comparison. Most generated BER trees have at most eight replay nodes, so
// keeping those entries inline avoids a heap map on every edited encode.
type BERReplayComparisons struct {
	count         int
	inlineNodes   [8]uintptr
	inlineResults [8]BERReplayVerdict
	overflow      map[uintptr]BERReplayVerdict
	poisoned      map[uintptr]struct{}
	uninspected   bool
}

func replayNodeKey(node *ReplayNode) uintptr {
	return uintptr(unsafe.Pointer(node))
}

// MarkUninspected flags that an unmatched branch of the current value was not
// traversed during comparison and may hold a copied ReplayNode from elsewhere.
func (c *BERReplayComparisons) MarkUninspected() {
	if c != nil {
		c.uninspected = true
	}
}

func (c *BERReplayComparisons) poisonKey(node uintptr) {
	if c == nil || node == 0 {
		return
	}
	if c.poisoned == nil {
		c.poisoned = make(map[uintptr]struct{})
	}
	c.poisoned[node] = struct{}{}
}

func (c *BERReplayComparisons) hasKey(node uintptr) bool {
	if c == nil {
		return false
	}
	for index := 0; index < c.count; index++ {
		if c.inlineNodes[index] == node {
			return true
		}
	}
	_, ok := c.overflow[node]
	return ok
}

// Record stores a generated node's verdict when its baseline has the same
// replay identity, and poisons any moved or duplicated replay node identity.
func (c *BERReplayComparisons) Record(node, baseline *ReplayNode, verdict BERReplayVerdict) {
	if c == nil || node == nil {
		return
	}
	key := replayNodeKey(node)
	if node != baseline {
		c.poisonKey(key)
		return
	}
	if c.hasKey(key) {
		c.poisonKey(key)
	}
	c.put(key, verdict)
}

func (c *BERReplayComparisons) put(node uintptr, result BERReplayVerdict) {
	if c == nil {
		return
	}
	for index := 0; index < c.count; index++ {
		if c.inlineNodes[index] == node {
			c.inlineResults[index] = result
			return
		}
	}
	if c.count < len(c.inlineNodes) {
		c.inlineNodes[c.count] = node
		c.inlineResults[c.count] = result
		c.count++
		return
	}
	if c.overflow == nil {
		c.overflow = make(map[uintptr]BERReplayVerdict)
	}
	c.overflow[node] = result
}

func (c *BERReplayComparisons) get(node uintptr) (BERReplayVerdict, bool) {
	if c == nil {
		return BERReplayUnknown, false
	}
	if c.poisoned != nil {
		if _, bad := c.poisoned[node]; bad {
			return BERReplayUnknown, false
		}
	}
	for index := 0; index < c.count; index++ {
		if c.inlineNodes[index] == node {
			return c.inlineResults[index], true
		}
	}
	result, ok := c.overflow[node]
	return result, ok
}

func (c *BERReplayComparisons) rawGet(node uintptr) (BERReplayVerdict, bool) {
	if c == nil {
		return BERReplayUnknown, false
	}
	for index := 0; index < c.count; index++ {
		if c.inlineNodes[index] == node {
			return c.inlineResults[index], true
		}
	}
	result, ok := c.overflow[node]
	return result, ok
}

func (c *BERReplayComparisons) complete(count int) bool {
	if c == nil || len(c.poisoned) != 0 || c.count+len(c.overflow) != count {
		return false
	}
	for index := 0; index < c.count; index++ {
		if c.inlineResults[index] == BERReplayUnknown {
			return false
		}
	}
	for _, result := range c.overflow {
		if result == BERReplayUnknown {
			return false
		}
	}
	return true
}

// NextBERReplayDepth advances the comparison depth by one and reports whether
// the X.690 replay-comparison recursion bound still permits inspection.
func NextBERReplayDepth(depth int) (int, bool) {
	if depth < 0 || depth >= maxBERReplayDepth {
		return 0, false
	}
	return depth + 1, true
}

// MergeBERReplayVerdict folds a field verdict into a struct's accumulated
// verdict. Only value fields and ExtData_ may produce a firm Different result;
// metadata differences downgrade an Equal verdict to Unknown.
func MergeBERReplayVerdict(current, part BERReplayVerdict, firm bool) BERReplayVerdict {
	if part == BERReplayDifferent {
		if firm {
			return BERReplayDifferent
		}
		if current != BERReplayDifferent {
			return BERReplayUnknown
		}
		return current
	}
	if part == BERReplayUnknown && current != BERReplayDifferent {
		return BERReplayUnknown
	}
	return current
}

// MarkBERReplayRootUninspected marks nodes uninspected when T can contain BER
// replay nodes, matching the reference pointer-boundary semantics.
func MarkBERReplayRootUninspected[T any](nodes *BERReplayComparisons) {
	if nodes != nil && berTypeContainsReplay(reflect.TypeFor[T](), make(map[reflect.Type]bool)) {
		nodes.MarkUninspected()
	}
}

// CompareBERReplayRoot performs the root pointer checks shared by all generated
// top-level replay comparators and delegates to the type's value comparator.
func CompareBERReplayRoot[T any](a, b *T, nodes *BERReplayComparisons, cmp func(*T, *T, int, bool, *BERReplayComparisons) BERReplayVerdict) BERReplayVerdict {
	if a == nil || b == nil {
		if a == b {
			return BERReplayEqual
		}
		if a != nil {
			MarkBERReplayRootUninspected[T](nodes)
		}
		return BERReplayUnknown
	}
	if unsafe.Sizeof(*a) == 0 {
		return BERReplayEqual
	}
	if a == b {
		MarkBERReplayRootUninspected[T](nodes)
		return BERReplayUnknown
	}
	return cmp(a, b, 1, true, nodes)
}

// CompareBERReplayFieldNode compares a struct's *ReplayNode field at depth+1.
func CompareBERReplayFieldNode(a, b *ReplayNode, depth int) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayEqual
	}
	return BERReplayUnknown
}

// CompareBERReplayStructBoundary handles out-of-range and exact depth-1024
// struct comparison boundaries so generated struct comparators keep a single
// fast depth guard on the hot path while preserving exact reference semantics.
func CompareBERReplayStructBoundary[T any](a, b *T, depth int, accessible bool, nodes *BERReplayComparisons) BERReplayVerdict {
	if depth != maxBERReplayDepth {
		return BERReplayUnknown
	}
	return CompareBERReplayReflectElem(a, b, depth, accessible, nodes)
}

// FinishBERReplayStruct folds a struct's own *ReplayNode comparison into r,
// records the struct's verdict in nodes, and returns the final verdict.
func FinishBERReplayStruct(a, b *ReplayNode, depth int, r BERReplayVerdict, nodes *BERReplayComparisons) BERReplayVerdict {
	if r != BERReplayDifferent {
		r = MergeBERReplayVerdict(r, CompareBERReplayFieldNode(a, b, depth), false)
	}
	nodes.Record(a, b, r)
	return r
}

// CompareBERReplayFieldStruct compares a struct's embedded or value struct
// field at depth+1.
func CompareBERReplayFieldStruct[T any](a, b *T, depth int, accessible bool, nodes *BERReplayComparisons, cmp func(*T, *T, int, bool, *BERReplayComparisons) BERReplayVerdict) BERReplayVerdict {
	nextDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		nodes.MarkUninspected()
		return BERReplayUnknown
	}
	return cmp(a, b, nextDepth, accessible, nodes)
}

// CompareBERReplayPtr compares a struct's *T field (at depth+1) and its pointee
// (at depth+2) with optional-presence semantics.
func CompareBERReplayPtr[T any](a, b *T, depth int, accessible, optional bool, nodes *BERReplayComparisons, cmp func(*T, *T, int, bool, *BERReplayComparisons) BERReplayVerdict) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		if a != nil && nodes != nil {
			nodes.MarkUninspected()
		}
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		if a != nil {
			nodes.MarkUninspected()
		}
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		if a != nil && nodes != nil {
			nodes.MarkUninspected()
		}
		return BERReplayUnknown
	}
	if unsafe.Sizeof(*a) == 0 {
		return BERReplayEqual
	}
	if a == b {
		nodes.MarkUninspected()
		return BERReplayUnknown
	}
	elemDepth, ok := NextBERReplayDepth(fieldDepth)
	if !ok {
		nodes.MarkUninspected()
		return BERReplayUnknown
	}
	return cmp(a, b, elemDepth, accessible, nodes)
}

// CompareBERReplayPtrEq compares a struct's *T field where T is a comparable
// scalar type (bool, int*, uint*, string).
func CompareBERReplayPtrEq[T comparable](a, b *T, depth int, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if unsafe.Sizeof(*a) == 0 {
		return BERReplayEqual
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayBool(*a == *b)
}

// CompareBERReplayPtrBytes compares a struct's *T field where T has underlying
// type []byte.
func CompareBERReplayPtrBytes[T ~[]byte](a, b *T, depth int, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayBool(bytes.Equal(*a, *b))
}

// CompareBERReplayPtrZero compares a struct's pointer to a zero-size type (such
// as *struct{} for OPTIONAL NULL).
func CompareBERReplayPtrZero[T any](a, b *T, depth int, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	return BERReplayEqual
}

// CompareBERReplaySliceZero compares a struct's []T field where T is a
// zero-size element type (such as SEQUENCE OF NULL / SET OF NULL).
func CompareBERReplaySliceZero[S ~[]T, T any](a, b S, depth int, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	sliceDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if len(a) != len(b) {
		return BERReplayDifferent
	}
	if len(a) == 0 {
		return BERReplayEqual
	}
	if _, ok := NextBERReplayDepth(sliceDepth); !ok {
		return BERReplayUnknown
	}
	return BERReplayEqual
}

// CompareBERReplaySlice compares a struct's []T field (at depth+1) and each
// element (at depth+2), stopping immediately on the first Different element.
func CompareBERReplaySlice[S ~[]T, T any](a, b S, depth int, accessible, optional bool, nodes *BERReplayComparisons, cmp func(*T, *T, int, bool, *BERReplayComparisons) BERReplayVerdict) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		if a != nil && nodes != nil {
			nodes.MarkUninspected()
		}
		return BERReplayDifferent
	}
	sliceDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		if len(a) != 0 {
			nodes.MarkUninspected()
		}
		return BERReplayUnknown
	}
	if len(a) != len(b) {
		if len(a) != 0 && nodes != nil {
			nodes.MarkUninspected()
		}
		return BERReplayDifferent
	}
	if len(a) == 0 {
		return BERReplayEqual
	}
	elemDepth, ok := NextBERReplayDepth(sliceDepth)
	if !ok {
		nodes.MarkUninspected()
		return BERReplayUnknown
	}
	result := BERReplayEqual
	for index := range a {
		part := cmp(&a[index], &b[index], elemDepth, accessible, nodes)
		if part == BERReplayDifferent {
			if index+1 < len(a) && nodes != nil {
				nodes.MarkUninspected()
			}
			return BERReplayDifferent
		}
		if part == BERReplayUnknown {
			result = BERReplayUnknown
		}
	}
	return result
}

// CompareBERReplaySlicePtr compares a struct's []*T field (at depth+1), each
// element pointer (at depth+2), and each non-nil pointee (at depth+3).
func CompareBERReplaySlicePtr[S ~[]*T, T any](a, b S, depth int, accessible, optional bool, nodes *BERReplayComparisons, cmp func(*T, *T, int, bool, *BERReplayComparisons) BERReplayVerdict) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		if a != nil && nodes != nil {
			nodes.MarkUninspected()
		}
		return BERReplayDifferent
	}
	sliceDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		if len(a) != 0 {
			nodes.MarkUninspected()
		}
		return BERReplayUnknown
	}
	if len(a) != len(b) {
		if len(a) != 0 && nodes != nil {
			nodes.MarkUninspected()
		}
		return BERReplayDifferent
	}
	if len(a) == 0 {
		return BERReplayEqual
	}
	ptrDepth, ok := NextBERReplayDepth(sliceDepth)
	if !ok {
		nodes.MarkUninspected()
		return BERReplayUnknown
	}
	result := BERReplayEqual
	for index := range a {
		la, lb := a[index], b[index]
		var part BERReplayVerdict
		if la == nil || lb == nil {
			if la == lb {
				part = BERReplayEqual
			} else {
				if la != nil && nodes != nil {
					nodes.MarkUninspected()
				}
				part = BERReplayUnknown
			}
		} else if unsafe.Sizeof(*la) == 0 {
			part = BERReplayEqual
		} else if la == lb {
			nodes.MarkUninspected()
			part = BERReplayUnknown
		} else if elemDepth, ok := NextBERReplayDepth(ptrDepth); !ok {
			nodes.MarkUninspected()
			part = BERReplayUnknown
		} else {
			part = cmp(la, lb, elemDepth, accessible, nodes)
		}
		if part == BERReplayDifferent {
			if index+1 < len(a) && nodes != nil {
				nodes.MarkUninspected()
			}
			return BERReplayDifferent
		}
		if part == BERReplayUnknown {
			result = BERReplayUnknown
		}
	}
	return result
}

// CompareBERReplaySliceEq compares a struct's []T field of comparable scalars.
func CompareBERReplaySliceEq[S ~[]T, T comparable](a, b S, depth int, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	sliceDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if len(a) != len(b) {
		return BERReplayDifferent
	}
	if len(a) == 0 {
		return BERReplayEqual
	}
	if _, ok := NextBERReplayDepth(sliceDepth); !ok {
		return BERReplayUnknown
	}
	for index := range a {
		if a[index] != b[index] {
			return BERReplayDifferent
		}
	}
	return BERReplayEqual
}

// CompareBERReplaySliceBytes compares a struct's []T field of byte slices (such
// as ExtData_ [][]byte or SEQUENCE OF OCTET STRING).
func CompareBERReplaySliceBytes[S ~[]T, T ~[]byte](a, b S, depth int, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	sliceDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if len(a) != len(b) {
		return BERReplayDifferent
	}
	if len(a) == 0 {
		return BERReplayEqual
	}
	if _, ok := NextBERReplayDepth(sliceDepth); !ok {
		return BERReplayUnknown
	}
	for index := range a {
		if !bytes.Equal(a[index], b[index]) {
			return BERReplayDifferent
		}
	}
	return BERReplayEqual
}

// CompareBERReplayFieldBitString compares a struct's BitString field at depth+1.
func CompareBERReplayFieldBitString(a, b runtime.BitString, depth int, accessible bool) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayBitString(a, b, accessible)
}

// CompareBERReplayFieldPtrBitString compares a struct's *BitString field.
func CompareBERReplayFieldPtrBitString(a, b *runtime.BitString, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayBitString(*a, *b, accessible)
}

// CompareBERReplayFieldRawValue compares a struct's RawValue field at depth+1.
func CompareBERReplayFieldRawValue(a, b runtime.RawValue, depth int, accessible bool) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayRawValue(a, b, accessible)
}

// CompareBERReplayFieldPtrRawValue compares a struct's *RawValue field.
func CompareBERReplayFieldPtrRawValue(a, b *runtime.RawValue, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayRawValue(*a, *b, accessible)
}

// CompareBERReplayFieldReal compares a struct's Real field at depth+1.
func CompareBERReplayFieldReal(a, b runtime.Real, depth int, accessible bool) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayReal(a, b, accessible)
}

// CompareBERReplayFieldPtrReal compares a struct's *Real field.
func CompareBERReplayFieldPtrReal(a, b *runtime.Real, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayReal(*a, *b, accessible)
}

// CompareBERReplayFieldBigInt compares a struct's big.Int field at depth+1.
func CompareBERReplayFieldBigInt(a, b *big.Int, depth int, accessible bool) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayBigInt(a, b, accessible)
}

// CompareBERReplayFieldPtrBigInt compares a struct's *big.Int field.
func CompareBERReplayFieldPtrBigInt(a, b *big.Int, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayBigInt(a, b, accessible)
}

// CompareBERReplayFieldOID compares a struct's ObjectIdentifier field at depth+1.
func CompareBERReplayFieldOID(a, b runtime.ObjectIdentifier, depth int, accessible bool) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayOID(a, b, accessible)
}

// CompareBERReplayFieldPtrOID compares a struct's *ObjectIdentifier field.
func CompareBERReplayFieldPtrOID(a, b *runtime.ObjectIdentifier, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayOID(*a, *b, accessible)
}

// CompareBERReplayFieldRelOID compares a struct's RelativeObjectIdentifier field at depth+1.
func CompareBERReplayFieldRelOID(a, b runtime.RelativeObjectIdentifier, depth int, accessible bool) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayRelOID(a, b, accessible)
}

// CompareBERReplayFieldPtrRelOID compares a struct's *RelativeObjectIdentifier field.
func CompareBERReplayFieldPtrRelOID(a, b *runtime.RelativeObjectIdentifier, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayRelOID(*a, *b, accessible)
}

// CompareBERReplayFieldUTCTime compares a struct's UTCTime field at depth+1.
func CompareBERReplayFieldUTCTime(a, b runtime.UTCTime, depth int, accessible bool) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayUTCTime(a, b, accessible)
}

// CompareBERReplayFieldPtrUTCTime compares a struct's *UTCTime field.
func CompareBERReplayFieldPtrUTCTime(a, b *runtime.UTCTime, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayUTCTime(*a, *b, accessible)
}

// CompareBERReplayFieldGeneralizedTime compares a struct's GeneralizedTime field at depth+1.
func CompareBERReplayFieldGeneralizedTime(a, b runtime.GeneralizedTime, depth int, accessible bool) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayGeneralizedTime(a, b, accessible)
}

// CompareBERReplayFieldPtrGeneralizedTime compares a struct's *GeneralizedTime field.
func CompareBERReplayFieldPtrGeneralizedTime(a, b *runtime.GeneralizedTime, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	if _, ok := NextBERReplayDepth(fieldDepth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayGeneralizedTime(*a, *b, accessible)
}

// CompareBERReplayFieldExternal compares a struct's External value field at depth+1.
func CompareBERReplayFieldExternal(a, b *runtime.External, depth int, accessible bool) BERReplayVerdict {
	nextDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayExternal(a, b, nextDepth, accessible)
}

// CompareBERReplayFieldPtrExternal compares a struct's *External field.
func CompareBERReplayFieldPtrExternal(a, b *runtime.External, depth int, accessible, optional bool) BERReplayVerdict {
	if optional && (a == nil) != (b == nil) {
		return BERReplayDifferent
	}
	fieldDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		return BERReplayUnknown
	}
	if a == nil && b == nil {
		return BERReplayEqual
	}
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	if a == b {
		return BERReplayUnknown
	}
	elemDepth, ok := NextBERReplayDepth(fieldDepth)
	if !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayExternal(a, b, elemDepth, accessible)
}

// CompareBERReplayFieldFloat compares a struct's float32/float64 field at depth+1.
func CompareBERReplayFieldFloat[T ~float32 | ~float64](a, b T, depth int) BERReplayVerdict {
	if _, ok := NextBERReplayDepth(depth); !ok {
		return BERReplayUnknown
	}
	return CompareBERReplayFloat(a, b)
}

// CompareBERReplayBool converts a boolean equality result into a firm verdict.
func CompareBERReplayBool(equal bool) BERReplayVerdict {
	if equal {
		return BERReplayEqual
	}
	return BERReplayDifferent
}

// CompareBERReplayFloat compares two IEEE 754 floating-point values (including
// defined float types) according to X.690 (02/2021) §8.5.9 (one NaN abstract
// value, signed zeros distinct).
func CompareBERReplayFloat[T ~float32 | ~float64](a, b T) BERReplayVerdict {
	return compareBERFloat64s(float64(a), float64(b))
}

func compareBERFloat64s(a, b float64) BERReplayVerdict {
	if math.IsNaN(a) || math.IsNaN(b) {
		return CompareBERReplayBool(math.IsNaN(a) && math.IsNaN(b))
	}
	if a == 0 && b == 0 {
		return CompareBERReplayBool(math.Signbit(a) == math.Signbit(b))
	}
	return CompareBERReplayBool(a == b)
}

// CompareBERReplayBigInt compares two arbitrary-precision integers.
func CompareBERReplayBigInt(a, b *big.Int, accessible bool) BERReplayVerdict {
	if !accessible || a == nil || b == nil {
		return BERReplayUnknown
	}
	return CompareBERReplayBool(a.Cmp(b) == 0)
}

// CompareBERReplayReal compares two ASN.1 REAL values according to
// X.690 (02/2021) §§8.5.4–8.5.9.
func CompareBERReplayReal(a, b runtime.Real, accessible bool) BERReplayVerdict {
	if !accessible {
		return BERReplayUnknown
	}
	return compareBERReals(a, b)
}

func compareBERReals(a, b runtime.Real) BERReplayVerdict {
	if a.Validate() != nil || b.Validate() != nil {
		return BERReplayUnknown
	}
	if a.Kind == runtime.RealFinite && a.Mantissa != nil && a.Base != b.Base {
		return BERReplayDifferent
	}
	comparison, err := compareReal(a, b)
	if err != nil {
		return BERReplayUnknown
	}
	return CompareBERReplayBool(comparison == 0)
}

// CompareBERReplayBitString compares two BIT STRING values according to
// X.690 (02/2021) §8.6.2.2, returning Unknown when only unused bits differ.
func CompareBERReplayBitString(a, b runtime.BitString, accessible bool) BERReplayVerdict {
	if !accessible {
		return BERReplayUnknown
	}
	return compareBERBitStrings(a, b)
}

func compareBERBitStrings(a, b runtime.BitString) BERReplayVerdict {
	if !berBitStringLengthFits(a) || !berBitStringLengthFits(b) || a.BitLength != b.BitLength {
		return BERReplayUnknown
	}
	full := a.BitLength / 8
	if !bytes.Equal(a.Bytes[:full], b.Bytes[:full]) {
		return BERReplayDifferent
	}
	if rem := a.BitLength % 8; rem != 0 {
		mask := ^byte(0) << (8 - rem)
		if a.Bytes[full]&mask != b.Bytes[full]&mask {
			return BERReplayDifferent
		}
	}
	if bytes.Equal(a.Bytes, b.Bytes) {
		return BERReplayEqual
	}
	return BERReplayUnknown
}

// CompareBERReplayRawValue compares two RawValue open/ANY payloads according to
// X.690 (02/2021) §§8.1.2 and 8.14, keeping identifier-only changes Unknown.
func CompareBERReplayRawValue(a, b runtime.RawValue, accessible bool) BERReplayVerdict {
	if !accessible {
		return BERReplayUnknown
	}
	return compareBERRawValues(a, b)
}

func compareBERRawValues(a, b runtime.RawValue) BERReplayVerdict {
	if a.Class == b.Class && a.Tag == b.Tag && a.Constructed == b.Constructed && bytes.Equal(a.Bytes, b.Bytes) {
		return BERReplayEqual
	}
	aTag, aLength, aErr := DecodeTag(a.Bytes)
	bTag, bLength, bErr := DecodeTag(b.Bytes)
	if aErr == nil && bErr == nil &&
		(aTag.Constructed != bTag.Constructed || !bytes.Equal(a.Bytes[aLength:], b.Bytes[bLength:])) {
		return BERReplayDifferent
	}
	return BERReplayUnknown
}

// CompareBERReplayOID compares two OBJECT IDENTIFIER values.
func CompareBERReplayOID(a, b runtime.ObjectIdentifier, accessible bool) BERReplayVerdict {
	if !accessible {
		return BERReplayUnknown
	}
	return CompareBERReplayBool(a == b)
}

// CompareBERReplayRelOID compares two RELATIVE-OID values.
func CompareBERReplayRelOID(a, b runtime.RelativeObjectIdentifier, accessible bool) BERReplayVerdict {
	if !accessible {
		return BERReplayUnknown
	}
	return CompareBERReplayBool(a == b)
}

// CompareBERReplayUTCTime compares two UTCTime lexical values (X.680 (02/2021) §47.3).
func CompareBERReplayUTCTime(a, b runtime.UTCTime, accessible bool) BERReplayVerdict {
	if !accessible {
		return BERReplayUnknown
	}
	return CompareBERReplayBool(a == b)
}

// CompareBERReplayGeneralizedTime compares two GeneralizedTime lexical values (X.680 (02/2021) §46.3).
func CompareBERReplayGeneralizedTime(a, b runtime.GeneralizedTime, accessible bool) BERReplayVerdict {
	if !accessible {
		return BERReplayUnknown
	}
	return CompareBERReplayBool(a == b)
}

type inaccessibleBERValue[T any] struct{ v T }

// CompareBERReplayExternal compares two EXTERNAL values according to
// X.690 (02/2021) §8.18.1, inspecting only the selected encoding payload.
func CompareBERReplayExternal(a, b *runtime.External, depth int, accessible bool) BERReplayVerdict {
	if depth > maxBERReplayDepth || a == nil || b == nil {
		return BERReplayUnknown
	}
	if !accessible {
		la, lb := inaccessibleBERValue[runtime.External]{v: *a}, inaccessibleBERValue[runtime.External]{v: *b}
		return compareBERValueNodes(reflect.ValueOf(&la).Elem().Field(0), reflect.ValueOf(&lb).Elem().Field(0), depth, nil)
	}
	return compareBERExternals(a, b, depth)
}

func compareBERExternals(a, b *runtime.External, depth int) BERReplayVerdict {
	if a.Encoding != b.Encoding || a.DirectReference != b.DirectReference {
		return BERReplayDifferent
	}
	if (a.IndirectReference == nil) != (b.IndirectReference == nil) ||
		(a.DataValueDescriptor == nil) != (b.DataValueDescriptor == nil) {
		return BERReplayUnknown
	}
	if a.IndirectReference != nil && a.IndirectReference.Cmp(b.IndirectReference) != 0 {
		return BERReplayDifferent
	}
	if a.DataValueDescriptor != nil && *a.DataValueDescriptor != *b.DataValueDescriptor {
		return BERReplayDifferent
	}
	switch a.Encoding {
	case runtime.ExternalSingleASN1Type:
		if a.SingleASN1Type.Class == b.SingleASN1Type.Class &&
			a.SingleASN1Type.Tag == b.SingleASN1Type.Tag &&
			a.SingleASN1Type.Constructed == b.SingleASN1Type.Constructed &&
			bytes.Equal(a.SingleASN1Type.Bytes, b.SingleASN1Type.Bytes) {
			return BERReplayEqual
		}
		return BERReplayUnknown
	case runtime.ExternalOctetAligned:
		return CompareBERReplayBool(bytes.Equal(a.OctetAligned, b.OctetAligned))
	case runtime.ExternalArbitrary:
		if _, ok := NextBERReplayDepth(depth); !ok {
			return BERReplayUnknown
		}
		return compareBERBitStrings(a.Arbitrary, b.Arbitrary)
	default:
		return BERReplayUnknown
	}
}

// CompareBERReplayReflectElem falls back to the reflection comparator while
// preserving addressability, accessibility, depth, and descendant recording.
func CompareBERReplayReflectElem[T any](a, b *T, depth int, accessible bool, nodes *BERReplayComparisons) BERReplayVerdict {
	if depth > maxBERReplayDepth || a == nil || b == nil {
		return BERReplayUnknown
	}
	if !accessible {
		la, lb := inaccessibleBERValue[T]{v: *a}, inaccessibleBERValue[T]{v: *b}
		return compareBERValueNodes(reflect.ValueOf(&la).Elem().Field(0), reflect.ValueOf(&lb).Elem().Field(0), depth, nodes)
	}
	return compareBERValueNodes(reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem(), depth, nodes)
}

// CompareBERReplayFieldReflect compares an arbitrary struct field at depth+1
// via reflection, handling optional nil-mismatch presence before recursing.
func CompareBERReplayFieldReflect[T any](a, b *T, depth int, accessible, optional bool, nodes *BERReplayComparisons) BERReplayVerdict {
	if a == nil || b == nil {
		return BERReplayUnknown
	}
	var lv, rv reflect.Value
	if !accessible {
		la, lb := inaccessibleBERValue[T]{v: *a}, inaccessibleBERValue[T]{v: *b}
		lv, rv = reflect.ValueOf(&la).Elem().Field(0), reflect.ValueOf(&lb).Elem().Field(0)
	} else {
		lv, rv = reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem()
	}
	switch lv.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface:
		if optional && berOptionalPresenceDiffers(lv, rv) {
			if !lv.IsNil() && nodes != nil {
				nodes.MarkUninspected()
			}
			return BERReplayDifferent
		}
	}
	nextDepth, ok := NextBERReplayDepth(depth)
	if !ok {
		nodes.MarkUninspected()
		return BERReplayUnknown
	}
	switch lv.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface, reflect.Func:
		if lv.IsNil() && rv.IsNil() {
			return BERReplayEqual
		}
	}
	return compareBERValueNodes(lv, rv, nextDepth, nodes)
}

// CheckBERReplayComparatorsForTesting verifies generated replay comparators
// against the reflection reference at decode completion and on every replay
// comparison. Any discrepancy panics; this option is for differential tests.
func CheckBERReplayComparatorsForTesting() DecodeOption {
	return decodeOptionFunc(func(config *decodeConfig) error {
		config.checkReplayComparator = true
		return nil
	})
}

// CheckBERReplayComparatorForTesting verifies that a generated comparator
// matches the reflection reference on both the root verdict and every recorded
// descendant identity and verdict (including overflow storage).
func CheckBERReplayComparatorForTesting[T any](left, right *T, generated BERReplayComparator[T]) error {
	if generated == nil {
		return fmt.Errorf("%w: nil BER replay comparator", ErrInvalidValue)
	}
	var actual, reference BERReplayComparisons
	got := generated(left, right, &actual)
	want := compareBERValueNodes(reflect.ValueOf(left), reflect.ValueOf(right), 0, &reference)
	if got != want {
		return fmt.Errorf("BER replay verdict mismatch: generated %d, reference %d", got, want)
	}
	actualCount := actual.count + len(actual.overflow)
	referenceCount := reference.count + len(reference.overflow)
	if actualCount != referenceCount {
		return fmt.Errorf("BER replay node count mismatch: generated %d, reference %d", actualCount, referenceCount)
	}
	for index := 0; index < reference.count; index++ {
		if result, ok := actual.rawGet(reference.inlineNodes[index]); !ok || result != reference.inlineResults[index] {
			return fmt.Errorf("BER replay descendant verdict mismatch at inline index %d: generated (%v, %t), reference %v", index, result, ok, reference.inlineResults[index])
		}
	}
	for node, wantVerdict := range reference.overflow {
		if result, ok := actual.rawGet(node); !ok || result != wantVerdict {
			return fmt.Errorf("BER replay descendant verdict mismatch in overflow: generated (%v, %t), reference %v", result, ok, wantVerdict)
		}
	}
	if len(actual.poisoned) != len(reference.poisoned) {
		return fmt.Errorf("BER replay poisoned count mismatch: generated %d, reference %d", len(actual.poisoned), len(reference.poisoned))
	}
	for node := range reference.poisoned {
		if _, ok := actual.poisoned[node]; !ok {
			return fmt.Errorf("BER replay poisoned node %#x missing from generated comparator", node)
		}
	}
	if reference.uninspected && !actual.uninspected {
		return fmt.Errorf("BER replay uninspected flag missed by generated comparator")
	}
	return nil
}
