// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/provenance.go; SHA-256 e4cfa1d7699bc14b48907a66af5c3855e43a81a9fe23263cd720196d834b3a9c.
package ber

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"unsafe"
	"weak"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// intOffsetTree is a Left-Leaning Red-Black ordered set of root-buffer byte
// offsets. Both insertion and range queries run in O(log K) / O(log K + M)
// time regardless of insertion order, avoiding sorting or compaction overhead
// when IMPLICIT reconstructions interleave with opaque qualifications.
type intOffsetTree struct {
	root *intOffsetNode
}

type intOffsetNode struct {
	key         int
	red         bool
	left, right *intOffsetNode
}

func isRedOffset(n *intOffsetNode) bool { return n != nil && n.red }

func rotateLeftOffset(h *intOffsetNode) *intOffsetNode {
	x := h.right
	h.right = x.left
	x.left = h
	x.red = h.red
	h.red = true
	return x
}

func rotateRightOffset(h *intOffsetNode) *intOffsetNode {
	x := h.left
	h.left = x.right
	x.right = h
	x.red = h.red
	h.red = true
	return x
}

func flipColorsOffset(h *intOffsetNode) {
	h.red = !h.red
	h.left.red = !h.left.red
	h.right.red = !h.right.red
}

func insertOffsetNode(h *intOffsetNode, key int) *intOffsetNode {
	if h == nil {
		return &intOffsetNode{key: key, red: true}
	}
	if key < h.key {
		h.left = insertOffsetNode(h.left, key)
	} else if key > h.key {
		h.right = insertOffsetNode(h.right, key)
	} else {
		return h
	}
	if isRedOffset(h.right) && !isRedOffset(h.left) {
		h = rotateLeftOffset(h)
	}
	if isRedOffset(h.left) && isRedOffset(h.left.left) {
		h = rotateRightOffset(h)
	}
	if isRedOffset(h.left) && isRedOffset(h.right) {
		flipColorsOffset(h)
	}
	return h
}

func (t *intOffsetTree) add(key int) {
	t.root = insertOffsetNode(t.root, key)
	t.root.red = false
}

func (t *intOffsetTree) empty() bool { return t.root == nil }

func visitOffsetRange(n *intOffsetNode, lo, hi int, fn func(int)) {
	if n == nil {
		return
	}
	if lo < n.key {
		visitOffsetRange(n.left, lo, hi, fn)
	}
	if n.key >= lo && n.key < hi {
		fn(n.key)
	}
	if n.key < hi {
		visitOffsetRange(n.right, lo, hi, fn)
	}
}

func (t *intOffsetTree) visitRange(lo, hi int, fn func(int)) {
	if t.root == nil || lo >= hi {
		return
	}
	visitOffsetRange(t.root, lo, hi, fn)
}

// wireProvenanceTree is a Left-Leaning Red-Black augmented interval tree of
// reconstructed/cloned byte intervals ordered by dstStart, augmented with
// maxEnd so lookup stays correct even when GC-collected interior keys remain
// inside a newly allocated live interval. Every live node is path-compressed
// directly to the root received buffer, and dstWeak avoids retaining finished
// reconstructed slices or matching GC-reused addresses.
type wireProvenanceTree struct {
	root *wireProvenanceNode
}

type wireProvenanceNode struct {
	dstStart    uintptr
	dstLen      int
	maxEnd      uintptr
	dstWeak     weak.Pointer[byte]
	src         []byte
	collapseSrc bool
	red         bool
	left, right *wireProvenanceNode
}

func (n *wireProvenanceNode) end() uintptr {
	if n.dstLen <= 0 {
		return n.dstStart
	}
	return n.dstStart + uintptr(n.dstLen)
}

func updateProvenanceMaxEnd(n *wireProvenanceNode) {
	if n == nil {
		return
	}
	m := n.end()
	if n.left != nil && n.left.maxEnd > m {
		m = n.left.maxEnd
	}
	if n.right != nil && n.right.maxEnd > m {
		m = n.right.maxEnd
	}
	n.maxEnd = m
}

func isRedProvenance(node *wireProvenanceNode) bool {
	return node != nil && node.red
}

func rotateLeftProvenance(h *wireProvenanceNode) *wireProvenanceNode {
	x := h.right
	h.right = x.left
	x.left = h
	x.red = h.red
	h.red = true
	updateProvenanceMaxEnd(h)
	updateProvenanceMaxEnd(x)
	return x
}

func rotateRightProvenance(h *wireProvenanceNode) *wireProvenanceNode {
	x := h.left
	h.left = x.right
	x.right = h
	x.red = h.red
	h.red = true
	updateProvenanceMaxEnd(h)
	updateProvenanceMaxEnd(x)
	return x
}

func flipColorsProvenance(h *wireProvenanceNode) {
	h.red = !h.red
	h.left.red = !h.left.red
	h.right.red = !h.right.red
}

func insertProvenanceNode(h *wireProvenanceNode, dstStart uintptr, dstLen int, dstWeak weak.Pointer[byte], src []byte, collapseSrc bool) *wireProvenanceNode {
	if h == nil {
		node := &wireProvenanceNode{
			dstStart:    dstStart,
			dstLen:      dstLen,
			dstWeak:     dstWeak,
			src:         src,
			collapseSrc: collapseSrc,
			red:         true,
		}
		node.maxEnd = node.end()
		return node
	}
	if h.dstLen > 0 && h.dstWeak.Value() == nil {
		h.dstLen = 0
	}
	if dstStart < h.dstStart {
		h.left = insertProvenanceNode(h.left, dstStart, dstLen, dstWeak, src, collapseSrc)
	} else if dstStart > h.dstStart {
		h.right = insertProvenanceNode(h.right, dstStart, dstLen, dstWeak, src, collapseSrc)
	} else {
		// Reused address after an earlier reconstructed slice was collected.
		h.dstLen = dstLen
		h.dstWeak = dstWeak
		h.src = src
		h.collapseSrc = collapseSrc
	}
	if isRedProvenance(h.right) && !isRedProvenance(h.left) {
		h = rotateLeftProvenance(h)
	}
	if isRedProvenance(h.left) && isRedProvenance(h.left.left) {
		h = rotateRightProvenance(h)
	}
	if isRedProvenance(h.left) && isRedProvenance(h.right) {
		flipColorsProvenance(h)
	}
	updateProvenanceMaxEnd(h)
	return h
}

func (t *wireProvenanceTree) put(dst []byte, dstAnchor *byte, src []byte, collapseSrc bool) {
	if len(dst) == 0 || len(src) == 0 || dstAnchor == nil {
		return
	}
	dstStart := uintptr(unsafe.Pointer(unsafe.SliceData(dst)))
	t.root = insertProvenanceNode(t.root, dstStart, len(dst), weak.Make(dstAnchor), src, collapseSrc)
	t.root.red = false
}

// find returns the unique live provenance interval containing ptr.
func (t *wireProvenanceTree) find(ptr *byte) *wireProvenanceNode {
	if t == nil || t.root == nil || ptr == nil {
		return nil
	}
	return findProvenanceNode(t.root, uintptr(unsafe.Pointer(ptr)))
}

func findProvenanceNode(node *wireProvenanceNode, pos uintptr) *wireProvenanceNode {
	if node == nil || node.maxEnd <= pos {
		return nil
	}
	if node.dstLen > 0 && pos >= node.dstStart && pos-node.dstStart < uintptr(node.dstLen) {
		if node.dstWeak.Value() != nil {
			return node
		}
		// Dead collected interval: zero its span so it cannot stall future queries.
		node.dstLen = 0
	}
	if node.left != nil && node.left.maxEnd > pos {
		if found := findProvenanceNode(node.left, pos); found != nil {
			if node.dstLen == 0 {
				updateProvenanceMaxEnd(node)
			}
			return found
		}
	}
	if pos > node.dstStart && node.right != nil && node.right.maxEnd > pos {
		if found := findProvenanceNode(node.right, pos); found != nil {
			if node.dstLen == 0 {
				updateProvenanceMaxEnd(node)
			}
			return found
		}
	}
	if node.dstLen == 0 {
		updateProvenanceMaxEnd(node)
	}
	return nil
}

func collectIntersectingProvenance(node *wireProvenanceNode, start, end uintptr, out *[]*wireProvenanceNode) {
	if node == nil || node.maxEnd <= start {
		return
	}
	if node.left != nil && node.left.maxEnd > start {
		collectIntersectingProvenance(node.left, start, end, out)
	}
	if node.dstLen > 0 && node.dstStart < end && node.end() > start {
		if node.dstWeak.Value() != nil {
			*out = append(*out, node)
		} else {
			node.dstLen = 0
		}
	}
	if node.dstStart < end && node.right != nil && node.right.maxEnd > start {
		collectIntersectingProvenance(node.right, start, end, out)
	}
	if node.dstLen == 0 {
		updateProvenanceMaxEnd(node)
	}
}

type deferredAlphabetEntry struct {
	elementStart *byte
	source       *byte
	number       int
	offset       int
	childIndexes []int
	data         []byte
	path         string
	claimed      bool
}

func (f *berFormState) inlineProvCapacity() uint8 {
	if f.inlineProv == nil {
		return inlineWireProvCap
	}
	return f.inlineProvCap
}

func (f *berFormState) inlineProvSlice() []inlineWireProvenance {
	if f == nil || f.inlineProv == nil || f.inlineProvCount == 0 {
		return nil
	}
	return unsafe.Slice(f.inlineProv, int(f.inlineProvCount))
}

func (f *berFormState) inlineProvBacking() []inlineWireProvenance {
	if f.inlineProv == nil {
		buf := new([inlineWireProvCap]inlineWireProvenance)
		f.inlineProv = &buf[0]
		f.inlineProvCap = inlineWireProvCap
	}
	return unsafe.Slice(f.inlineProv, int(f.inlineProvCap))
}

func (f *berFormState) flushInlineProvenance(diag *berFormDiagnostics) {
	entries := f.inlineProvSlice()
	if len(entries) == 0 {
		return
	}
	for _, e := range entries {
		dstSlice := unsafe.Slice(e.dst, int(e.dstLen))
		if e.hdrLen > 0 && e.hdrSrc != nil {
			diag.provenance.put(dstSlice[:e.hdrLen], e.dst, unsafe.Slice(e.hdrSrc, 1), true)
		}
		if e.hdrLen < e.dstLen && e.bodySrc != nil {
			tailLen := int(e.dstLen - e.hdrLen)
			diag.provenance.put(dstSlice[e.hdrLen:], e.dst, unsafe.Slice(e.bodySrc, tailLen), false)
		}
	}
	clear(entries)
	f.inlineProvCount = 0
	f.inlineProvCap = 0
	f.inlineProv = nil
}

func findInlineProvenance(form *berFormState, ptr *byte) (*inlineWireProvenance, uint32) {
	entries := form.inlineProvSlice()
	if ptr == nil || len(entries) == 0 {
		return nil, 0
	}
	pos := uintptr(unsafe.Pointer(ptr))
	for i := len(entries) - 1; i >= 0; i-- {
		e := &entries[i]
		start := uintptr(unsafe.Pointer(e.dst))
		if pos >= start && pos-start < uintptr(e.dstLen) {
			return e, uint32(pos - start)
		}
	}
	return nil, 0
}

func inlineProvenanceIntersects(form *berFormState, span []byte) bool {
	entries := form.inlineProvSlice()
	if len(entries) == 0 || len(span) == 0 {
		return false
	}
	origStart := uintptr(unsafe.Pointer(unsafe.SliceData(span)))
	origEnd := origStart + uintptr(len(span))
	for i := range entries {
		e := &entries[i]
		eStart := uintptr(unsafe.Pointer(e.dst))
		eEnd := eStart + uintptr(e.dstLen)
		if origStart < eEnd && eStart < origEnd {
			return true
		}
	}
	return false
}

func recordHeaderBodyProvenance(form *berFormState, dst []byte, headerLen int, hdrSrc, body []byte) {
	if form == nil || len(dst) == 0 {
		return
	}
	if form.diag == nil && form.inlineProvCount < form.inlineProvCapacity() &&
		len(dst) <= math.MaxInt32 && headerLen >= 0 && headerLen <= len(dst) {
		bodyLen := len(dst) - headerLen
		if (headerLen == 0 || len(hdrSrc) != 0) && (bodyLen == 0 || len(body) == bodyLen) {
			canInline := true
			var resolvedBody *byte
			if bodyLen > 0 {
				if inlineProvenanceIntersects(form, body) {
					e, off := findInlineProvenance(form, &body[0])
					if e != nil && off >= e.hdrLen && e.bodySrc != nil && uintptr(len(body)) <= uintptr(e.dstLen-off) {
						bodySlice := unsafe.Slice(e.bodySrc, int(e.dstLen-e.hdrLen))
						resolvedBody = &bodySlice[off-e.hdrLen]
					} else {
						// Body crosses a prior collapsed header boundary (e.g., retagging a
						// dual-tagged CHOICE reconstruction); split precisely in the tree.
						canInline = false
					}
				} else {
					resolvedBody = &body[0]
				}
			}
			if canInline {
				var resolvedHdr *byte
				if headerLen > 0 {
					resolvedHdr = canonicalWireByte(form, &hdrSrc[0])
				}
				backing := form.inlineProvBacking()
				backing[form.inlineProvCount] = inlineWireProvenance{
					dst:     &dst[0],
					hdrSrc:  resolvedHdr,
					bodySrc: resolvedBody,
					dstLen:  uint32(len(dst)),
					hdrLen:  uint32(headerLen),
				}
				form.inlineProvCount++
				return
			}
		}
	}
	diag := form.ensureDiag()
	if headerLen > 0 && len(hdrSrc) != 0 && headerLen <= len(dst) {
		resolved := canonicalWireByte(form, &hdrSrc[0])
		hdr := hdrSrc[:1]
		if resolved != nil {
			hdr = unsafe.Slice(resolved, 1)
		}
		diag.provenance.put(dst[:headerLen], &dst[0], hdr, true)
	}
	if headerLen < len(dst) && len(body) == len(dst)-headerLen {
		recordWireSpanMapped(diag, dst[headerLen:], &dst[0], body)
	}
}

func recordWireSpanMapped(diag *berFormDiagnostics, dst []byte, owner *byte, original []byte) {
	if diag == nil || len(dst) == 0 || len(dst) != len(original) {
		return
	}
	if diag.provenance.root == nil {
		diag.provenance.put(dst, owner, original, false)
		return
	}
	origStart := uintptr(unsafe.Pointer(unsafe.SliceData(original)))
	origEnd := origStart + uintptr(len(original))
	var nodes []*wireProvenanceNode
	collectIntersectingProvenance(diag.provenance.root, origStart, origEnd, &nodes)
	if len(nodes) == 0 {
		diag.provenance.put(dst, owner, original, false)
		return
	}
	cursor := 0
	for _, node := range nodes {
		lo := max(node.dstStart, origStart)
		hi := min(node.end(), origEnd)
		if hi <= lo {
			continue
		}
		dstLo := int(lo - origStart)
		dstHi := int(hi - origStart)
		if dstLo > cursor {
			diag.provenance.put(dst[cursor:dstLo], owner, original[cursor:dstLo], false)
		}
		if node.collapseSrc {
			diag.provenance.put(dst[dstLo:dstHi], owner, node.src, true)
		} else {
			srcOff := int(lo - node.dstStart)
			srcLen := dstHi - dstLo
			if srcOff >= 0 && srcLen <= len(node.src)-srcOff {
				diag.provenance.put(dst[dstLo:dstHi], owner, node.src[srcOff:srcOff+srcLen], false)
			}
		}
		cursor = dstHi
	}
	if cursor < len(dst) {
		diag.provenance.put(dst[cursor:], owner, original[cursor:], false)
	}
}

// recordWireClone preserves arbitrary header/body provenance across a full
// slice clone (e.g., proof-mode detached ownership of an IMPLICIT or
// dual-tagged CHOICE reconstruction), path-compressing every sub-range back
// to the root buffer.
func recordWireClone(form *berFormState, cloned, original []byte) {
	if form == nil || len(cloned) == 0 || len(cloned) != len(original) {
		return
	}
	if form.diag == nil && form.inlineProvCount < form.inlineProvCapacity() && len(cloned) <= math.MaxInt32 {
		if !inlineProvenanceIntersects(form, original) {
			backing := form.inlineProvBacking()
			backing[form.inlineProvCount] = inlineWireProvenance{
				dst:     &cloned[0],
				bodySrc: &original[0],
				dstLen:  uint32(len(cloned)),
			}
			form.inlineProvCount++
			return
		}
		if e, off := findInlineProvenance(form, &original[0]); e != nil && off == 0 && int(e.dstLen) == len(original) {
			backing := form.inlineProvBacking()
			backing[form.inlineProvCount] = inlineWireProvenance{
				dst:     &cloned[0],
				hdrSrc:  e.hdrSrc,
				bodySrc: e.bodySrc,
				dstLen:  e.dstLen,
				hdrLen:  e.hdrLen,
			}
			form.inlineProvCount++
			return
		}
	}
	diag := form.ensureDiag()
	recordWireSpanMapped(diag, cloned, &cloned[0], original)
}

func recordImplicitRetagProvenance(form *berFormState, reconstructed []byte, newTagLen int, received []byte, oldTagLen int) {
	if form == nil || len(reconstructed) == 0 || len(received) == 0 {
		return
	}
	var body []byte
	if newTagLen < len(reconstructed) && oldTagLen < len(received) && len(reconstructed)-newTagLen == len(received)-oldTagLen {
		body = received[oldTagLen:]
	}
	recordHeaderBodyProvenance(form, reconstructed, newTagLen, received[:1], body)
}

func canonicalWireByte(form *berFormState, ptr *byte) *byte {
	if form == nil || ptr == nil {
		return ptr
	}
	if form.diag == nil {
		e, off := findInlineProvenance(form, ptr)
		if e == nil {
			return ptr
		}
		if off < e.hdrLen {
			if e.hdrSrc != nil {
				return e.hdrSrc
			}
			return ptr
		}
		if e.bodySrc != nil {
			bodySlice := unsafe.Slice(e.bodySrc, int(e.dstLen-e.hdrLen))
			return &bodySlice[off-e.hdrLen]
		}
		return ptr
	}
	if form.diag.provenance.root == nil {
		return ptr
	}
	node := form.diag.provenance.find(ptr)
	if node == nil {
		return ptr
	}
	if node.collapseSrc {
		return unsafe.SliceData(node.src)
	}
	offset := uintptr(unsafe.Pointer(ptr)) - node.dstStart
	if offset >= uintptr(len(node.src)) {
		return ptr
	}
	return &node.src[offset]
}

func resolveContiguousWireSpan(form *berFormState, span []byte) []byte {
	if form == nil || len(span) == 0 {
		return span
	}
	if form.diag == nil {
		e, off := findInlineProvenance(form, &span[0])
		if e == nil || off < e.hdrLen || e.bodySrc == nil {
			return span
		}
		bodyLen := e.dstLen - e.hdrLen
		bodyOff := off - e.hdrLen
		if uintptr(len(span)) > uintptr(bodyLen-bodyOff) {
			return span
		}
		bodySlice := unsafe.Slice(e.bodySrc, int(bodyLen))
		return bodySlice[bodyOff : bodyOff+uint32(len(span))]
	}
	if form.diag.provenance.root == nil {
		return span
	}
	node := form.diag.provenance.find(&span[0])
	if node == nil || node.collapseSrc {
		return span
	}
	offset := uintptr(unsafe.Pointer(&span[0])) - node.dstStart
	if offset > uintptr(len(node.src)) || uintptr(len(span)) > uintptr(len(node.src))-offset {
		return span
	}
	start := int(offset)
	return node.src[start : start+len(span)]
}

func byteOffsetInSlice(slice []byte, target *byte) (int, bool) {
	if len(slice) == 0 || target == nil {
		return 0, false
	}
	start := uintptr(unsafe.Pointer(unsafe.SliceData(slice)))
	pos := uintptr(unsafe.Pointer(target))
	if pos < start || pos-start >= uintptr(len(slice)) {
		return 0, false
	}
	return int(pos - start), true
}

func isByteInFormRoot(form *berFormState, ptr *byte) bool {
	if form == nil || ptr == nil {
		return false
	}
	root := form.rootInputSlice()
	if len(root) == 0 {
		return false
	}
	if _, ok := byteOffsetInSlice(root, ptr); ok {
		return true
	}
	canonical := canonicalWireByte(form, ptr)
	_, ok := byteOffsetInSlice(root, canonical)
	return ok
}

func isSliceInFormRoot(form *berFormState, data []byte) bool {
	if form == nil || len(data) == 0 || form.rootLen == 0 {
		return false
	}
	return isByteInFormRoot(form, &data[0])
}

func isSliceValidatedInFormRoot(form *berFormState, data []byte, tolerant bool) bool {
	return form != nil && !form.hasFlag(formFlagCompleted) && form.hasFlag(formFlagPreflightValidated) && (!form.hasFlag(formFlagPreflightTolerant) || tolerant) && isSliceInFormRoot(form, data)
}

func inActiveGeneratedPreflight(form *berFormState, ptr *byte) bool {
	return form != nil && !form.hasFlag(formFlagCompleted) && form.hasFlag(formFlagGeneratedPreflight) && isByteInFormRoot(form, ptr)
}

func collapsedPrefixLen(form *berFormState, span []byte) int {
	if form == nil || len(span) == 0 {
		return 0
	}
	if form.diag == nil {
		if e, off := findInlineProvenance(form, &span[0]); e != nil && off < e.hdrLen {
			rem := int(e.hdrLen - off)
			if rem > len(span) {
				rem = len(span)
			}
			return rem
		}
		return 0
	}
	if form.diag.provenance.root == nil {
		return 0
	}
	hdrLen := 0
	for hdrLen < len(span) {
		node := form.diag.provenance.find(&span[hdrLen])
		if node == nil || !node.collapseSrc {
			break
		}
		ptr := uintptr(unsafe.Pointer(&span[hdrLen]))
		step := int(node.end() - ptr)
		if step <= 0 {
			break
		}
		if step > len(span)-hdrLen {
			return len(span)
		}
		hdrLen += step
	}
	return hdrLen
}

func wireByteOffsetInSpan(form *berFormState, span []byte, target *byte) (int, bool) {
	if len(span) == 0 || target == nil {
		return 0, false
	}
	if canonicalWireByte(form, &span[0]) == target {
		return 0, true
	}
	if offset, ok := byteOffsetInSlice(resolveContiguousWireSpan(form, span), target); ok {
		return offset, true
	}
	if form.hasProvenance() {
		if hdrLen := collapsedPrefixLen(form, span); hdrLen > 0 && hdrLen < len(span) {
			if offset, ok := byteOffsetInSlice(resolveContiguousWireSpan(form, span[hdrLen:]), target); ok {
				return hdrLen + offset, true
			}
		}
		if _, tagLen, err := DecodeTag(span); err == nil && tagLen > 0 && tagLen < len(span) {
			if offset, ok := byteOffsetInSlice(resolveContiguousWireSpan(form, span[tagLen:]), target); ok {
				return tagLen + offset, true
			}
		}
	}
	return 0, false
}

// ReconstructImplicitBERElement replaces an IMPLICIT outer identifier with the
// referenced type's identifier while binding the reconstructed octets back to
// the received message for tolerant diagnostics and opaque markers.
// ITU-T X.690 (02/2021) §8.14.4.
func ReconstructImplicitBERElement(tagClass tag.Class, tagNum int, received []byte, options ...DecodeOption) ([]byte, error) {
	config, err := decodeOptions(options)
	if err != nil {
		return nil, err
	}
	if tagClass > tag.ClassPrivate || tagNum < 0 {
		if _, _, tagErr := DecodeTag(received); tagErr != nil {
			return nil, fmt.Errorf("retag implicit value: %w", tagErr)
		}
	}
	reconstructed, newTagLen, oldTagLen, err := encodeImplicitTagWithClass(tagClass, tagNum, received)
	if err != nil {
		return nil, err
	}
	if config.form != nil {
		recordImplicitRetagProvenance(config.form, reconstructed, newTagLen, received, oldTagLen)
	}
	return reconstructed, nil
}

func decodeFormState(options []DecodeOption) *berFormState {
	if len(options) == 1 {
		switch value := options[0].(type) {
		case *generatedDecodeOption:
			return value.formState()
		case berFormOption:
			return value.state
		}
	}
	for _, option := range options {
		switch value := option.(type) {
		case *generatedDecodeOption:
			if form := value.formState(); form != nil {
				return form
			}
		case berFormOption:
			if value.state != nil {
				return value.state
			}
		case diagnosticChildOption:
			if form := decodeFormState(value.options); form != nil {
				return form
			}
		}
	}
	return nil
}

func decodeReportJournal(options []DecodeOption) *stageJournal {
	for _, option := range options {
		switch value := option.(type) {
		case *generatedDecodeOption:
			if value != nil && value.config != nil && value.config.reportJournal != nil {
				return value.config.reportJournal
			}
		case *toleranceOption:
			if value != nil && value.journal != nil {
				return value.journal
			}
		case diagnosticChildOption:
			if journal := decodeReportJournal(value.options); journal != nil {
				return journal
			}
		}
	}
	return nil
}

func pathDepth(path string) int {
	if path == "" {
		return 0
	}
	return strings.Count(path, ".") + 1
}

// berChildIndexesAtOffsets computes the zero-based BER child index path from
// data[0] to every target offset in strictly increasing sortedTargets in a
// single linear traversal of data.
func berChildIndexesAtOffsets(data []byte, sortedTargets []int, limits DecodeLimits) map[int][]int {
	if len(sortedTargets) == 0 || len(data) == 0 {
		return nil
	}
	result := make(map[int][]int, len(sortedTargets))
	targetIdx := 0
	for targetIdx < len(sortedTargets) && sortedTargets[targetIdx] <= 0 {
		targetIdx++
	}
	if targetIdx >= len(sortedTargets) {
		return result
	}
	type walkFrame struct {
		end        int
		indefinite bool
		index      int
		nextChild  int
	}
	var initial [8]walkFrame
	initial[0].end = len(data)
	stack := initial[:1]
	pos, elements := 0, 0
	for len(stack) != 0 && targetIdx < len(sortedTargets) {
		parent := stack[len(stack)-1]
		if pos == parent.end {
			if parent.indefinite {
				return result
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if pos < 0 || pos > parent.end {
			return result
		}
		if parent.indefinite && parent.end-pos >= 2 && data[pos] == 0 && data[pos+1] == 0 {
			pos += 2
			stack = stack[:len(stack)-1]
			continue
		}
		for targetIdx < len(sortedTargets) && sortedTargets[targetIdx] < pos {
			targetIdx++
		}
		if targetIdx >= len(sortedTargets) {
			return result
		}
		if pos == sortedTargets[targetIdx] {
			var indexes []int
			if len(stack) > 1 {
				indexes = make([]int, 0, len(stack)-1)
				for _, ancestor := range stack[2:] {
					indexes = append(indexes, ancestor.index)
				}
				indexes = append(indexes, parent.nextChild)
			}
			result[pos] = indexes
			targetIdx++
			if targetIdx >= len(sortedTargets) {
				return result
			}
		}
		if elements >= limits.MaxElements {
			return result
		}
		t, tagLen, err := DecodeTag(data[pos:parent.end])
		if err != nil || tagLen <= 0 || tagLen > parent.end-pos {
			return result
		}
		length, indefinite, lenLen, err := DecodeLength(data[pos+tagLen : parent.end])
		if err != nil || lenLen <= 0 || lenLen > parent.end-pos-tagLen {
			return result
		}
		elements++
		childIndex := parent.nextChild
		stack[len(stack)-1].nextChild++
		start := pos + tagLen + lenLen
		if indefinite {
			if !t.Constructed || len(stack) > limits.MaxDepth {
				return result
			}
			stack = append(stack, walkFrame{end: parent.end, indefinite: true, index: childIndex})
			pos = start
			continue
		}
		if length > parent.end-start {
			return result
		}
		end := start + length
		if t.Constructed && sortedTargets[targetIdx] < end {
			if len(stack) > limits.MaxDepth {
				return result
			}
			stack = append(stack, walkFrame{end: end, index: childIndex})
			pos = start
			continue
		}
		pos = end
	}
	return result
}

func formatChildIndexesPath(base string, indexes []int) string {
	if len(indexes) == 0 {
		return base
	}
	parts := make([]string, 0, len(indexes)+1)
	if base != "" {
		parts = append(parts, base)
	}
	for _, index := range indexes {
		parts = append(parts, fmt.Sprintf("child[%d]", index))
	}
	return strings.Join(parts, ".")
}

func appendOpaqueChildIndexes(base string, span []byte, localOffset int, limits DecodeLimits) string {
	if localOffset <= 0 {
		return base
	}
	indexesByOffset := berChildIndexesAtOffsets(span, []int{localOffset}, limits)
	return formatChildIndexesPath(base, indexesByOffset[localOffset])
}

func recordPreflightReportIndex(form *berFormState, canonicalStart *byte, key wireViolationKey) {
	root := form.rootInputSlice()
	if form == nil || canonicalStart == nil || len(root) == 0 {
		return
	}
	offset, ok := byteOffsetInSlice(root, canonicalStart)
	if !ok {
		return
	}
	diag := form.ensureDiag()
	if diag.preflightSeen == nil {
		diag.preflightSeen = make(map[wireViolationKey]struct{})
	}
	if _, exists := diag.preflightSeen[key]; exists {
		return
	}
	diag.preflightSeen[key] = struct{}{}
	if diag.preflightByOffset == nil {
		diag.preflightByOffset = make(map[int][]wireViolationKey)
	}
	keys := diag.preflightByOffset[offset]
	if len(keys) == 0 {
		diag.preflightOffsets.add(offset)
	}
	diag.preflightByOffset[offset] = append(keys, key)
}

// QualifyBEROpaqueReports qualifies pending tolerant string reports and
// deferred opaque alphabet entries contained in raw[:length] without altering
// strict preflight-probe paths. Used for unknown extensions and EXTERNAL values.
func QualifyBEROpaqueReports(options []DecodeOption, name string, raw []byte, length int) {
	qualifyOpaquePreflightReports(options, name, raw, length)
}

// QualifyBERExtensionReports qualifies pending tolerant string reports and
// deferred opaque alphabet entries for ExtData_[index] without formatting the
// extension field name unless diagnostics are active.
func QualifyBERExtensionReports(options []DecodeOption, index int, raw []byte, length int) {
	form := decodeFormState(options)
	if form == nil || form.diag == nil || (len(form.diag.preflightByOffset) == 0 && len(form.diag.deferredOrder) == 0) {
		return
	}
	qualifyOpaquePreflightReports(options, fmt.Sprintf("ExtData_[%d]", index), raw, length)
}

type rootSpanMapping struct {
	rootStart int
	rootEnd   int
	bodyRoot  int
	bodyLocal int
}

func (m rootSpanMapping) localOffset(rootOff int) (int, bool) {
	if rootOff == m.rootStart {
		return 0, true
	}
	if rootOff >= m.bodyRoot && rootOff < m.rootEnd {
		return m.bodyLocal + (rootOff - m.bodyRoot), true
	}
	return 0, false
}

func resolveRootSpanMapping(form *berFormState, span []byte) (rootSpanMapping, bool) {
	root := form.rootInputSlice()
	if form == nil || len(root) == 0 || len(span) == 0 {
		return rootSpanMapping{}, false
	}
	canonical := resolveContiguousWireSpan(form, span)
	if start, ok := byteOffsetInSlice(root, &canonical[0]); ok && len(canonical) <= len(root)-start {
		return rootSpanMapping{rootStart: start, rootEnd: start + len(canonical), bodyRoot: start, bodyLocal: 0}, true
	}
	hdrLen := collapsedPrefixLen(form, span)
	if hdrLen > 0 {
		rootStart, ok := byteOffsetInSlice(root, canonicalWireByte(form, &span[0]))
		if !ok {
			return rootSpanMapping{}, false
		}
		if hdrLen == len(span) {
			return rootSpanMapping{rootStart: rootStart, rootEnd: rootStart + 1, bodyRoot: rootStart + 1, bodyLocal: hdrLen}, true
		}
		body := resolveContiguousWireSpan(form, span[hdrLen:])
		bodyRoot, ok := byteOffsetInSlice(root, &body[0])
		if !ok || len(body) > len(root)-bodyRoot {
			return rootSpanMapping{}, false
		}
		return rootSpanMapping{
			rootStart: rootStart,
			rootEnd:   bodyRoot + len(body),
			bodyRoot:  bodyRoot,
			bodyLocal: hdrLen,
		}, true
	}
	return rootSpanMapping{}, false
}

func qualifyOpaquePreflightReports(options []DecodeOption, name string, raw []byte, length int) {
	form := decodeFormState(options)
	if form == nil || form.diag == nil || (len(form.diag.preflightByOffset) == 0 && len(form.diag.deferredOrder) == 0) || generatedPreflightProbeActive(options) {
		return
	}
	diag := form.diag
	if length <= 0 || length > len(raw) {
		return
	}
	config, err := decodeOptions(options)
	if err != nil {
		return
	}
	span := raw[:length]
	basePath := qualifyConstraintPath(options, name)
	mapping, hasRange := resolveRootSpanMapping(form, span)

	type matchedReport struct {
		record      Violation
		localOffset int
	}
	type matchedDeferred struct {
		entry       *deferredAlphabetEntry
		localOffset int
	}
	var preflightMatches []matchedReport
	var deferredMatches []matchedDeferred

	if len(diag.preflightByOffset) != 0 && config.tolerant && config.violations != nil && config.reportScope != nil {
		config.reportScope.mu.Lock()
		if hasRange && !diag.preflightOffsets.empty() {
			diag.preflightOffsets.visitRange(mapping.rootStart, mapping.rootEnd, func(off int) {
				localOffset, ok := mapping.localOffset(off)
				if !ok {
					return
				}
				for _, wireKey := range diag.preflightByOffset[off] {
					recIdx, exists := config.reportScope.ledger.wire[wireKey]
					if !exists || recIdx < 0 || recIdx >= len(config.reportScope.ledger.records) {
						continue
					}
					record := config.reportScope.ledger.records[recIdx]
					if !record.preflight {
						continue
					}
					preflightMatches = append(preflightMatches, matchedReport{record: record, localOffset: localOffset})
				}
			})
		} else {
			for _, record := range config.reportScope.ledger.records {
				if !record.preflight {
					continue
				}
				if localOffset, ok := wireByteOffsetInSpan(form, span, record.source.Value()); ok {
					preflightMatches = append(preflightMatches, matchedReport{record: record, localOffset: localOffset})
				}
			}
		}
		config.reportScope.mu.Unlock()
	}

	if len(diag.deferredOrder) != 0 {
		if hasRange && !diag.deferredOffsets.empty() {
			diag.deferredOffsets.visitRange(mapping.rootStart, mapping.rootEnd, func(off int) {
				localOffset, ok := mapping.localOffset(off)
				if !ok {
					return
				}
				entry := diag.deferredByOffset[off]
				if entry == nil || entry.claimed {
					return
				}
				deferredMatches = append(deferredMatches, matchedDeferred{entry: entry, localOffset: localOffset})
			})
		} else {
			for _, entry := range diag.deferredOrder {
				if entry.claimed {
					continue
				}
				if localOffset, ok := wireByteOffsetInSpan(form, span, entry.elementStart); ok {
					deferredMatches = append(deferredMatches, matchedDeferred{entry: entry, localOffset: localOffset})
				}
			}
		}
	}

	if len(preflightMatches) == 0 && len(deferredMatches) == 0 {
		return
	}

	// Resolve all positive child offsets in one linear walk of span.
	var targetOffsets []int
	for _, match := range preflightMatches {
		if match.localOffset > 0 {
			targetOffsets = append(targetOffsets, match.localOffset)
		}
	}
	for _, match := range deferredMatches {
		if match.localOffset > 0 {
			targetOffsets = append(targetOffsets, match.localOffset)
		}
	}
	var indexesByOffset map[int][]int
	var childPathCache map[int]string
	if len(targetOffsets) != 0 {
		slices.Sort(targetOffsets)
		targetOffsets = slices.Compact(targetOffsets)
		indexesByOffset = berChildIndexesAtOffsets(span, targetOffsets, config.limits)
		childPathCache = make(map[int]string, len(targetOffsets))
	}
	resolveChildPath := func(localOffset int) string {
		if localOffset <= 0 {
			return basePath
		}
		if cached, ok := childPathCache[localOffset]; ok {
			return cached
		}
		resolved := formatChildIndexesPath(basePath, indexesByOffset[localOffset])
		childPathCache[localOffset] = resolved
		return resolved
	}

	for _, match := range preflightMatches {
		updated := match.record
		updated.Path = resolveChildPath(match.localOffset)
		updated.preflight = false
		// The record is already reserved under wireViolationKey, so upgrading
		// it consumes no extra budget and stays idempotent across stages.
		_ = config.violations.appendWithJournal(updated, config.diagnostics, config.reportJournal)
	}
	for _, match := range deferredMatches {
		qualified := resolveChildPath(match.localOffset)
		setDeferredEntryPath(match.entry, qualified, config.reportJournal)
	}
}

func setDeferredEntryPath(entry *deferredAlphabetEntry, qualified string, journal *stageJournal) {
	if entry == nil || pathDepth(qualified) <= pathDepth(entry.path) {
		return
	}
	if journal != nil {
		journal.deferred = append(journal.deferred, deferredUndoEntry{
			entry:    entry,
			wasClaim: false,
			prevPath: entry.path,
		})
	}
	entry.path = qualified
}

func deferAlphabetString(config decodeConfig, data []byte, offset, end int, source *byte, number int, childIndexes []int, enclosingPath string) error {
	form := config.form
	if form == nil || offset < 0 || end < offset || end > len(data) {
		return nil
	}
	diag := form.ensureDiag()
	var elementStart *byte
	if offset < len(data) {
		elementStart = canonicalWireByte(form, &data[offset])
	}
	canonicalSource := canonicalWireByte(form, source)
	if diag.deferredBySource == nil {
		diag.deferredBySource = make(map[*byte]*deferredAlphabetEntry)
	}
	if existing := diag.deferredBySource[canonicalSource]; existing != nil && existing.elementStart == elementStart {
		setDeferredEntryPath(existing, enclosingPath, config.reportJournal)
		return nil
	}
	if len(diag.deferredOrder) >= config.diagnostics.MaxRecords {
		return ErrResourceLimit
	}
	var copiedIndexes []int
	if len(childIndexes) != 0 {
		copiedIndexes = append([]int(nil), childIndexes...)
	}
	entry := &deferredAlphabetEntry{
		elementStart: elementStart,
		source:       canonicalSource,
		number:       number,
		offset:       offset,
		childIndexes: copiedIndexes,
		data:         data[offset:end],
		path:         enclosingPath,
	}
	diag.deferredOrder = append(diag.deferredOrder, entry)
	diag.deferredBySource[canonicalSource] = entry
	if rootOff, ok := byteOffsetInSlice(form.rootInputSlice(), elementStart); ok {
		if diag.deferredByOffset == nil {
			diag.deferredByOffset = make(map[int]*deferredAlphabetEntry)
		}
		if diag.deferredByOffset[rootOff] == nil {
			diag.deferredOffsets.add(rootOff)
		}
		diag.deferredByOffset[rootOff] = entry
	}
	form.markPreserve()
	return nil
}

func claimDeferredAlphabet(form *berFormState, source *byte, journal *stageJournal) {
	if form == nil || form.diag == nil || len(form.diag.deferredBySource) == 0 {
		return
	}
	canonical := canonicalWireByte(form, source)
	if entry := form.diag.deferredBySource[canonical]; entry != nil && !entry.claimed {
		if journal != nil {
			journal.deferred = append(journal.deferred, deferredUndoEntry{
				entry:       entry,
				wasClaim:    true,
				prevClaimed: false,
			})
		}
		entry.claimed = true
	}
}

func finishDeferredAlphabetStrings(options []DecodeOption, form *berFormState) error {
	if form == nil || form.diag == nil || len(form.diag.deferredOrder) == 0 {
		return nil
	}
	config, err := decodeOptions(options)
	if err != nil {
		return err
	}
	for _, entry := range form.diag.deferredOrder {
		if entry.claimed {
			continue
		}
		budget := berWorkBudget{limits: config.limits, form: config.form}
		var contents []byte
		if _, _, err := decodeStringSegments(entry.data, entry.number, 0, &budget, &contents); err != nil {
			cause := &ElementError{offset: entry.offset, childIndexes: entry.childIndexes, cause: err}
			if entry.path != "" {
				return &preflightPathError{path: entry.path, cause: cause}
			}
			return cause
		}
		if !config.tolerant {
			var contentsErr error
			if entry.number == tag.TagIA5String && !validStringControls(entry.number, string(contents)) {
				contentsErr = invalidStringControl(entry.number)
			} else {
				contentsErr = validateRestrictedStringContents(entry.number, contents)
			}
			if contentsErr != nil {
				cause := &ElementError{offset: entry.offset, childIndexes: entry.childIndexes, cause: contentsErr}
				if entry.path != "" {
					return &preflightPathError{path: entry.path, cause: cause}
				}
				return cause
			}
			continue
		}
		if err := reportStringContents(entry.number, contents, entry.source, entry.elementStart, config, entry.path, false, false); err != nil {
			return err
		}
	}
	return nil
}

// ValidateBEROpaqueElement validates an opaque BER element (ANY, OPEN TYPE,
// unknown extension, or EXTERNAL single-ASN1-type) under the caller's encode
// options. Strict encoding rejects invalid structure, REAL, time, UTF8String,
// and restricted-string contents; explicit constraint tolerance preserves
// tolerated string contents and records qualified violations.
// ITU-T X.690 (02/2021) §§8.1.5, 8.15, 8.23, 8.25.
func ValidateBEROpaqueElement(data []byte, path string, options ...EncodeOption) error {
	return validateBEROpaqueElement(data, path, -1, options)
}

// ValidateBEROpaqueElementIndex validates an indexed opaque BER element such as
// ExtData_[index] or element[index] without formatting the index unless a
// tolerated violation is actually recorded.
func ValidateBEROpaqueElementIndex(data []byte, prefix string, index int, options ...EncodeOption) error {
	return validateBEROpaqueElement(data, prefix, index, options)
}

func validateBEROpaqueElement(data []byte, path string, index int, options []EncodeOption) error {
	config, err := encodeOptions(options)
	if err != nil {
		return err
	}
	bound := max(1, len(data))
	dc := decodeConfig{
		limits:      DecodeLimits{MaxDepth: bound, MaxElements: bound, MaxWork: bound, MaxRealDecimalDigits: bound},
		diagnostics: DiagnosticLimits{MaxRecords: math.MaxInt, MaxObservedBytes: math.MaxInt},
	}
	var opaque opaqueEncodeConfig
	if config.tolerant {
		dc.tolerant = true
		dc.violations = config.violations
		dc.reportScope = config.reportScope
		dc.reportJournal = config.reportJournal
		opaque = opaqueEncodeConfig{
			options: options,
			path:    path,
			index:   index,
			active:  true,
		}
	}
	return validateBERElementConfig(data, dc, opaque, nil, false)
}

func resolveOpaqueEncodePath(opaque opaqueEncodeConfig, indexes []int) string {
	leaf := opaque.path
	if opaque.index >= 0 {
		leaf = fmt.Sprintf("%s[%d]", leaf, opaque.index)
	}
	base := qualifyConstraintPath(opaque.options, leaf)
	if len(indexes) == 0 {
		return base
	}
	parts := make([]string, 0, len(indexes)+1)
	if base != "" {
		parts = append(parts, base)
	}
	for _, childIdx := range indexes {
		parts = append(parts, fmt.Sprintf("child[%d]", childIdx))
	}
	return strings.Join(parts, ".")
}
