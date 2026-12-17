// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/replay_context.go; SHA-256 888cd316d309c4dfa007c8bdd4c304e1d81883feb0f2e9145aec2a762892617f.
package ber

import (
	"bytes"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/gomaja/go-asn1/telecom/esim/runtime"
	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

type replayBaseline interface {
	encodeBaseline(EncodeOption) ([]byte, error)
	clearBaseline()
	compareBaseline(any, *replayNodeComparisons) berValueComparison
	hasBaseline() bool
	hasCompare() bool
}

type funcReplayBaseline struct {
	encode func(EncodeOption) ([]byte, error)
	same   func(any, *replayNodeComparisons) berValueComparison
}

func (f *funcReplayBaseline) encodeBaseline(mode EncodeOption) ([]byte, error) {
	return f.encode(mode)
}
func (f *funcReplayBaseline) clearBaseline() { f.encode = nil }
func (f *funcReplayBaseline) compareBaseline(current any, nodeValues *replayNodeComparisons) berValueComparison {
	if f.same == nil {
		return berValueUnknown
	}
	return f.same(current, nodeValues)
}
func (f *funcReplayBaseline) hasBaseline() bool { return f.encode != nil }
func (f *funcReplayBaseline) hasCompare() bool  { return f.same != nil }

type typedReplayBaseline[T any] struct {
	value      T
	encode     func(*T, ...EncodeOption) ([]byte, error)
	comparator BERReplayComparator[T]
}

func (b *typedReplayBaseline[T]) encodeBaseline(mode EncodeOption) ([]byte, error) {
	return b.encode(&b.value, mode)
}
func (b *typedReplayBaseline[T]) clearBaseline() { b.encode = nil }
func (b *typedReplayBaseline[T]) compareBaseline(current any, nodeValues *replayNodeComparisons) berValueComparison {
	if b.comparator != nil {
		typedCurrent, ok := current.(*T)
		if !ok {
			return berValueUnknown
		}
		return b.comparator(typedCurrent, &b.value, nodeValues)
	}
	return compareBERValueNodes(reflect.ValueOf(current), reflect.ValueOf(&b.value), 0, nodeValues)
}
func (b *typedReplayBaseline[T]) hasBaseline() bool { return b.encode != nil }
func (b *typedReplayBaseline[T]) hasCompare() bool  { return true }

// ReplayState owns a decoded value's first replay decision. Both modes retain
// a detached typed baseline. Proof mode encodes its comparison stream on
// demand; light mode records that stream at decode completion.
// X.690 (02/2021) §§8.1.3 and 8.7.3 permit distinct BER encodings of the
// same value, including indefinite lengths and nonminimal definite lengths.
type ReplayState struct {
	once           sync.Once
	root           *ReplayNode
	typed          replayBaseline
	baselineBytes  []byte
	baselineNodes  map[*ReplayNode]*replayRecord
	lastCaptured   *ReplayNode
	sink           atomic.Pointer[ViolationLog]
	nodeCount      int
	eagerBaseline  bool
	decodeTolerant bool
	disabled       atomic.Bool
	rootNode       ReplayNode
}

// ReplayNode identifies one generated value in both the decoded tree and its
// decode-time copy. Its baseline range points into one comparison byte stream.
// A parent compares its wrapper around replayed children bottom-up.
type ReplayNode struct {
	state        *ReplayState
	original     []byte
	wireTag      tag.Tag
	wireTagKnown bool
}

func (s *ReplayState) ensureSink() *ViolationLog {
	if existing := s.sink.Load(); existing != nil {
		return existing
	}
	created := new(ViolationLog)
	if s.sink.CompareAndSwap(nil, created) {
		return created
	}
	return s.sink.Load()
}

func (s *ReplayState) setBaseline(encode func(EncodeOption) ([]byte, error)) {
	if existing, ok := s.typed.(*funcReplayBaseline); ok {
		existing.encode = encode
		return
	}
	s.typed = &funcReplayBaseline{encode: encode}
}

func (s *ReplayState) setSame(same func(any, *replayNodeComparisons) berValueComparison) {
	if existing, ok := s.typed.(*funcReplayBaseline); ok {
		existing.same = same
		return
	}
	s.typed = &funcReplayBaseline{same: same}
}

func (s *ReplayState) hasCompare() bool {
	return s.typed != nil && s.typed.hasCompare()
}

type replaySeenSet struct {
	count    int
	inline   [8]*ReplayNode
	overflow map[*ReplayNode]struct{}
}

func (s *replaySeenSet) reset() {
	s.count = 0
	s.overflow = nil
}

// record adds node to the set and reports whether it was already present.
func (s *replaySeenSet) record(node *ReplayNode) bool {
	if s == nil || node == nil {
		return false
	}
	for index := 0; index < s.count; index++ {
		if s.inline[index] == node {
			return true
		}
	}
	if s.count < len(s.inline) {
		s.inline[s.count] = node
		s.count++
		return false
	}
	if s.overflow == nil {
		s.overflow = make(map[*ReplayNode]struct{})
	}
	if _, exists := s.overflow[node]; exists {
		return true
	}
	s.overflow[node] = struct{}{}
	return false
}

type replayModeOption struct {
	state      *ReplayState
	baseline   bool
	strict     bool
	diagnostic bool
	comparison bool
	shortcut   bool
	collector  *replayCollector
	sink       *ViolationLog
	fast       *replayFastState
	unchanged  map[*ReplayNode]bool
	seen       *replaySeenSet
	typed      *replayNodeComparisons
	top        *ReplayNode
	prepared   []byte
}

// replayFastState lets a changed value reuse received child octets during its
// first encode. If a node cannot be proved unchanged from its own received
// range, the caller falls back to the canonical stream comparison.
type replayFastState struct {
	state       *ReplayState
	root        *ReplayNode
	rootDirty   bool // the decoded and current values are provably different
	rootUnknown bool // value comparison cannot decide
	nodeValues  *replayNodeComparisons
	stack       []replayFastFrame
	matched     map[*ReplayNode]bool
	seen        replaySeenSet
	uncertain   bool
	duplicate   bool
}

type replayFastFrame struct {
	node           *ReplayNode
	childChanged   bool
	childReplayed  bool
	replayedNode   *ReplayNode
	replayedBytes  []byte
	replayedCount  int
	replayedOffset int
	replayedLength int
	placementSeen  bool
}

func (s *replayFastState) enter(node *ReplayNode) {
	if node.original != nil {
		s.stack = append(s.stack, replayFastFrame{node: node})
	}
}

func (s *replayFastState) leave(node *ReplayNode, encoded []byte) []byte {
	if len(s.stack) == 0 || s.stack[len(s.stack)-1].node != node {
		s.uncertain = true
		return encoded
	}
	frame := s.stack[len(s.stack)-1]
	s.stack = s.stack[:len(s.stack)-1]
	result := encoded
	changed := frame.childChanged
	// Received contents alone cannot prove that the decoded value survived
	// an edit: BER BIT STRING unused bits can make a new encoding look
	// received (X.690 (02/2021) §8.6.2.2; DER tightens this in §11.2.1).
	if comparison, _ := s.nodeValues.get(replayNodeKey(node)); comparison == berValueDifferent {
		// A changed node is established by its typed ASN.1 value, not by
		// comparing received BER with a canonical stream.
		changed = true
	} else if replayNodeMatchesReceived(node, encoded, s.state) && replayNodeMatchesBaseline(node, encoded, s.state) {
		result = node.original
		changed = false
	} else if !changed {
		if node == s.root && s.rootUnknown {
			s.uncertain = true
		} else if node == s.root && s.rootDirty {
			changed = true
		} else if frame.childReplayed {
			if same, known := replaySequenceWithOneReplayedChild(node, encoded, frame, s.state); same && known {
				result = node.original
			} else {
				s.uncertain = true
			}
		} else {
			// A baseline disagreement compares encoded octets that may still
			// carry received child forms. It does not prove a value change
			// (X.690 (02/2021) §§8.1.3, 8.14).
			s.uncertain = true
		}
	}
	if s.seen.record(node) {
		s.duplicate = true
		s.uncertain = true
		delete(s.matched, node)
		result = encoded
		changed = true
	} else if s.matched != nil && bytes.Equal(result, node.original) {
		s.matched[node] = true
	}
	if len(s.stack) != 0 {
		parent := &s.stack[len(s.stack)-1]
		parent.childChanged = parent.childChanged || changed
		if !bytes.Equal(result, encoded) {
			parent.childReplayed = true
			parent.replayedNode = node
			parent.replayedBytes = result
			parent.replayedCount++
		}
	}
	return result
}

// A SEQUENCE preserves child order. With one replayed generated child,
// matching octets around that child prove a match. A mismatch is uncertain:
// another sibling can carry a received BER form (X.690 (02/2021) §§8.1.3,
// 8.14), so byte differences do not prove a value change.
func replaySequenceWithOneReplayedChild(node *ReplayNode, encoded []byte, frame replayFastFrame, state *ReplayState) (same, known bool) {
	if frame.replayedCount != 1 {
		return false, false
	}
	before := state.baselineNodes[node]
	child := state.baselineNodes[frame.replayedNode]
	if before == nil || child == nil || !before.tagKnown || before.canonicalTag != (tag.Tag{Class: tag.ClassUniversal, Number: tag.TagSequence, Constructed: true}) ||
		before.start < 0 || before.end > len(state.baselineBytes) || child.start < before.start || child.end > before.end {
		return false, false
	}
	direct := false
	for _, candidate := range before.children {
		if candidate == child {
			direct = true
			break
		}
	}
	if !direct {
		return false, false
	}
	baseWire := state.baselineBytes[before.start:before.end]
	_, baseContent, baseOK := replayContentView(baseWire)
	_, currentContent, currentOK := replayContentView(encoded)
	if !baseOK || !currentOK {
		return false, false
	}
	baseContentStart, ok := berSubsliceOffset(baseWire, baseContent)
	if !ok {
		return false, false
	}
	baseChildStart := child.start - before.start - baseContentStart
	baseChildEnd := child.end - before.start - baseContentStart
	if baseChildStart < 0 || baseChildEnd > len(baseContent) || baseChildStart > baseChildEnd {
		return false, false
	}
	currentChildStart, currentChildLength := frame.replayedOffset, frame.replayedLength
	if currentChildStart < 0 || currentChildStart > len(currentContent) || currentChildLength < 0 || currentChildLength > len(currentContent)-currentChildStart ||
		!frame.placementSeen {
		return false, false
	}
	if bytes.Equal(currentContent[:currentChildStart], baseContent[:baseChildStart]) &&
		bytes.Equal(currentContent[currentChildStart+currentChildLength:], baseContent[baseChildEnd:]) {
		return true, true
	}
	return false, false
}

// A record keeps only a range in the root stream. pending refers to a child
// encoder's result until its parent has located it, then is released.
type replayRecord struct {
	node         *ReplayNode
	children     []*replayRecord
	pending      []byte
	contents     []byte
	placed       bool
	nextChild    int
	offset       int
	length       int
	start        int
	end          int
	canonicalTag tag.Tag
	tagKnown     bool
}

type replayCollector struct {
	stack []*replayRecord
	root  *replayRecord
	nodes map[*ReplayNode]*replayRecord
	order []*replayRecord
	sink  ViolationLog
	err   error
}

func newReplayCollector(wireLength int) *replayCollector {
	capacity := max(1, min(wireLength/2, 256))
	return &replayCollector{
		stack: make([]*replayRecord, 0, capacity),
		nodes: make(map[*ReplayNode]*replayRecord, capacity),
		order: make([]*replayRecord, 0, capacity),
	}
}

func (c *replayCollector) enter(node *ReplayNode) {
	if c.nodes == nil {
		c.nodes = make(map[*ReplayNode]*replayRecord)
	}
	if _, exists := c.nodes[node]; exists {
		c.err = fmt.Errorf("%w: BER replay node appears more than once", ErrInvalidValue)
	}
	record := &replayRecord{node: node, start: -1, end: -1, offset: -1}
	c.nodes[node] = record
	c.stack = append(c.stack, record)
}

func (c *replayCollector) leave(node *ReplayNode, encoded []byte) {
	if len(c.stack) == 0 || c.stack[len(c.stack)-1].node != node {
		c.err = fmt.Errorf("%w: BER replay nodes are not nested", ErrInvalidValue)
		return
	}
	record := c.stack[len(c.stack)-1]
	c.stack = c.stack[:len(c.stack)-1]
	record.pending = encoded
	record.length = len(encoded)
	if t, _, err := DecodeTag(encoded); err == nil {
		record.canonicalTag, record.tagKnown = t, true
	}
	if record.contents != nil {
		if start, ok := replayContainerOffset(encoded, record.contents); ok {
			for _, child := range record.children {
				if child.offset >= 0 {
					child.offset += start
				}
			}
		} else {
			for _, child := range record.children {
				child.offset = -1
			}
		}
	} else if len(record.children) == 1 && !record.children[0].placed {
		// A CHOICE forwards exactly one generated alternative. Its wrapper
		// contains that alternative at the beginning, never at a later equal
		// element.
		child := record.children[0]
		child.offset, child.length = replayChildAtPosition(encoded, child.pending)
	}
	for _, child := range record.children {
		child.pending = nil
	}
	record.contents = nil
	if len(c.stack) == 0 {
		c.root = record
	} else {
		c.stack[len(c.stack)-1].children = append(c.stack[len(c.stack)-1].children, record)
	}
	c.order = append(c.order, record)
}

// RecordGeneratedBERChildPlacement associates the most recently encoded
// generated child with the component the parent is about to append. Its
// position comes from the encoder, never from an equal-octet search. X.690
// (02/2021) §8.14.4 permits an IMPLICIT tag to replace the identifier.
func RecordGeneratedBERChildPlacement(options []EncodeOption, offset int, component []byte) {
	for _, option := range options {
		mode, ok := option.(replayModeOption)
		if !ok {
			continue
		}
		if mode.fast != nil && len(mode.fast.stack) != 0 {
			frame := &mode.fast.stack[len(mode.fast.stack)-1]
			if frame.childReplayed && !frame.placementSeen {
				frame.placementSeen = true
				position, length := replayChildAtPosition(component, frame.replayedBytes)
				if position >= 0 {
					frame.replayedOffset, frame.replayedLength = offset+position, length
				} else {
					frame.replayedOffset = -1
				}
			}
			return
		}
		if mode.collector == nil || len(mode.collector.stack) == 0 {
			return
		}
		parent := mode.collector.stack[len(mode.collector.stack)-1]
		if parent.nextChild < len(parent.children) {
			child := parent.children[parent.nextChild]
			parent.nextChild++
			child.placed = true
			position, length := replayChildAtPosition(component, child.pending)
			if position >= 0 {
				child.offset, child.length = offset+position, length
			}
		}
		return
	}
}

// RecordGeneratedBERContainer records the bytes assembled by a generated
// SEQUENCE, SET or collection before its outer tag and length are encoded.
func RecordGeneratedBERContainer(options []EncodeOption, contents []byte) {
	for _, option := range options {
		mode, ok := option.(replayModeOption)
		if ok && mode.collector != nil && len(mode.collector.stack) != 0 {
			mode.collector.stack[len(mode.collector.stack)-1].contents = contents
			return
		}
	}
}

func replayChildAtPosition(component, child []byte) (int, int) {
	_, childContent, ok := replayContentView(child)
	if !ok {
		return -1, 0
	}
	position := 0
	for len(component) != 0 {
		t, content, valid := replayContentView(component)
		if !valid {
			return -1, 0
		}
		if sameBERSlice(component, child) || bytes.Equal(component, child) || bytes.Equal(content, childContent) {
			return position, len(component)
		}
		if !t.Constructed || len(content) == 0 {
			return -1, 0
		}
		contentOffset, ok := berSubsliceOffset(component, content)
		if !ok {
			return -1, 0
		}
		position += contentOffset
		component = content
	}
	return -1, 0
}

func replayContainerOffset(encoded, children []byte) (int, bool) {
	position := 0
	for len(encoded) != 0 {
		t, content, ok := replayContentView(encoded)
		if !ok || !t.Constructed {
			return 0, false
		}
		start, ok := berSubsliceOffset(encoded, content)
		if !ok {
			return 0, false
		}
		position += start
		if len(content) == len(children) {
			// The generated BER encoder passes children directly to
			// EncodeSequence, EncodeSet or EncodeConstructed. Each copies
			// those octets in order; an outer EXPLICIT tag can only add a
			// complete wrapper (X.690 (02/2021) §§8.10–8.14).
			return position, true
		}
		if len(content) < len(children) {
			return 0, false
		}
		encoded = content
	}
	return 0, false
}

// replayContentView inspects a full, already validated or encoder-produced
// element without rescanning nested indefinite contents. X.690 (02/2021)
// §§8.1.3.6 and 8.1.5 define the final end-of-contents pair.
func replayContentView(data []byte) (tag.Tag, []byte, bool) {
	t, tagLength, err := DecodeTag(data)
	if err != nil || tagLength > len(data) {
		return tag.Tag{}, nil, false
	}
	length, indefinite, lengthLength, err := DecodeLength(data[tagLength:])
	if err != nil || lengthLength > len(data)-tagLength {
		return tag.Tag{}, nil, false
	}
	start := tagLength + lengthLength
	if indefinite {
		if !t.Constructed || len(data)-start < 2 || data[len(data)-2] != 0 || data[len(data)-1] != 0 {
			return tag.Tag{}, nil, false
		}
		return t, data[start : len(data)-2], true
	}
	if length != len(data)-start {
		return tag.Tag{}, nil, false
	}
	return t, data[start:], true
}

// finish maps each generated child into the one root encoding.
func (c *replayCollector) finish(encoded []byte) error {
	if c.err != nil {
		return c.err
	}
	if len(c.stack) != 0 || c.root == nil || !bytes.Equal(c.root.pending, encoded) {
		return fmt.Errorf("%w: incomplete BER replay comparison stream", ErrInvalidValue)
	}
	c.root.start = 0
	c.root.end = len(encoded)
	for index := len(c.order) - 1; index >= 0; index-- {
		parent := c.order[index]
		for _, child := range parent.children {
			if parent.start < 0 || child.offset < 0 {
				continue
			}
			parentLength := parent.end - parent.start
			if child.offset < 0 || child.length < 0 || child.offset > parentLength || child.length > parentLength-child.offset {
				return fmt.Errorf("%w: BER replay child range exceeds parent", ErrInvalidValue)
			}
			child.start = parent.start + child.offset
			child.end = child.start + child.length
		}
	}
	c.root.pending = nil
	return nil
}

func replayNodeMatchesBaseline(node *ReplayNode, encoded []byte, state *ReplayState) bool {
	before := state.baselineNodes[node]
	if before == nil || before.start < 0 || before.end < before.start || before.end > len(state.baselineBytes) {
		return false
	}
	prior := state.baselineBytes[before.start:before.end]
	if bytes.Equal(encoded, prior) {
		return true
	}
	// X.690 (02/2021) §§8.1.3 and 8.14: length forms and an IMPLICIT
	// parent tag can differ from this node's canonical header. A node is
	// compared only with its own recorded range, never with a sibling whose
	// content happens to be equal.
	if !before.tagKnown {
		return false
	}
	currentTag, currentContent, currentOK := replayContentView(encoded)
	if !currentOK || currentTag != before.canonicalTag {
		return false
	}
	_, priorContent, priorOK := replayContentView(prior)
	return priorOK && bytes.Equal(currentContent, priorContent)
}

func replayNodeMatchesReceived(node *ReplayNode, encoded []byte, state *ReplayState) bool {
	if bytes.Equal(encoded, node.original) {
		return true
	}
	before := state.baselineNodes[node]
	if before == nil || !before.tagKnown {
		return false
	}
	currentTag, currentContent, currentOK := replayContentView(encoded)
	if !currentOK || currentTag != before.canonicalTag {
		return false
	}
	_, receivedContent, receivedOK := replayContentView(node.original)
	return receivedOK && bytes.Equal(currentContent, receivedContent)
}

func (option replayModeOption) applyEncode(config *encodeConfig) error {
	if option.state == nil {
		return fmt.Errorf("%w: invalid BER replay state", ErrInvalidValue)
	}
	if option.baseline || option.comparison && !option.strict || option.collector != nil && !option.strict {
		config.tolerant = true
		if option.sink != nil {
			config.violations = option.sink
		} else if option.collector != nil {
			config.violations = &option.collector.sink
		} else {
			config.violations = option.state.ensureSink()
		}
	}
	return nil
}

// PrepareBERReplay initializes the decode-time baseline on the first encode.
// Generated child encoders inherit its option and never repeat the baseline.
func PrepareBERReplay(node *ReplayNode, options []EncodeOption, canonical func(EncodeOption) ([]byte, error), current any) ([]EncodeOption, error) {
	if node == nil || node.state == nil {
		return options, nil
	}
	hasMode := false
	noReplay := false
	for _, option := range options {
		switch value := option.(type) {
		case replayModeOption:
			if value.state == node.state {
				hasMode = true
				if value.collector != nil && !value.comparison {
					value.collector.enter(node)
				}
				if value.fast != nil {
					value.fast.enter(node)
				}
			}
		case withoutBERReplayOption:
			noReplay = true
		}
	}
	if hasMode || noReplay {
		return options, nil
	}
	state := node.state
	if state.disabled.Load() {
		return options, nil
	}
	// A strict decode already checked the retained value. Equality with its
	// detached baseline proves that no canonical comparison is needed.
	rootDirty, rootUnknown := false, false
	strict := len(options) == 0 || generatedEncodePublicOptionCount(options) == 0
	rootComparison := berValueUnknown
	var nodeValues *replayNodeComparisons
	if strict && state.hasCompare() && node == state.root {
		if state.nodeCount > 1 {
			nodeValues = new(replayNodeComparisons)
		}
		rootComparison = state.typed.compareBaseline(current, nodeValues)
		if rootComparison != berValueEqual && nodeValues != nil && nodeValues.uninspected {
			if !poisonDuplicateReplayNodes(reflect.ValueOf(current), nodeValues) {
				nodeValues = nil
				rootComparison = berValueUnknown
			}
		}
		switch rootComparison {
		case berValueEqual:
			if !state.decodeTolerant {
				return []EncodeOption{replayModeOption{state: state, top: node, shortcut: true}}, nil
			}
		case berValueDifferent:
			rootDirty = true
		default:
			rootUnknown = true
		}
	}
	if strict && !state.decodeTolerant && rootComparison == berValueDifferent && !state.eagerBaseline {
		// Every decoded node with a firm typed verdict can make its replay
		// decision from that value comparison. A changed root with no child
		// needs no baseline either. Equal children retain their received
		// octets (X.690 (02/2021) §§8.1.3, 8.9.2).
		if state.nodeCount == 1 {
			return []EncodeOption{replayModeOption{state: state, top: node}}, nil
		}
		if nodeValues.complete(state.nodeCount) {
			return []EncodeOption{replayModeOption{state: state, top: node, typed: nodeValues}}, nil
		}
	}
	if !state.eagerBaseline {
		state.once.Do(func() {
			if state.typed == nil || !state.typed.hasBaseline() {
				state.disabled.Store(true)
				return
			}
			collector := newReplayCollector(len(node.original))
			baseline, err := state.typed.encodeBaseline(replayModeOption{state: state, baseline: true, collector: collector})
			if err != nil || collector.finish(baseline) != nil {
				state.disabled.Store(true)
			} else {
				state.baselineBytes = baseline
				state.baselineNodes = collector.nodes
			}
			state.typed.clearBaseline()
		})
	}
	if state.disabled.Load() {
		return options, nil
	}
	if canonical == nil {
		return nil, fmt.Errorf("%w: BER replay comparison encoder is unavailable", ErrInvalidValue)
	}
	if rootComparison != berValueUnknown && strict && !state.decodeTolerant {
		// A firm typed result supplies the replay decision for every known
		// generated node. The generated encoder can then make its final pass
		// directly, preserving equal descendants without a comparison pass.
		// An equal root has no edited sibling that could displace a received
		// nested length; strict validation still runs in the final encode.
		if rootComparison == berValueDifferent && len(state.baselineNodes) == 1 {
			return []EncodeOption{replayModeOption{state: state, top: node}}, nil
		}
		complete := true
		for candidate := range state.baselineNodes {
			comparison, ok := nodeValues.get(replayNodeKey(candidate))
			if !ok || comparison == berValueUnknown {
				complete = false
				break
			}
		}
		if complete {
			return []EncodeOption{replayModeOption{state: state, top: node, typed: nodeValues}}, nil
		}
	}
	var fastBytes []byte
	var fastMatches map[*ReplayNode]bool
	var seen *replaySeenSet
	if strict {
		fast := &replayFastState{state: state, root: node, rootDirty: rootDirty, rootUnknown: rootUnknown, nodeValues: nodeValues, stack: make([]replayFastFrame, 0, min(len(state.baselineNodes), 16)), matched: make(map[*ReplayNode]bool, len(state.baselineNodes))}
		prepared, err := canonical(replayModeOption{state: state, strict: true, fast: fast})
		if err == nil && !fast.uncertain && !fast.duplicate && len(fast.stack) == 0 {
			return []EncodeOption{replayModeOption{state: state, top: node, prepared: prepared, shortcut: bytes.Equal(prepared, node.original)}}, nil
		}
		if err == nil && !fast.duplicate && len(fast.stack) == 0 {
			fastBytes, fastMatches = prepared, fast.matched
		}
		fast.seen.reset()
		seen = &fast.seen
	} else {
		seen = new(replaySeenSet)
	}
	unchanged := make(map[*ReplayNode]bool, len(state.baselineNodes))
	var sink ViolationLog
	_, err := canonical(replayModeOption{state: state, comparison: true, strict: strict, unchanged: unchanged, seen: seen, sink: &sink})
	if err != nil {
		if strict {
			_, diagnosticErr := canonical(replayModeOption{state: state, comparison: true, strict: true, diagnostic: true, unchanged: make(map[*ReplayNode]bool)})
			if diagnosticErr != nil {
				return nil, diagnosticErr
			}
		}
		return nil, err
	}
	mode := replayModeOption{state: state, top: node, unchanged: unchanged}
	mode.shortcut = strict && mode.unchanged[node]
	if fastBytes != nil && (nodeValues != nil || state.eagerBaseline) {
		matched := true
		for replayed := range unchanged {
			if !fastMatches[replayed] {
				matched = false
				break
			}
		}
		if matched {
			mode.prepared = fastBytes
		}
	}
	return append(options[:len(options):len(options)], mode), nil
}

func generatedEncodePublicOptionCount(options []EncodeOption) int {
	if len(options) == 1 {
		if _, generated := options[0].(generatedEncodeMarker); generated {
			return 0
		}
		return 1
	}
	count := 0
	for _, option := range options {
		if _, generated := option.(generatedEncodeMarker); !generated {
			count++
		}
	}
	return count
}

// PreparedBERReplay returns the root's received bytes when its strict value
// is unchanged, or the prepared canonical bytes when no node can replay.
// The caller receives a separate copy in either case.
func PreparedBERReplay(node *ReplayNode, options []EncodeOption) ([]byte, bool) {
	if node == nil || node.original == nil || len(options) == 0 {
		return nil, false
	}
	var mode replayModeOption
	found := false
	if len(options) == 1 {
		mode, found = options[0].(replayModeOption)
	} else if generatedEncodePublicOptionCount(options) == 1 {
		for _, option := range options {
			if candidate, ok := option.(replayModeOption); ok {
				mode, found = candidate, true
			}
		}
	}
	if !found || mode.top != node || mode.state != node.state {
		return nil, false
	}
	if mode.prepared != nil {
		return bytes.Clone(mode.prepared), true
	}
	if !mode.shortcut {
		return nil, false
	}
	return bytes.Clone(node.original), true
}

// PreserveEncodedBERNode replays a node's received octets when its current
// encoding matches the encoding of its decode-time value. The baseline pass
// records the comparison once; it never re-encodes a descendant recursively.
func PreserveEncodedBERNode(encoded []byte, node *ReplayNode, options []EncodeOption) []byte {
	if node == nil || node.original == nil {
		return encoded
	}
	var mode replayModeOption
	hasMode := false
	for _, option := range options {
		if _, disabled := option.(withoutBERReplayOption); disabled {
			return encoded
		}
		if candidate, ok := option.(replayModeOption); ok && candidate.state == node.state {
			mode, hasMode = candidate, true
		}
	}
	if hasMode {
		if mode.shortcut && mode.top == node {
			return bytes.Clone(node.original)
		}
		if mode.fast != nil {
			return mode.fast.leave(node, encoded)
		}
		if mode.comparison {
			if mode.seen != nil && mode.seen.record(node) {
				delete(mode.unchanged, node)
				return encoded
			}
			if mode.unchanged != nil && replayNodeMatchesBaseline(node, encoded, mode.state) {
				mode.unchanged[node] = true
			}
			return encoded
		}
		if mode.collector != nil {
			mode.collector.leave(node, encoded)
			return encoded
		}
		if mode.typed != nil {
			if comparison, _ := mode.typed.get(replayNodeKey(node)); comparison == berValueEqual {
				if mode.top == node {
					return bytes.Clone(node.original)
				}
				return node.original
			}
			return encoded
		}
		if mode.unchanged[node] {
			if mode.top == node {
				return bytes.Clone(node.original)
			}
			return node.original
		}
	}
	return encoded
}

// CloneBERValue copies the mutable fields of a decoded value without BER
// encoding. Replay nodes and their immutable received octets remain shared.
func CloneBERValue(value any) (any, error) {
	if value == nil {
		return nil, fmt.Errorf("%w: nil BER replay value", ErrInvalidValue)
	}
	var seen berCloneSeen
	clone, err := cloneBERValueCopy(reflect.ValueOf(value), &seen)
	if err != nil {
		return nil, err
	}
	return clone.Interface(), nil
}

// compareBERValue compares a decoded value with its detached baseline. A
// definite value difference can skip comparison encoding; an unprovable
// comparison must fall back to the byte-stream comparison. The common acyclic
// generated tree needs no visited-pointer map.
type berValueComparison = BERReplayVerdict

const (
	berValueUnknown   = BERReplayUnknown
	berValueEqual     = BERReplayEqual
	berValueDifferent = BERReplayDifferent
)

type berComparisonField struct {
	index          int
	optional       bool
	extData        bool
	valueField     bool
	replayNode     bool
	containsReplay bool
	nilable        bool
	quickKind      reflect.Kind
	byteSlice      bool
}

type berComparisonPlan struct {
	fields          []berComparisonField
	alternatives    []int
	choiceExtension int
	choice          bool
	external        bool
	replayFields    []int
}

var berComparisonPlans sync.Map // reflect.Type -> *berComparisonPlan

func berPlanFor(typ reflect.Type) *berComparisonPlan {
	if cached, ok := berComparisonPlans.Load(typ); ok {
		return cached.(*berComparisonPlan)
	}
	plan := &berComparisonPlan{fields: make([]berComparisonField, typ.NumField()), choiceExtension: -1, external: typ.ConvertibleTo(externalType)}
	if typ.NumField() > 1 {
		first := typ.Field(0)
		if first.Name == "Choice" && first.Type.Kind() == reflect.Int {
			_, tagged := first.Tag.Lookup("asn1")
			plan.choice = !tagged
		}
	}
	hasReplayNode := false
	for index := range plan.fields {
		field := typ.Field(index)
		tagValue := field.Tag.Get("asn1")
		replayNode := field.Type == replayNodeType
		kind := field.Type.Kind()
		entry := berComparisonField{
			index:          index,
			optional:       field.PkgPath == "" && strings.Contains(","+tagValue+",", ",optional,"),
			extData:        field.PkgPath == "" && tagValue == "-" && field.Name == "ExtData_" && field.Type == reflect.TypeFor[[][]byte](),
			valueField:     field.PkgPath == "" && tagValue != "-",
			replayNode:     replayNode,
			containsReplay: berTypeContainsReplay(field.Type, make(map[reflect.Type]bool)),
			nilable:        kind == reflect.Pointer || kind == reflect.Slice || kind == reflect.Map || kind == reflect.Interface || kind == reflect.Func,
			quickKind:      kind,
			byteSlice:      kind == reflect.Slice && field.Type.Elem().Kind() == reflect.Uint8,
		}
		plan.fields[index] = entry
		if replayNode {
			hasReplayNode = true
			plan.replayFields = append(plan.replayFields, index)
		} else if plan.choice && field.Type == reflect.TypeFor[*runtime.BERChoiceExtension]() {
			// X.680 (02/2021) §§29.1, 52.1: the extension holder is
			// outside the numbered known alternatives.
			plan.choiceExtension = index
		} else if plan.choice && index > 0 && field.PkgPath == "" {
			plan.alternatives = append(plan.alternatives, index)
		}
	}
	plan.choice = plan.choice && hasReplayNode
	actual, _ := berComparisonPlans.LoadOrStore(typ, plan)
	return actual.(*berComparisonPlan)
}

func berTypeContainsReplay(typ reflect.Type, seen map[reflect.Type]bool) bool {
	if typ == replayNodeType {
		return true
	}
	if typ == realType || typ == bigIntType || typ == bitStringType || typ == rawValueType ||
		typ == objectIdentifierType || typ == relativeObjectIdentifierType ||
		typ == utcTimeType || typ == generalizedTimeType || typ.ConvertibleTo(externalType) {
		return false
	}
	if seen[typ] {
		return true // A recursive type may contain a replay node at a greater depth.
	}
	seen[typ] = true
	defer delete(seen, typ)
	switch typ.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return berTypeContainsReplay(typ.Elem(), seen)
	case reflect.Interface:
		return true // The dynamic value may contain a replay node.
	case reflect.Struct:
		for index := 0; index < typ.NumField(); index++ {
			if berTypeContainsReplay(typ.Field(index).Type, seen) {
				return true
			}
		}
	}
	return false
}

type replayNodeComparisons = BERReplayComparisons

func berComparison(equal bool) berValueComparison {
	return CompareBERReplayBool(equal)
}

func equalBERValue(left, right reflect.Value) bool {
	return compareBERValue(left, right) == berValueEqual
}

func compareBERValue(left, right reflect.Value) berValueComparison {
	const depth = 0

	return compareBERValueNodes(left, right, depth, nil)
}

func compareBERValueNodes(left, right reflect.Value, depth int, nodeValues *replayNodeComparisons) berValueComparison {
	if !left.IsValid() || !right.IsValid() {
		return berComparison(left.IsValid() == right.IsValid())
	}
	typ := left.Type()
	if typ != right.Type() || depth > 1024 {
		return berValueUnknown
	}
	var plan *berComparisonPlan
	if typ.Kind() == reflect.Struct {
		plan = berPlanFor(typ)
		if plan.external && left.CanAddr() && right.CanAddr() &&
			left.Addr().CanInterface() && right.Addr().CanInterface() &&
			left.Addr().CanConvert(externalPointerType) && right.Addr().CanConvert(externalPointerType) {
			// X.690 (02/2021) §8.18.1: the encoding CHOICE contributes only
			// its selected alternative to the EXTERNAL value.
			a := left.Addr().Convert(externalPointerType).Interface().(*runtime.External)
			b := right.Addr().Convert(externalPointerType).Interface().(*runtime.External)
			return compareBERExternals(a, b, depth)
		}
		if typ == realType {
			if !left.CanInterface() || !right.CanInterface() {
				return berValueUnknown
			}
			return compareBERReals(left.Interface().(runtime.Real), right.Interface().(runtime.Real))
		}
		if typ == bigIntType {
			if !left.CanAddr() || !right.CanAddr() || !left.Addr().CanInterface() || !right.Addr().CanInterface() {
				return berValueUnknown
			}
			a, b := left.Addr().Interface().(*big.Int), right.Addr().Interface().(*big.Int)
			return berComparison(a.Cmp(b) == 0)
		}
		if typ == bitStringType {
			if !left.CanInterface() || !right.CanInterface() {
				return berValueUnknown
			}
			return compareBERBitStrings(left.Interface().(runtime.BitString), right.Interface().(runtime.BitString))
		}
		if typ == rawValueType {
			if !left.CanInterface() || !right.CanInterface() {
				return berValueUnknown
			}
			return compareBERRawValues(left.Interface().(runtime.RawValue), right.Interface().(runtime.RawValue))
		}
		if typ == objectIdentifierType {
			if !left.CanInterface() || !right.CanInterface() {
				return berValueUnknown
			}
			return berComparison(left.Interface().(runtime.ObjectIdentifier) == right.Interface().(runtime.ObjectIdentifier))
		}
		if typ == relativeObjectIdentifierType {
			if !left.CanInterface() || !right.CanInterface() {
				return berValueUnknown
			}
			return berComparison(left.Interface().(runtime.RelativeObjectIdentifier) == right.Interface().(runtime.RelativeObjectIdentifier))
		}
		if typ == utcTimeType {
			if !left.CanInterface() || !right.CanInterface() {
				return berValueUnknown
			}
			return berComparison(left.Interface().(runtime.UTCTime) == right.Interface().(runtime.UTCTime))
		}
		if typ == generalizedTimeType {
			if !left.CanInterface() || !right.CanInterface() {
				return berValueUnknown
			}
			return berComparison(left.Interface().(runtime.GeneralizedTime) == right.Interface().(runtime.GeneralizedTime))
		}
	}
	switch typ.Kind() {
	case reflect.Bool:
		return berComparison(left.Bool() == right.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return berComparison(left.Int() == right.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return berComparison(left.Uint() == right.Uint())
	case reflect.Float32, reflect.Float64:
		// X.690 (02/2021) §8.5.9 gives NOT-A-NUMBER one abstract
		// value and distinguishes minus zero from plus zero.
		return compareBERFloat64s(left.Float(), right.Float())
	case reflect.Complex64, reflect.Complex128:
		return berValueUnknown
	case reflect.String:
		return berComparison(left.String() == right.String())
	case reflect.Pointer:
		if left.IsNil() || right.IsNil() {
			if left.IsNil() == right.IsNil() {
				return berValueEqual
			}
			if !left.IsNil() && nodeValues != nil && berTypeContainsReplay(left.Type().Elem(), make(map[reflect.Type]bool)) {
				nodeValues.MarkUninspected()
			}
			return berValueUnknown
		}
		if left.Type() == replayNodeType || left.Type() == replayStateType {
			if left.Pointer() == right.Pointer() {
				return berValueEqual
			}
			return berValueUnknown
		}
		if left.Type().Elem().Size() == 0 {
			// Go spec, Size and alignment guarantees: distinct zero-size
			// variables may share an address. The pointee has no value bits.
			return berValueEqual
		}
		if left.Pointer() == right.Pointer() {
			if nodeValues != nil && berTypeContainsReplay(left.Type().Elem(), make(map[reflect.Type]bool)) {
				nodeValues.MarkUninspected()
			}
			return berValueUnknown
		}
		return compareBERValueNodes(left.Elem(), right.Elem(), depth+1, nodeValues)
	case reflect.Interface:
		if left.IsNil() || right.IsNil() {
			if left.IsNil() == right.IsNil() {
				return berValueEqual
			}
			if !left.IsNil() && nodeValues != nil {
				nodeValues.MarkUninspected()
			}
			return berValueUnknown
		}
		return compareBERValueNodes(left.Elem(), right.Elem(), depth+1, nodeValues)
	case reflect.Slice, reflect.Array:
		if left.Len() != right.Len() {
			if left.Len() != 0 && nodeValues != nil && berTypeContainsReplay(left.Type().Elem(), make(map[reflect.Type]bool)) {
				nodeValues.MarkUninspected()
			}
			return berValueDifferent
		}
		if left.Kind() == reflect.Slice && left.Type().Elem().Kind() == reflect.Uint8 {
			return berComparison(bytes.Equal(left.Bytes(), right.Bytes()))
		}
		result := berValueEqual
		for index := 0; index < left.Len(); index++ {
			switch compareBERValueNodes(left.Index(index), right.Index(index), depth+1, nodeValues) {
			case berValueDifferent:
				if index+1 < left.Len() && nodeValues != nil && berTypeContainsReplay(left.Type().Elem(), make(map[reflect.Type]bool)) {
					nodeValues.MarkUninspected()
				}
				return berValueDifferent
			case berValueUnknown:
				result = berValueUnknown
			}
		}
		return result
	case reflect.Struct:
		// Generated CHOICEs have an untagged Choice discriminator and a
		// replay-node field. Only the selected alternative is a value:
		// X.680 (02/2021) §29. An ordinary SEQUENCE component named Choice
		// has an asn1 tag and therefore does not meet this layout.
		selected := -1
		if plan.choice {
			leftChoice, rightChoice := int(left.Field(0).Int()), int(right.Field(0).Int())
			if plan.choiceExtension >= 0 && (leftChoice >= 1 || rightChoice >= 1) &&
				(!left.Field(plan.choiceExtension).IsNil() || !right.Field(plan.choiceExtension).IsNil()) {
				// X.680 (02/2021) §29.1; X.690 (02/2021) §8.13:
				// a CHOICE has one selected alternative. Defer a value
				// with both forms selected to encoder validation.
				return berValueUnknown
			}
			if leftChoice < 1 || rightChoice < 1 || leftChoice > len(plan.alternatives) || rightChoice > len(plan.alternatives) {
				return berValueUnknown
			}
			if leftChoice != rightChoice {
				if nodeValues != nil {
					nodeValues.MarkUninspected()
				}
				return berValueDifferent
			}
			selected = plan.alternatives[leftChoice-1]
		}
		result := berValueEqual
		for _, field := range plan.fields {
			if selected >= 0 && field.index != selected && !field.replayNode {
				continue
			}
			if result == berValueDifferent && (nodeValues == nil || !field.containsReplay) {
				continue // No later value-only field can change a firm verdict.
			}
			leftField, rightField := left.Field(field.index), right.Field(field.index)
			var comparison berValueComparison
			if field.optional && berOptionalPresenceDiffers(leftField, rightField) {
				// Generated BER emits OPTIONAL and DEFAULT components exactly
				// when their fields are non-nil. X.690 (02/2021) §§8.9.3,
				// 8.11.3 permit either form for DEFAULT; §11.5 restricts CER/DER.
				if field.containsReplay && !leftField.IsNil() && nodeValues != nil {
					nodeValues.MarkUninspected()
				}
				comparison = berValueDifferent
			} else if depth >= maxBERReplayDepth {
				if field.containsReplay && nodeValues != nil {
					nodeValues.MarkUninspected()
				}
				comparison = berValueUnknown
			} else if field.nilable && leftField.IsNil() && rightField.IsNil() {
				continue
			} else {
				switch {
				case field.byteSlice:
					comparison = berComparison(bytes.Equal(leftField.Bytes(), rightField.Bytes()))
				case field.quickKind == reflect.Bool:
					comparison = berComparison(leftField.Bool() == rightField.Bool())
				case field.quickKind >= reflect.Int && field.quickKind <= reflect.Int64:
					comparison = berComparison(leftField.Int() == rightField.Int())
				case field.quickKind >= reflect.Uint && field.quickKind <= reflect.Uintptr:
					comparison = berComparison(leftField.Uint() == rightField.Uint())
				case field.quickKind == reflect.String:
					comparison = berComparison(leftField.String() == rightField.String())
				default:
					// The generated SEQUENCE and SET encoders append ExtData_
					// TLVs verbatim (X.690 (02/2021) §§8.9.2, 8.11.2).
					comparison = compareBERValueNodes(leftField, rightField, depth+1, nodeValues)
				}
			}
			switch comparison {
			case berValueDifferent:
				if field.valueField || field.extData {
					result = berValueDifferent
					break
				}
				if result != berValueDifferent {
					result = berValueUnknown
				}
			case berValueUnknown:
				if result != berValueDifferent {
					result = berValueUnknown
				}
			}
		}
		if nodeValues != nil {
			for _, index := range plan.replayFields {
				field := left.Field(index)
				baselineField := right.Field(index)
				if !field.IsNil() {
					key := field.Pointer()
					if baselineField.IsNil() || key != baselineField.Pointer() {
						nodeValues.poisonKey(key)
					} else {
						if nodeValues.hasKey(key) {
							nodeValues.poisonKey(key)
						}
						nodeValues.put(key, result)
					}
				}
			}
		}
		return result
	case reflect.Map:
		if left.Len() != right.Len() {
			if left.Len() != 0 && nodeValues != nil && berTypeContainsReplay(left.Type().Elem(), make(map[reflect.Type]bool)) {
				nodeValues.MarkUninspected()
			}
			return berValueDifferent
		}
		result := berValueEqual
		visited := 0
		for iterator := left.MapRange(); iterator.Next(); {
			visited++
			other := right.MapIndex(iterator.Key())
			if !other.IsValid() {
				if nodeValues != nil && berTypeContainsReplay(left.Type().Elem(), make(map[reflect.Type]bool)) {
					nodeValues.MarkUninspected()
				}
				return berValueDifferent
			}
			switch compareBERValueNodes(iterator.Value(), other, depth+1, nodeValues) {
			case berValueDifferent:
				if visited < left.Len() && nodeValues != nil && berTypeContainsReplay(left.Type().Elem(), make(map[reflect.Type]bool)) {
					nodeValues.MarkUninspected()
				}
				return berValueDifferent
			case berValueUnknown:
				result = berValueUnknown
			}
		}
		return result
	case reflect.Func:
		if left.IsNil() && right.IsNil() {
			return berValueEqual
		}
		return berValueUnknown
	default:
		return berValueUnknown
	}
}

func berOptionalPresenceDiffers(left, right reflect.Value) bool {
	switch left.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface:
		return left.IsNil() != right.IsNil()
	default:
		return false
	}
}

// poisonDuplicateReplayNodes scans current when an unmatched branch was skipped
// during typed comparison. Any ReplayNode identity occurring more than once in
// current (for example from copying a decoded child into an optional field or
// extra slice element) is poisoned so neither occurrence can mis-replay.
// Returns false if depth or aliasing prevents a sound scan, forcing fallback.
func poisonDuplicateReplayNodes(root reflect.Value, nodes *replayNodeComparisons) bool {
	if !root.IsValid() || nodes == nil {
		return true
	}
	seenNodes := make(map[uintptr]int)
	seenPtrs := make(map[uintptr]struct{})
	var walk func(v reflect.Value, depth int) bool
	walk = func(v reflect.Value, depth int) bool {
		if !v.IsValid() {
			return true
		}
		if depth > maxBERReplayDepth {
			return false
		}
		typ := v.Type()
		if typ == replayNodeType {
			if !v.IsNil() {
				key := v.Pointer()
				if seenNodes[key] < 2 {
					seenNodes[key]++
				}
				if seenNodes[key] > 1 {
					nodes.poisonKey(key)
				}
			}
			return true
		}
		if !berTypeContainsReplay(typ, make(map[reflect.Type]bool)) {
			return true
		}
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() || typ.Elem().Size() == 0 {
				return true
			}
			ptr := v.Pointer()
			if _, dup := seenPtrs[ptr]; dup {
				// Two pointers reach the same subgraph that can contain a
				// ReplayNode; conservatively fall back to canonical comparison.
				return false
			}
			seenPtrs[ptr] = struct{}{}
			return walk(v.Elem(), depth+1)
		case reflect.Interface:
			if v.IsNil() {
				return true
			}
			return walk(v.Elem(), depth+1)
		case reflect.Slice, reflect.Array:
			for index := 0; index < v.Len(); index++ {
				if !walk(v.Index(index), depth+1) {
					return false
				}
			}
			return true
		case reflect.Struct:
			plan := berPlanFor(typ)
			selected := -1
			if plan.choice {
				c := int(v.Field(0).Int())
				if c >= 1 && c <= len(plan.alternatives) {
					selected = plan.alternatives[c-1]
				}
			}
			for _, field := range plan.fields {
				if selected >= 0 && field.index != selected && !field.replayNode {
					continue
				}
				if !field.containsReplay && !field.replayNode {
					continue
				}
				if !walk(v.Field(field.index), depth+1) {
					return false
				}
			}
			return true
		case reflect.Map:
			for it := v.MapRange(); it.Next(); {
				if !walk(it.Value(), depth+1) {
					return false
				}
			}
			return true
		default:
			return true
		}
	}
	return walk(root, 0)
}

func berBitStringLengthFits(value runtime.BitString) bool {
	if value.BitLength < 0 {
		return false
	}
	full := value.BitLength / 8
	return full < len(value.Bytes) || full == len(value.Bytes) && value.BitLength%8 == 0
}

var bigIntType = reflect.TypeFor[big.Int]()
var bigIntPtrType = reflect.TypeFor[*big.Int]()
var byteSliceType = reflect.TypeFor[[]byte]()
var externalType = reflect.TypeFor[runtime.External]()
var externalPointerType = reflect.TypeFor[*runtime.External]()
var realType = reflect.TypeFor[runtime.Real]()
var bitStringType = reflect.TypeFor[runtime.BitString]()
var rawValueType = reflect.TypeFor[runtime.RawValue]()
var objectIdentifierType = reflect.TypeFor[runtime.ObjectIdentifier]()
var relativeObjectIdentifierType = reflect.TypeFor[runtime.RelativeObjectIdentifier]()
var utcTimeType = reflect.TypeFor[runtime.UTCTime]()
var generalizedTimeType = reflect.TypeFor[runtime.GeneralizedTime]()
var replayNodeType = reflect.TypeFor[*ReplayNode]()
var replayStateType = reflect.TypeFor[*ReplayState]()

type berCloneSeenKey struct {
	typ    reflect.Type
	ptr    uintptr
	length int // -1 for Pointer/Map; slice len for Slice
}

type berCloneSeenEntry struct {
	key   berCloneSeenKey
	clone reflect.Value
}

type berCloneSeen struct {
	rootPtr      uintptr
	rootBase     unsafe.Pointer
	rootElemType reflect.Type
	inline       [8]berCloneSeenEntry
	count        int
	overflow     map[berCloneSeenKey]reflect.Value
}

func (s *berCloneSeen) get(key berCloneSeenKey) (reflect.Value, bool) {
	if s.rootBase != nil && key.ptr == s.rootPtr && key.length == -1 && key.typ == reflect.PointerTo(s.rootElemType) {
		return reflect.NewAt(s.rootElemType, s.rootBase), true
	}
	for i := 0; i < s.count; i++ {
		if s.inline[i].key == key {
			return s.inline[i].clone, true
		}
	}
	if s.overflow != nil {
		v, ok := s.overflow[key]
		return v, ok
	}
	return reflect.Value{}, false
}

func (s *berCloneSeen) put(key berCloneSeenKey, clone reflect.Value) {
	for i := 0; i < s.count; i++ {
		if s.inline[i].key == key {
			s.inline[i].clone = clone
			return
		}
	}
	if s.count < len(s.inline) {
		s.inline[s.count] = berCloneSeenEntry{key: key, clone: clone}
		s.count++
		return
	}
	if s.overflow == nil {
		s.overflow = make(map[berCloneSeenKey]reflect.Value, 16)
	}
	s.overflow[key] = clone
}

type berCloneFieldKind uint8

const (
	berCloneFieldReflect berCloneFieldKind = iota
	berCloneFieldByteSlice
	berCloneFieldByteSliceSlice
	berCloneFieldPointer
	berCloneFieldStruct
)

type berCloneField struct {
	index  int
	offset uintptr
	kind   berCloneFieldKind
	typ    reflect.Type
	plan   *berClonePlan
}

type berClonePlan struct {
	needs  bool
	fields []berCloneField
}

var (
	berClonePlanCache  sync.Map // map[reflect.Type]*berClonePlan
	byteSliceSliceType = reflect.TypeOf([][]byte(nil))
)

func cloneBERPlanFor(typ reflect.Type) *berClonePlan {
	if cached, ok := berClonePlanCache.Load(typ); ok {
		return cached.(*berClonePlan)
	}
	plan := buildBERClonePlan(typ)
	actual, _ := berClonePlanCache.LoadOrStore(typ, plan)
	return actual.(*berClonePlan)
}

func buildBERClonePlan(typ reflect.Type) *berClonePlan {
	if typ == replayNodeType || typ == replayStateType {
		return &berClonePlan{}
	}
	if typ == bigIntType {
		return &berClonePlan{needs: true}
	}
	switch typ.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map,
		reflect.Func, reflect.Chan, reflect.UnsafePointer:
		return &berClonePlan{needs: true}
	case reflect.Array:
		if typ.Len() == 0 {
			return &berClonePlan{}
		}
		return &berClonePlan{needs: cloneBERPlanFor(typ.Elem()).needs}
	case reflect.Struct:
		var fields []berCloneField
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if !f.IsExported() {
				continue
			}
			fp := cloneBERPlanFor(f.Type)
			if !fp.needs {
				continue
			}
			kind := berCloneFieldReflect
			var subPlan *berClonePlan
			switch {
			case f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8:
				kind = berCloneFieldByteSlice
			case f.Type == byteSliceSliceType:
				kind = berCloneFieldByteSliceSlice
			case f.Type.Kind() == reflect.Pointer:
				kind = berCloneFieldPointer
			case f.Type.Kind() == reflect.Struct && f.Type != bigIntType && f.Type != replayNodeType && f.Type != replayStateType:
				kind = berCloneFieldStruct
				subPlan = fp
			}
			fields = append(fields, berCloneField{
				index:  i,
				offset: f.Offset,
				kind:   kind,
				typ:    f.Type,
				plan:   subPlan,
			})
		}
		return &berClonePlan{needs: len(fields) != 0, fields: fields}
	default:
		return &berClonePlan{}
	}
}

func cloneBERStructAt(base unsafe.Pointer, plan *berClonePlan, seen *berCloneSeen) error {
	for i := range plan.fields {
		f := &plan.fields[i]
		ptr := unsafe.Add(base, f.offset)
		switch f.kind {
		case berCloneFieldByteSlice:
			s := (*[]byte)(ptr)
			if *s != nil {
				*s = bytes.Clone(*s)
			}
		case berCloneFieldByteSliceSlice:
			s := (*[][]byte)(ptr)
			if *s == nil {
				continue
			}
			src := *s
			dst := make([][]byte, len(src))
			for j := range src {
				if src[j] != nil {
					dst[j] = bytes.Clone(src[j])
				}
			}
			*s = dst
		case berCloneFieldPointer:
			if *(*unsafe.Pointer)(ptr) == nil {
				continue
			}
			if err := cloneBERValueInPlace(reflect.NewAt(f.typ, ptr).Elem(), seen); err != nil {
				return err
			}
		case berCloneFieldStruct:
			if err := cloneBERStructAt(ptr, f.plan, seen); err != nil {
				return err
			}
		default:
			if err := cloneBERValueInPlace(reflect.NewAt(f.typ, ptr).Elem(), seen); err != nil {
				return err
			}
		}
	}
	return nil
}

// cloneBERFieldsInPlace detaches all mutable fields of *value in place so a
// shallow baseline copy (*value taken before calling) remains immutable without
// allocating redundant outer struct copies.
func cloneBERFieldsInPlace[T any](value *T) error {
	if value == nil {
		return fmt.Errorf("%w: nil BER replay value", ErrInvalidValue)
	}
	typ := reflect.TypeFor[T]()
	if typ.Kind() == reflect.Struct && typ != bigIntType && typ != replayNodeType && typ != replayStateType {
		plan := cloneBERPlanFor(typ)
		if !plan.needs {
			return nil
		}
		base := unsafe.Pointer(value)
		var seen berCloneSeen
		seen.rootPtr = uintptr(base)
		seen.rootBase = base
		seen.rootElemType = typ
		return cloneBERStructAt(base, plan, &seen)
	}
	rv := reflect.ValueOf(value)
	elem := rv.Elem()
	var seen berCloneSeen
	seen.put(berCloneSeenKey{typ: rv.Type(), ptr: rv.Pointer(), length: -1}, rv)
	return cloneBERValueInPlace(elem, &seen)
}

func cloneBERValueInPlace(value reflect.Value, seen *berCloneSeen) error {
	if !value.IsValid() {
		return nil
	}
	typ := value.Type()
	if typ == replayNodeType || typ == replayStateType {
		return nil
	}
	if typ == bigIntType {
		dst := value.Addr().Interface().(*big.Int)
		var cloned big.Int
		cloned.Set(dst)
		*dst = cloned
		return nil
	}
	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() || typ.Elem().Size() == 0 {
			return nil
		}
		key := berCloneSeenKey{typ: typ, ptr: value.Pointer(), length: -1}
		if prior, ok := seen.get(key); ok {
			value.Set(prior)
			return nil
		}
		if typ == bigIntPtrType {
			orig := value.Interface().(*big.Int)
			cloned := reflect.ValueOf(new(big.Int).Set(orig))
			seen.put(key, cloned)
			value.Set(cloned)
			return nil
		}
		copyValue := reflect.New(typ.Elem())
		if typ != copyValue.Type() {
			copyValue = copyValue.Convert(typ)
		}
		seen.put(key, copyValue)
		copyValue.Elem().Set(value.Elem())
		if err := cloneBERValueInPlace(copyValue.Elem(), seen); err != nil {
			return err
		}
		value.Set(copyValue)
		return nil
	case reflect.Interface:
		if value.IsNil() {
			return nil
		}
		inner, err := cloneBERValueCopy(value.Elem(), seen)
		if err != nil {
			return err
		}
		value.Set(inner)
		return nil
	case reflect.Struct:
		plan := cloneBERPlanFor(typ)
		if !plan.needs {
			return nil
		}
		if value.CanAddr() {
			return cloneBERStructAt(value.Addr().UnsafePointer(), plan, seen)
		}
		for i := range plan.fields {
			if err := cloneBERValueInPlace(value.Field(plan.fields[i].index), seen); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice:
		if value.IsNil() {
			return nil
		}
		if typ.Elem().Kind() == reflect.Uint8 {
			value.SetBytes(bytes.Clone(value.Bytes()))
			return nil
		}
		n := value.Len()
		elemNeeds := n != 0 && cloneBERPlanFor(typ.Elem()).needs
		var key berCloneSeenKey
		if elemNeeds {
			key = berCloneSeenKey{typ: typ, ptr: value.Pointer(), length: n}
			if prior, ok := seen.get(key); ok {
				value.Set(prior)
				return nil
			}
		}
		copyValue := reflect.MakeSlice(typ, n, n)
		if n != 0 {
			if elemNeeds {
				seen.put(key, copyValue)
			}
			reflect.Copy(copyValue, value)
			if elemNeeds {
				for index := 0; index < n; index++ {
					if err := cloneBERValueInPlace(copyValue.Index(index), seen); err != nil {
						return err
					}
				}
			}
		}
		value.Set(copyValue)
		return nil
	case reflect.Array:
		n := value.Len()
		if n == 0 || !cloneBERPlanFor(typ.Elem()).needs {
			return nil
		}
		for index := 0; index < n; index++ {
			if err := cloneBERValueInPlace(value.Index(index), seen); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if value.IsNil() {
			return nil
		}
		key := berCloneSeenKey{typ: typ, ptr: value.Pointer(), length: -1}
		if prior, ok := seen.get(key); ok {
			value.Set(prior)
			return nil
		}
		copyValue := reflect.MakeMapWithSize(typ, value.Len())
		seen.put(key, copyValue)
		keyNeeds := cloneBERPlanFor(typ.Key()).needs
		iterator := value.MapRange()
		for iterator.Next() {
			mk := iterator.Key()
			if keyNeeds {
				var err error
				mk, err = cloneBERValueCopy(mk, seen)
				if err != nil {
					return err
				}
			}
			inner, err := cloneBERValueCopy(iterator.Value(), seen)
			if err != nil {
				return err
			}
			copyValue.SetMapIndex(mk, inner)
		}
		value.Set(copyValue)
		return nil
	case reflect.Func, reflect.Chan, reflect.UnsafePointer:
		return fmt.Errorf("%w: unsupported BER replay value kind %s", ErrInvalidValue, value.Kind())
	default:
		return nil
	}
}

func cloneBERValueCopy(value reflect.Value, seen *berCloneSeen) (reflect.Value, error) {
	if !value.IsValid() {
		return value, nil
	}
	typ := value.Type()
	if typ == replayNodeType || typ == replayStateType {
		return value, nil
	}
	if typ == bigIntType {
		original := value.Interface().(big.Int)
		var cloned big.Int
		cloned.Set(&original)
		return reflect.ValueOf(cloned), nil
	}
	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() || typ.Elem().Size() == 0 {
			return value, nil
		}
		key := berCloneSeenKey{typ: typ, ptr: value.Pointer(), length: -1}
		if prior, ok := seen.get(key); ok {
			return prior, nil
		}
		if typ == bigIntPtrType {
			orig := value.Interface().(*big.Int)
			cloned := reflect.ValueOf(new(big.Int).Set(orig))
			seen.put(key, cloned)
			return cloned, nil
		}
		copyValue := reflect.New(typ.Elem())
		if typ != copyValue.Type() {
			copyValue = copyValue.Convert(typ)
		}
		seen.put(key, copyValue)
		copyValue.Elem().Set(value.Elem())
		if err := cloneBERValueInPlace(copyValue.Elem(), seen); err != nil {
			return reflect.Value{}, err
		}
		return copyValue, nil
	case reflect.Interface:
		if value.IsNil() {
			return value, nil
		}
		inner, err := cloneBERValueCopy(value.Elem(), seen)
		if err != nil {
			return reflect.Value{}, err
		}
		copyValue := reflect.New(typ).Elem()
		copyValue.Set(inner)
		return copyValue, nil
	case reflect.Struct:
		if !cloneBERPlanFor(typ).needs {
			return value, nil
		}
		copyValue := reflect.New(typ).Elem()
		copyValue.Set(value)
		if err := cloneBERValueInPlace(copyValue, seen); err != nil {
			return reflect.Value{}, err
		}
		return copyValue, nil
	case reflect.Slice:
		if value.IsNil() {
			return value, nil
		}
		if typ == byteSliceType {
			return reflect.ValueOf(bytes.Clone(value.Bytes())), nil
		}
		n := value.Len()
		elemNeeds := n != 0 && typ.Elem().Kind() != reflect.Uint8 && cloneBERPlanFor(typ.Elem()).needs
		var key berCloneSeenKey
		if elemNeeds {
			key = berCloneSeenKey{typ: typ, ptr: value.Pointer(), length: n}
			if prior, ok := seen.get(key); ok {
				return prior, nil
			}
		}
		copyValue := reflect.MakeSlice(typ, n, n)
		if n != 0 {
			if elemNeeds {
				seen.put(key, copyValue)
			}
			reflect.Copy(copyValue, value)
			if elemNeeds {
				for index := 0; index < n; index++ {
					if err := cloneBERValueInPlace(copyValue.Index(index), seen); err != nil {
						return reflect.Value{}, err
					}
				}
			}
		}
		return copyValue, nil
	case reflect.Array:
		if value.Len() == 0 || !cloneBERPlanFor(typ.Elem()).needs {
			return value, nil
		}
		copyValue := reflect.New(typ).Elem()
		copyValue.Set(value)
		if err := cloneBERValueInPlace(copyValue, seen); err != nil {
			return reflect.Value{}, err
		}
		return copyValue, nil
	case reflect.Map:
		if value.IsNil() {
			return value, nil
		}
		key := berCloneSeenKey{typ: typ, ptr: value.Pointer(), length: -1}
		if prior, ok := seen.get(key); ok {
			return prior, nil
		}
		copyValue := reflect.MakeMapWithSize(typ, value.Len())
		seen.put(key, copyValue)
		keyNeeds := cloneBERPlanFor(typ.Key()).needs
		iterator := value.MapRange()
		for iterator.Next() {
			mk := iterator.Key()
			if keyNeeds {
				var err error
				mk, err = cloneBERValueCopy(mk, seen)
				if err != nil {
					return reflect.Value{}, err
				}
			}
			inner, err := cloneBERValueCopy(iterator.Value(), seen)
			if err != nil {
				return reflect.Value{}, err
			}
			copyValue.SetMapIndex(mk, inner)
		}
		return copyValue, nil
	case reflect.Func, reflect.Chan, reflect.UnsafePointer:
		return reflect.Value{}, fmt.Errorf("%w: unsupported BER replay value kind %s", ErrInvalidValue, value.Kind())
	default:
		return value, nil
	}
}
