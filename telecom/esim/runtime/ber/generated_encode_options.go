// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/generated_encode_options.go; SHA-256 28d856537ecae640ede740eb8a5f4912e3fdda2358ea050575d0b392525ba902.
package ber

import "fmt"

// generatedEncodeMarker identifies an option chain that the generated encoder
// owns for the duration of one top-level call. Descendants may extend its
// spare capacity while their parent is suspended on the same goroutine.
// Storing tolerant on the marker keeps child path propagation O(1) at any depth.
type generatedEncodeMarker struct {
	tolerant bool
}

func (generatedEncodeMarker) applyEncode(*encodeConfig) error { return nil }

// StageGeneratedEncodeReports stages a public call once. Generated children
// share that stage; copying the entire growing option path at each depth
// would allocate quadratically in nesting depth.
func StageGeneratedEncodeReports(options []EncodeOption) ([]EncodeOption, func(bool)) {
	if len(options) != 0 {
		if _, ok := options[0].(generatedEncodeMarker); ok {
			return options, noReportCommit
		}
	}
	for _, option := range options {
		if _, ok := option.(generatedEncodeMarker); ok {
			return options, noReportCommit
		}
	}
	staged, finish := StageEncodeReports(options)
	tolerant := false
	for _, option := range staged {
		if _, ok := option.(*toleranceOption); ok {
			tolerant = true
			break
		}
	}
	capacity := max(2, len(staged)+1)
	owned := make([]EncodeOption, 1, capacity)
	owned[0] = generatedEncodeMarker{tolerant: tolerant}
	owned = append(owned, staged...)
	return owned, finish
}

// ChildGeneratedEncodeOptions carries a child path in the call-local option
// buffer. Parent and sibling encoders never use a child's extended slice
// concurrently, so geometric slice growth costs linear allocation overall.
func ChildGeneratedEncodeOptions(options []EncodeOption, component string) []EncodeOption {
	if len(options) != 0 {
		if marker, ok := options[0].(generatedEncodeMarker); ok {
			if !marker.tolerant {
				// Strict errors are qualified at every generated reference boundary.
				// There is no report path to retain on a successful encode.
				return options
			}
			return append(options, constraintPathOption(component))
		}
	}
	owned := false
	tolerant := false
	for _, option := range options {
		if marker, ok := option.(generatedEncodeMarker); ok {
			owned = true
			tolerant = tolerant || marker.tolerant
		}
		if _, ok := option.(*toleranceOption); ok {
			tolerant = true
		}
		if mode, ok := option.(replayModeOption); ok && (mode.baseline || mode.collector != nil && mode.strict && !mode.diagnostic) {
			return options
		}
	}
	if !owned {
		return ChildEncodeOptions(options, component)
	}
	if !tolerant {
		return options
	}
	return append(options, constraintPathOption(component))
}

// ChildGeneratedElementEncodeOptions formats an index only when a report path
// must be retained. Strict generated callers qualify errors as they unwind.
func ChildGeneratedElementEncodeOptions(options []EncodeOption, index int) []EncodeOption {
	if len(options) != 0 {
		if marker, ok := options[0].(generatedEncodeMarker); ok {
			if !marker.tolerant {
				return options
			}
			return append(options, constraintPathOption(fmt.Sprintf("element[%d]", index)))
		}
	}
	owned := false
	tolerant := false
	for _, option := range options {
		if marker, ok := option.(generatedEncodeMarker); ok {
			owned = true
			tolerant = tolerant || marker.tolerant
		}
		if _, ok := option.(*toleranceOption); ok {
			tolerant = true
		}
	}
	if owned && !tolerant {
		return options
	}
	return ChildGeneratedEncodeOptions(options, fmt.Sprintf("element[%d]", index))
}

// ParentGeneratedCollectionSizeEncodeOptions marks a generated collection's
// already-checked parent SIZE without copying its entire option path.
func ParentGeneratedCollectionSizeEncodeOptions(options []EncodeOption) []EncodeOption {
	if len(options) != 0 {
		if _, ok := options[0].(generatedEncodeMarker); ok {
			return append(options, parentCollectionSizeOption{})
		}
	}
	for _, option := range options {
		if _, ok := option.(generatedEncodeMarker); ok {
			return append(options, parentCollectionSizeOption{})
		}
	}
	return ParentCollectionSizeEncodeOptions(options)
}

// CanUseLinearBEREncode keeps replay comparison passes on the encoder that
// calls each child's public encoder. Linear helpers bypass the child replay
// hooks used by the collector, fast matcher, and fallback comparison.
func CanUseLinearBEREncode(options []EncodeOption) bool {
	tolerant := false
	hasReplayMode := false
	for _, option := range options {
		if marker, ok := option.(generatedEncodeMarker); ok && marker.tolerant {
			tolerant = true
		}
		if _, ok := option.(*toleranceOption); ok {
			tolerant = true
		}
		if mode, ok := option.(replayModeOption); ok {
			hasReplayMode = true
			if mode.collector != nil || mode.fast != nil || mode.comparison {
				return false
			}
		}
	}
	// Fresh tolerant values have no replay state to preserve, so they keep the
	// linear encoder's O(N) path. Decoded values with replay history fall back
	// to marshalBER so unchanged children can replay while reporting violations.
	return !tolerant || !hasReplayMode
}

// ReplayGeneratedBERNode supplies an unchanged child's received octets to a
// linear encoder. The root entry point still owns the returned byte slice.
func ReplayGeneratedBERNode(node *ReplayNode, options []EncodeOption) ([]byte, bool) {
	if node == nil || node.original == nil {
		return nil, false
	}
	hasDecodeViolations := node.state != nil && node.state.decodeTolerant
	for _, option := range options {
		if _, disabled := option.(withoutBERReplayOption); disabled {
			return nil, false
		}
		if hasDecodeViolations {
			if marker, ok := option.(generatedEncodeMarker); ok && marker.tolerant {
				return nil, false
			}
			if _, tolerant := option.(*toleranceOption); tolerant {
				return nil, false
			}
		}
		if mode, ok := option.(replayModeOption); ok {
			if mode.unchanged[node] {
				return node.original, true
			}
			if mode.typed != nil {
				if comparison, _ := mode.typed.get(replayNodeKey(node)); comparison == berValueEqual {
					return node.original, true
				}
			}
		}
	}
	return nil, false
}

// ShouldFallbackLinearChildReplay reports whether a nested linear helper holds
// an independently decoded ReplayNode whose ReplayState has not yet run
// PrepareBERReplay under options. Delegating to the child's public MarshalBER
// preserves valid noncanonical forms and enforces tolerant reporting on it.
func ShouldFallbackLinearChildReplay(node *ReplayNode, options []EncodeOption) bool {
	if node == nil || node.state == nil || node.state.disabled.Load() {
		return false
	}
	for _, option := range options {
		switch value := option.(type) {
		case withoutBERReplayOption:
			return false
		case replayModeOption:
			if value.state == node.state || value.collector != nil || value.fast != nil || value.comparison {
				return false
			}
		}
	}
	return true
}

// BERGeneratedReplayEnabled reads the replay decision after the public entry
// point has validated options. It avoids rebuilding an encode configuration
// for every recursive generated component.
func BERGeneratedReplayEnabled(options []EncodeOption) bool {
	for _, option := range options {
		switch value := option.(type) {
		case withoutBERReplayOption:
			return false
		case replayModeOption:
			if value.collector != nil {
				return false
			}
		}
	}
	return true
}
