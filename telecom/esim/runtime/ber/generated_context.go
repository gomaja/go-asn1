// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/generated_context.go; SHA-256 fcd1c723cb81b93f7d52672e78c71ddf0c68cb2598395ac7fa0e12e34777cf46.
package ber

import (
	"bytes"
	"fmt"
	"strings"
	"unsafe"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// validatedBERSource holds the owned input. Proof mode also records element
// boundaries from the complete X.690 structural and universal-content scan.
type validatedBERSource struct {
	owned               []byte
	validated           []byte
	spans               map[int]int
	shortSpansPtr       *uint16
	replay              *ReplayState
	limits              DecodeLimits
	prepared            bool
	reconstructed       bool
	hasDeferredAlphabet bool
	hasTinySpans        bool
}

// generatedDecodeOption is intentionally unexported. A zero or caller-made
// DecodeOption cannot claim that an arbitrary slice passed preflight.
type generatedDecodeOption struct {
	source                *validatedBERSource
	config                *decodeConfig
	form                  *berFormState
	parent                *generatedDecodeOption
	component             string // root prefix when !isChild; child field name otherwise
	element               int
	light                 bool
	isElement             bool
	hasPath               bool
	collectionSizeChecked bool
	validated             bool // immutable proof of source ownership, numeric policy, and local path checks
	isChild               bool
	isSizeOnly            bool
}

func (option *generatedDecodeOption) formState() *berFormState {
	if option == nil {
		return nil
	}
	if option.form != nil {
		return option.form
	}
	if option.config != nil {
		return option.config.form
	}
	return nil
}

func (option *generatedDecodeOption) decodeLimits() DecodeLimits {
	if option != nil && option.config != nil {
		return option.config.limits
	}
	return defaultDecodeConfig.limits
}

func (option *generatedDecodeOption) resolvedConfig() decodeConfig {
	var cfg decodeConfig
	if option.config != nil {
		cfg = *option.config
	} else {
		cfg = defaultDecodeConfig
		cfg.form = option.form
		if mode := option.form.forcedGeneratedMode(); mode != generatedModeAdaptive {
			cfg.generatedMode = mode
		}
	}
	cfg.hasPath = option.hasPath
	cfg.collectionSizeChecked = option.collectionSizeChecked
	return cfg
}

// A decode context and its singleton option slice share one call lifetime.
type generatedDecodeContextStorage struct {
	context generatedDecodeOption
	options [1]DecodeOption
}

type rootDecodeContextStorage struct {
	config decodeConfig
	generatedDecodeContextStorage
}

// diagnosticChildOption retains the parent path without building a child
// option slice. A failed preflight materializes the path for its probe.
type diagnosticChildOption struct {
	options               []DecodeOption
	component             string
	element               int
	isElement             bool
	collectionSizeChecked bool
}

func (option diagnosticChildOption) applyDecode(config *decodeConfig) error {
	for _, inner := range option.options {
		if inner == nil {
			return fmt.Errorf("%w: nil BER decode option", ErrInvalidValue)
		}
		if err := inner.applyDecode(config); err != nil {
			return err
		}
	}
	if option.isElement {
		if option.element < 0 {
			return fmt.Errorf("%w: invalid BER constraint path component", ErrInvalidValue)
		}
	} else if option.component == "" || strings.Contains(option.component, ".") {
		return fmt.Errorf("%w: invalid BER constraint path component", ErrInvalidValue)
	}
	config.hasPath = true
	config.collectionSizeChecked = option.collectionSizeChecked
	return nil
}

func expandGeneratedDecodeOptions(options []DecodeOption) []DecodeOption {
	for index, option := range options {
		if diagnostic, ok := option.(diagnosticChildOption); ok {
			// Normal generated calls have no diagnostic option. Keep their
			// preflight path as the original slice without probing each option.
			if !generatedPreflightProbeActive(diagnostic.options) {
				continue
			}
			parent := expandGeneratedDecodeOptions(diagnostic.options)
			var expanded []DecodeOption
			expanded = append(expanded, options[:index]...)
			expanded = append(expanded, parent...)
			if diagnostic.isElement {
				expanded = append(expanded, constraintPathOption(fmt.Sprintf("element[%d]", diagnostic.element)))
			} else {
				expanded = append(expanded, constraintPathOption(diagnostic.component))
			}
			if diagnostic.collectionSizeChecked {
				expanded = append(expanded, parentCollectionSizeOption{})
			}
			expanded = append(expanded, options[index+1:]...)
			return expanded
		}
	}
	return options
}

func generatedPreflightProbeActive(options []DecodeOption) bool {
	for _, option := range options {
		if probe, ok := option.(preflightProbeOption); ok && probe.state != nil && probe.state.active {
			return true
		}
		if child, ok := option.(diagnosticChildOption); ok && generatedPreflightProbeActive(child.options) {
			return true
		}
	}
	return false
}

// ChildDecodeContext passes one runtime-created proof to a generated child.
// On a diagnostic probe, the ordinary path options remain available for the
// exact schema-path reconstruction done after preflight fails.
func ChildDecodeContext(options []DecodeOption, component string) DecodeOption {
	if len(options) != 0 {
		if context, ok := options[0].(*generatedDecodeOption); ok && context != nil && (context.formState() == nil || !context.formState().hasFlag(formFlagCompleted)) {
			config, err := decodeOptions(options)
			if err == nil {
				cfgCopy := config
				child := &generatedDecodeOption{
					source:    context.source,
					config:    &cfgCopy,
					form:      context.formState(),
					parent:    context,
					component: component,
					light:     context.light,
					hasPath:   true,
					validated: validConstraintPathComponent(component),
					isChild:   true,
				}
				return child
			}
		} else if len(options) == 1 {
			if formOpt, ok := options[0].(berFormOption); ok && formOpt.state != nil && formOpt.state.hasFlag(formFlagLightActive) && !formOpt.state.hasFlag(formFlagCompleted) {
				return &generatedDecodeOption{
					form:      formOpt.state,
					component: component,
					light:     true,
					hasPath:   true,
					validated: validConstraintPathComponent(component),
					isChild:   true,
				}
			}
		}
	}
	return diagnosticChildOption{options: options, component: component}
}

// ChildDecodeIndexContext defers collection-index formatting until a
// violation or diagnostic needs the path.
func ChildDecodeIndexContext(options []DecodeOption, index int) DecodeOption {
	if len(options) != 0 {
		if context, ok := options[0].(*generatedDecodeOption); ok && context != nil && (context.formState() == nil || !context.formState().hasFlag(formFlagCompleted)) {
			config, err := decodeOptions(options)
			if err == nil {
				cfgCopy := config
				child := &generatedDecodeOption{
					source:    context.source,
					config:    &cfgCopy,
					form:      context.formState(),
					parent:    context,
					element:   index,
					light:     context.light,
					isElement: true,
					hasPath:   true,
					validated: index >= 0,
					isChild:   true,
				}
				return child
			}
		} else if len(options) == 1 {
			if formOpt, ok := options[0].(berFormOption); ok && formOpt.state != nil && formOpt.state.hasFlag(formFlagLightActive) && !formOpt.state.hasFlag(formFlagCompleted) {
				return &generatedDecodeOption{
					form:      formOpt.state,
					element:   index,
					light:     true,
					isElement: true,
					hasPath:   true,
					validated: index >= 0,
					isChild:   true,
				}
			}
		}
	}
	return diagnosticChildOption{options: options, element: index, isElement: true}
}

// ChildDecodeIndexOptions defers collection-index formatting until an error or
// diagnostic needs the path for both light and proof decode contexts.
func ChildDecodeIndexOptions(options []DecodeOption, index int) []DecodeOption {
	if len(options) == 1 {
		switch opt := options[0].(type) {
		case *generatedDecodeOption:
			if opt != nil && (opt.formState() == nil || !opt.formState().hasFlag(formFlagCompleted)) {
				storage := new(generatedDecodeContextStorage)
				child := &storage.context
				*child = generatedDecodeOption{
					source:    opt.source,
					config:    opt.config,
					form:      opt.form,
					parent:    opt,
					element:   index,
					light:     opt.light,
					isElement: true,
					hasPath:   true,
					validated: opt.validated && index >= 0,
					isChild:   true,
				}
				storage.options[0] = child
				return storage.options[:]
			}
		case berFormOption:
			if opt.state != nil && opt.state.hasFlag(formFlagLightActive) && !opt.state.hasFlag(formFlagCompleted) {
				storage := new(generatedDecodeContextStorage)
				child := &storage.context
				*child = generatedDecodeOption{
					form:      opt.state,
					element:   index,
					light:     true,
					isElement: true,
					hasPath:   true,
					validated: index >= 0,
					isChild:   true,
				}
				storage.options[0] = child
				return storage.options[:]
			}
		}
	}
	return ChildDecodeOptions(options, fmt.Sprintf("element[%d]", index))
}

// ParentCollectionSizeDecodeContext is the single-option form of the nested
// collection marker used by generated component decoders.
func ParentCollectionSizeDecodeContext(options []DecodeOption, component string) DecodeOption {
	if child, ok := ChildDecodeContext(options, component).(*generatedDecodeOption); ok {
		child.collectionSizeChecked = true
		return child
	}
	return diagnosticChildOption{options: options, component: component, collectionSizeChecked: true}
}

func isGeneratedDecodeContext(option DecodeOption) bool {
	_, ok := option.(*generatedDecodeOption)
	return ok
}

func (option *generatedDecodeOption) validate() error {
	if option != nil && option.validated {
		return nil
	}
	if option == nil {
		return fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
	}
	if option.light {
		if option.form == nil || option.form.lightOwnedSlice() == nil {
			return fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
		}
	} else if option.source == nil || option.source.owned == nil {
		return fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
	}
	for current := option; current != nil && !current.validated; current = current.parent {
		if current.isChild && !current.isSizeOnly && (!current.isElement && !validConstraintPathComponent(current.component) || current.isElement && current.element < 0) {
			return fmt.Errorf("%w: invalid BER constraint path component", ErrInvalidValue)
		}
	}
	return nil
}

func (option *generatedDecodeOption) applyDecode(config *decodeConfig) error {
	if err := option.validate(); err != nil {
		return err
	}
	merged := option.resolvedConfig()
	if merged.tolerant && config.tolerant {
		return fmt.Errorf("%w: duplicate BER constraint tolerance option", ErrInvalidValue)
	}
	if config.limitsExplicit != 0 || config.diagnosticsExplicit != 0 {
		if _, err := validateDecodeConfig(*config); err != nil {
			return err
		}
	}
	if config.limitsExplicit != 0 {
		if config.limitsExplicit&limitExplicitDepth != 0 {
			merged.limits.MaxDepth = config.limits.MaxDepth
			merged.limitsExplicit |= limitExplicitDepth
		}
		if config.limitsExplicit&limitExplicitElements != 0 {
			merged.limits.MaxElements = config.limits.MaxElements
			merged.limitsExplicit |= limitExplicitElements
		}
		if config.limitsExplicit&limitExplicitWork != 0 {
			merged.limits.MaxWork = config.limits.MaxWork
			merged.limitsExplicit |= limitExplicitWork
		}
		if config.limitsExplicit&limitExplicitRealDigits != 0 {
			merged.limits.MaxRealDecimalDigits = config.limits.MaxRealDecimalDigits
			merged.limitsExplicit |= limitExplicitRealDigits
		}
	}
	if config.diagnosticsExplicit != 0 {
		if config.diagnosticsExplicit&diagExplicitRecords != 0 {
			merged.diagnostics.MaxRecords = config.diagnostics.MaxRecords
			merged.diagnosticsExplicit |= diagExplicitRecords
		}
		if config.diagnosticsExplicit&diagExplicitObservedBytes != 0 {
			merged.diagnostics.MaxObservedBytes = config.diagnostics.MaxObservedBytes
			merged.diagnosticsExplicit |= diagExplicitObservedBytes
		}
	}
	if !merged.tolerant && config.tolerant {
		merged.tolerant = true
		merged.violations = config.violations
		merged.reportScope = config.reportScope
		merged.reportJournal = config.reportJournal
	}
	*config = merged
	return nil
}

// OwnGeneratedBERInput gives the generated decoder one working input copy.
// Light mode keeps it as the received-octet copy; proof mode adds a separate
// private validated copy. Callers must not modify input while decoding.
func OwnGeneratedBERInput(data []byte, options []DecodeOption) ([]byte, error) {
	if len(options) == 1 {
		switch opt := options[0].(type) {
		case *generatedDecodeOption:
			if opt == nil {
				return nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
			}
			if opt.light {
				if opt.form == nil || opt.form.lightOwnedSlice() == nil {
					return nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
				}
				if opt.form.hasFlag(formFlagCompleted) || (len(data) != 0 && !isSliceInFormRoot(opt.form, data)) {
					if len(data) <= opt.decodeLimits().MaxWork {
						return bytes.Clone(data), nil
					}
				}
				return data, nil
			}
			if opt.source == nil || opt.source.owned == nil {
				return nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
			}
			if opt.config != nil && opt.config.limits.MaxWork > 0 && len(data) > opt.config.limits.MaxWork {
				return data, nil
			}
			if form := opt.formState(); form != nil && (form.hasFlag(formFlagCompleted) || (len(data) != 0 && !isSliceInFormRoot(form, data))) {
				return bytes.Clone(data), nil
			}
			if _, within := berSubsliceOffset(opt.source.owned, data); within {
				if !opt.source.matchesValidated(data) {
					if err := validateBERElement(data, options, true); err != nil {
						return nil, err
					}
				}
				return data, nil
			}
			cloned := append([]byte(nil), data...)
			recordWireClone(opt.formState(), cloned, data)
			return cloned, nil
		case berFormOption:
			state := opt.state
			if state == nil {
				return nil, fmt.Errorf("%w: generated BER form tracker is unavailable", ErrInvalidValue)
			}
			if state.hasFlag(formFlagCompleted) || (state.rootLen != 0 && !isSliceInFormRoot(state, data)) {
				keep := state.flags & (formFlagsForcedModeMask | formFlagGeneratedStageActive)
				*state = berFormState{flags: keep}
			}
			state.setFlag(formFlagGeneratedPreflight)
			if state.hasFlag(formFlagLightActive) && isSliceInFormRoot(state, data) {
				return data, nil
			}
			if len(data) <= defaultDecodeConfig.limits.MaxWork {
				if state.hasFlag(formFlagForceProof) || (!state.hasFlag(formFlagForceLight) && rootHasIndefiniteLength(data)) {
					state.setFlag(formFlagProofNeeded)
					var owned []byte
					if state.hasFlag(formFlagPooledProof) && len(data) <= 0xff {
						proof := state.ensureProof()
						if proof.pooled != nil {
							owned = proof.pooled.ownedBytes[:len(data):len(data)]
							copy(owned, data)
							state.setFlag(formFlagPooledOwned)
						}
					}
					if owned == nil {
						owned = bytes.Clone(data)
					}
					state.setProofOwned(owned)
					return owned, nil
				}
				owned := bytes.Clone(data)
				state.setLightOwned(owned, true)
				return owned, nil
			}
			return data, nil
		}
	}
	// Diagnostic children carry their probe inside one path option. Ordinary
	// calls have no such option and can skip the recursive expansion.
	for _, option := range options {
		if _, diagnostic := option.(diagnosticChildOption); !diagnostic {
			continue
		}
		expanded := expandGeneratedDecodeOptions(options)
		if len(expanded) != 0 {
			if probe, ok := expanded[0].(preflightProbeOption); ok && probe.state != nil && probe.state.active {
				return data, nil
			}
		}
		break
	}
	if len(options) != 0 {
		if probe, ok := options[0].(preflightProbeOption); ok && probe.state != nil && probe.state.active {
			return data, nil
		}
	}
	if len(options) != 0 {
		if context, ok := options[0].(*generatedDecodeOption); ok && context != nil {
			if context.light {
				if context.form == nil || context.form.lightOwnedSlice() == nil {
					return nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
				}
				if context.form.hasFlag(formFlagCompleted) || (len(data) != 0 && !isSliceInFormRoot(context.form, data)) {
					config, err := decodeOptions(options)
					if err != nil {
						return nil, err
					}
					if len(data) <= config.limits.MaxWork {
						return bytes.Clone(data), nil
					}
				}
				return data, nil
			}
			if context.source == nil || context.source.owned == nil {
				return nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
			}
			config, err := decodeOptions(options)
			if err != nil {
				return nil, err
			}
			if config.limits.MaxWork > 0 && len(data) > config.limits.MaxWork {
				return data, nil
			}
			if form := context.formState(); form != nil && (form.hasFlag(formFlagCompleted) || (len(data) != 0 && !isSliceInFormRoot(form, data))) {
				return bytes.Clone(data), nil
			}
			if _, within := berSubsliceOffset(context.source.owned, data); within {
				if !context.source.matchesValidated(data) {
					if err := validateBERElement(data, options, true); err != nil {
						return nil, err
					}
				}
				return data, nil
			}
			cloned := append([]byte(nil), data...)
			recordWireClone(context.formState(), cloned, data)
			return cloned, nil
		}
	}
	// A child of a shallow decode already reads the root's working copy.
	// If a caller reuses a tracked form option for an unrelated root input,
	// reset the form state so prior ownership, provenance, and deferred state
	// cannot leak across independent operations.
	if form := decodeFormState(options); form != nil {
		if form.hasFlag(formFlagCompleted) || (form.rootLen != 0 && !isSliceInFormRoot(form, data)) {
			keep := form.flags & (formFlagsForcedModeMask | formFlagGeneratedStageActive)
			*form = berFormState{flags: keep}
		}
		form.setFlag(formFlagGeneratedPreflight)
		if form.hasFlag(formFlagLightActive) && isSliceInFormRoot(form, data) {
			return data, nil
		}
	}
	config, err := decodeOptions(options)
	if err != nil {
		return nil, err
	}
	if config.form == nil {
		return nil, fmt.Errorf("%w: generated BER form tracker is unavailable", ErrInvalidValue)
	}
	if config.generatedMode == generatedModeProof || config.generatedMode != generatedModeLight && !config.form.hasFlag(formFlagLightActive) && rootHasIndefiniteLength(data) {
		if len(data) > config.limits.MaxWork {
			return data, nil
		}
		config.form.setFlag(formFlagProofNeeded)
		var owned []byte
		if config.form.hasFlag(formFlagPooledProof) && len(data) <= 0xff {
			proof := config.form.ensureProof()
			if proof.pooled != nil {
				owned = proof.pooled.ownedBytes[:len(data):len(data)]
				copy(owned, data)
				config.form.setFlag(formFlagPooledOwned)
			}
		}
		if owned == nil {
			owned = bytes.Clone(data)
		}
		config.form.setProofOwned(owned)
		return owned, nil
	}
	if !config.form.hasFlag(formFlagLightActive) && len(data) <= config.limits.MaxWork {
		owned := bytes.Clone(data)
		config.form.setLightOwned(owned, true)
		return owned, nil
	}
	return data, nil
}

// PrepareGeneratedBERInput binds generated decoding to a complete element.
// Proof mode exposes one working copy to generated decoders and keeps a
// private copy of its validated bytes. A changed span is scanned again before
// its recorded boundary can be used. Light mode keeps ordinary nested checks.
// Callers must not change input while a decode is in progress.
// A new implicit identifier is validated under its universal tag.
func PrepareGeneratedBERInput(data []byte, options []DecodeOption) ([]byte, []DecodeOption, error) {
	if len(options) == 1 {
		switch opt := options[0].(type) {
		case *generatedDecodeOption:
			if opt == nil {
				return nil, nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
			}
			if opt.light {
				if opt.form != nil && (opt.form.hasFlag(formFlagCompleted) || (len(data) != 0 && !isSliceInFormRoot(opt.form, data))) {
					return prepareReusedRootBERInput(data, options, opt)
				}
				form := opt.formState()
				if form != nil {
					form.setFlag(formFlagGeneratedPreflight)
					if form.rootLen == 0 && len(data) != 0 {
						form.setRootInput(data)
					}
				}
				if opt.validated {
					if err := validateBERElementConfig(data, opt.resolvedConfig(), opaqueEncodeConfig{}, options, true); err != nil {
						return nil, nil, err
					}
					return data, options, nil
				}
				if err := validateBERElement(data, options, true); err != nil {
					return nil, nil, err
				}
				return data, options, nil
			}
			form := opt.formState()
			if form != nil && (form.hasFlag(formFlagCompleted) || (len(data) != 0 && !isSliceInFormRoot(form, data))) {
				return prepareReusedRootBERInput(data, options, opt)
			}
			if form != nil {
				form.setFlag(formFlagGeneratedPreflight)
				if form.rootLen == 0 && len(data) != 0 {
					form.setRootInput(data)
				}
			}
			if opt.source == nil {
				return nil, nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
			}
			if opt.source.validElement(data) {
				if err := validateBERElement(data, options, true); err != nil {
					return nil, nil, err
				}
				return data, options, nil
			}
			if _, within := berSubsliceOffset(opt.source.owned, data); within {
				return nil, nil, fmt.Errorf("%w: generated BER child is not a validated element", ErrInvalidValue)
			}
			if err := validateBERElement(data, options, true); err != nil {
				return nil, nil, err
			}
			var pending *validatedBERSource
			if form != nil && form.proof != nil {
				pending = form.proof.pending
			}
			if pending == nil || !sameBERSlice(pending.owned, data) {
				return nil, nil, fmt.Errorf("%w: reconstructed BER input has not passed preflight", ErrInvalidValue)
			}
			source := pending
			sub := form.proof.pendingSub
			form.proof.pending = nil
			form.proof.pendingSub = nil
			source.prepared = true
			source.reconstructed = true
			if sub != nil && &sub.source == source {
				sub.context = *opt
				sub.context.source = source
				sub.option[0] = &sub.context
				return source.owned, sub.option[:], nil
			}
			detached := *opt
			detached.source = source
			return source.owned, []DecodeOption{&detached}, nil
		case berFormOption:
			state := opt.state
			if state != nil {
				state.setFlag(formFlagGeneratedPreflight)
				if state.rootLen == 0 && len(data) != 0 {
					state.setRootInput(data)
				}
				config := defaultDecodeConfig
				config.form = state
				config.generatedMode = state.forcedGeneratedMode()
				if state.hasFlag(formFlagLightActive) {
					if err := validateBERElementConfig(data, config, opaqueEncodeConfig{}, options, true); err != nil {
						return nil, nil, err
					}
					return data, options, nil
				}
				if !state.hasFlag(formFlagForceLight) && !state.hasFlag(formFlagProofNeeded) && len(data) > 1 && !sameBERSlice(state.lightOwnedSlice(), data) && rootHasIndefiniteLength(data) {
					state.setFlag(formFlagProofNeeded)
				}
				if err := validateBERElementConfig(data, config, opaqueEncodeConfig{}, options, true); err != nil {
					return nil, nil, err
				}
				if config.generatedMode == generatedModeProof && !sameBERSlice(state.proofOwned(), data) {
					return nil, nil, fmt.Errorf("%w: generated BER input has not been owned", ErrInvalidValue)
				}
				if !state.hasFlag(formFlagProofNeeded) {
					state.setFlag(formFlagLightActive)
					return compactLightDecodeInput(data, options, nil, state)
				}
				return prepareProofBERInput(data, options, config)
			}
		}
	}
	if len(options) != 0 {
		if context, ok := options[0].(*generatedDecodeOption); ok && context != nil {
			if form := context.formState(); form != nil && (form.hasFlag(formFlagCompleted) || (len(data) != 0 && !isSliceInFormRoot(form, data))) {
				return prepareReusedRootBERInput(data, options, context)
			}
		}
	}
	if form := decodeFormState(options); form != nil {
		form.setFlag(formFlagGeneratedPreflight)
		if form.rootLen == 0 && len(data) != 0 {
			form.setRootInput(data)
		}
	}
	for _, option := range options {
		if form, ok := option.(berFormOption); ok && form.state != nil && form.state.hasFlag(formFlagLightActive) {
			if err := validateBERElement(data, options, true); err != nil {
				return nil, nil, err
			}
			return data, options, nil
		}
	}
	for _, option := range options {
		if _, diagnostic := option.(diagnosticChildOption); !diagnostic {
			continue
		}
		expanded := expandGeneratedDecodeOptions(options)
		if len(expanded) != len(options) && len(expanded) != 0 {
			if probe, ok := expanded[0].(preflightProbeOption); ok && probe.state != nil && probe.state.active {
				return data, options, nil
			}
		}
		break
	}
	if len(options) != 0 {
		if probe, ok := options[0].(preflightProbeOption); ok && probe.state != nil && probe.state.active {
			return data, options, nil
		}
		if context, ok := options[0].(*generatedDecodeOption); ok {
			if context == nil {
				return nil, nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
			}
			if context.light {
				if err := validateBERElement(data, options, true); err != nil {
					return nil, nil, err
				}
				return data, options, nil
			}
			if context.source == nil {
				return nil, nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue)
			}
			if context.source.validElement(data) {
				if err := validateBERElement(data, options, true); err != nil {
					return nil, nil, err
				}
				return data, options, nil
			}
			if _, within := berSubsliceOffset(context.source.owned, data); within {
				return nil, nil, fmt.Errorf("%w: generated BER child is not a validated element", ErrInvalidValue)
			}
			if err := validateBERElement(data, options, true); err != nil {
				return nil, nil, err
			}
			form := context.formState()
			var pending *validatedBERSource
			if form != nil && form.proof != nil {
				pending = form.proof.pending
			}
			if pending == nil || !sameBERSlice(pending.owned, data) {
				return nil, nil, fmt.Errorf("%w: reconstructed BER input has not passed preflight", ErrInvalidValue)
			}
			source := pending
			sub := form.proof.pendingSub
			form.proof.pending = nil
			form.proof.pendingSub = nil
			source.prepared = true
			source.reconstructed = true
			if sub != nil && &sub.source == source {
				sub.context = *context
				sub.context.source = source
				sub.option[0] = &sub.context
				return source.owned, sub.option[:], nil
			}
			detached := *context
			detached.source = source
			return source.owned, []DecodeOption{&detached}, nil
		}
	}
	// A root indefinite length is known before the scan starts, so its
	// boundaries can be recorded in that same pass. A nested indefinite
	// length or deep construction is discovered during the pass and gets a
	// second proof pass only when needed.
	for _, option := range options {
		if form, ok := option.(berFormOption); ok && form.state != nil && !form.state.hasFlag(formFlagLightActive) && len(data) > 1 && !hasGeneratedMode(options, generatedModeLight) {
			if rootHasIndefiniteLength(data) {
				form.state.setFlag(formFlagProofNeeded)
			}
			break
		}
	}
	if err := validateBERElement(data, options, true); err != nil {
		return nil, nil, err
	}
	for _, option := range options {
		if form, ok := option.(berFormOption); ok && form.state != nil && form.state.hasFlag(formFlagLightActive) {
			return data, options, nil
		}
	}
	config, err := decodeOptions(options)
	if err != nil {
		return nil, nil, err
	}
	if config.generatedMode == generatedModeProof && (config.form == nil || !sameBERSlice(config.form.proofOwned(), data)) {
		return nil, nil, fmt.Errorf("%w: generated BER input has not been owned", ErrInvalidValue)
	}
	if config.form != nil && !config.form.hasFlag(formFlagProofNeeded) {
		config.form.setFlag(formFlagLightActive)
		return compactLightDecodeInput(data, options, &config, config.form)
	}
	return prepareProofBERInput(data, options, config)
}

// prepareReusedRootBERInput starts an independent root decode when a caller
// reuses a completed tracker (or passes an unrelated byte slice through a
// child option wrapper), preserving external config and path prefix without
// mutating the earlier operation's form or replay state.
func prepareReusedRootBERInput(data []byte, options []DecodeOption, opt *generatedDecodeOption) ([]byte, []DecodeOption, error) {
	config, err := decodeOptions(options)
	if err != nil {
		return nil, nil, err
	}
	fresh := new(trackedFormStorage)
	state := &fresh.state
	var forced uint16
	if prev := opt.formState(); prev != nil {
		forced = prev.flags & formFlagsForcedModeMask
	}
	state.flags = forced | formFlagGeneratedPreflight
	config.form = state
	if len(data) <= config.limits.MaxWork {
		// Always own an independent working copy before registering light or
		// proof ownership, even if an earlier OwnGeneratedBERInput skipped
		// cloning or was bypassed.
		data = bytes.Clone(data)
	}
	if config.generatedMode == generatedModeProof || config.generatedMode != generatedModeLight && rootHasIndefiniteLength(data) {
		state.setFlag(formFlagProofNeeded)
		if len(data) <= config.limits.MaxWork {
			state.setProofOwned(data)
		} else {
			state.setRootInput(data)
		}
	} else if len(data) <= config.limits.MaxWork {
		state.setLightOwned(data, true)
	} else {
		state.setRootInput(data)
	}
	prefix := qualifyConstraintPath(options, "")
	var pathOpts []DecodeOption
	if prefix != "" {
		parts := strings.Split(prefix, ".")
		pathOpts = make([]DecodeOption, len(parts))
		for i, part := range parts {
			pathOpts[i] = constraintPathOption(part)
		}
	}
	if err := validateBERElementConfig(data, config, opaqueEncodeConfig{}, pathOpts, true); err != nil {
		return nil, nil, err
	}
	if !state.hasFlag(formFlagProofNeeded) {
		state.setFlag(formFlagLightActive)
		return compactLightDecodeInput(data, pathOpts, &config, state)
	}
	return prepareProofBERInput(data, pathOpts, config)
}

func prepareProofBERInput(data []byte, options []DecodeOption, config decodeConfig) ([]byte, []DecodeOption, error) {
	if config.form != nil && config.form.proofValidated() == nil {
		if !sameBERSlice(config.form.lightOwnedSlice(), data) {
			oldData := data
			data = bytes.Clone(data)
			recordWireClone(config.form, data, oldData)
		}
		config.form.setProofOwned(data)
		// The first scan already published tolerant findings. A second scan
		// records boundaries for the proof without publishing them again or
		// spending the first scan's diagnostic budget a second time.
		proofConfig := config
		proofConfig.violations = new(ViolationLog)
		proofConfig.reportScope = new(reportScope)
		proofOption := decodeOptionFunc(func(resolved *decodeConfig) error {
			*resolved = proofConfig
			return nil
		})
		if err := validateBERElement(data, []DecodeOption{proofOption}, true); err != nil {
			return nil, nil, err
		}
	}
	validated := config.form.proofValidated()
	if config.form == nil || validated == nil || (!validated.prepared && !sameBERSlice(validated.owned, data)) {
		return nil, nil, fmt.Errorf("%w: generated BER input has not passed preflight", ErrInvalidValue)
	}
	source := validated
	if !source.prepared {
		if sameBERSlice(config.form.proofOwned(), data) {
			source.owned = data
		} else {
			oldData := data
			source.owned = append([]byte(nil), data...)
			recordWireClone(config.form, source.owned, oldData)
		}
		source.prepared = true
		config.form.clearProofOwned()
	}
	proof := config.form.ensureProof()
	proof.rootConfig = config
	context := &proof.rootContext
	context.source = source
	context.config = &proof.rootConfig
	context.form = config.form
	context.parent = nil
	if config.hasPath {
		context.component = qualifyConstraintPath(options, "")
	} else if context.component != "" {
		context.component = ""
	}
	context.element = 0
	context.light = false
	context.isElement = false
	context.hasPath = config.hasPath
	context.collectionSizeChecked = config.collectionSizeChecked
	context.validated = true
	context.isChild = false
	context.isSizeOnly = false
	proof.contextOption[0] = context
	return source.owned, proof.contextOption[:], nil
}

// compactLightDecodeInput retains resolved options and linked paths without
// issuing a validated-span proof. Every child still runs the ordinary X.690
// (02/2021) §§8.1.3, 8.7 structural checks.
func compactLightDecodeInput(data []byte, options []DecodeOption, config *decodeConfig, state *berFormState) ([]byte, []DecodeOption, error) {
	if state.lightOwnedSlice() == nil {
		owned := bytes.Clone(data)
		state.setLightOwned(owned, false)
		recordWireClone(state, owned, data)
	}
	if config == nil && len(options) == 1 {
		if formOpt, ok := options[0].(berFormOption); ok && formOpt.state == state {
			return data, options, nil
		}
	}
	root := new(rootDecodeContextStorage)
	if config != nil {
		root.config = *config
	} else {
		root.config = defaultDecodeConfig
		root.config.form = state
	}
	context := &root.context
	*context = generatedDecodeOption{
		config:                &root.config,
		form:                  state,
		light:                 true,
		hasPath:               root.config.hasPath,
		collectionSizeChecked: root.config.collectionSizeChecked,
		validated:             true,
	}
	if root.config.hasPath {
		context.component = qualifyConstraintPath(options, "")
	}
	root.options[0] = context
	return data, root.options[:], nil
}

func rootHasIndefiniteLength(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	lengthOffset := 1
	if data[0]&0x1f == 0x1f {
		_, tagLength, err := DecodeTag(data)
		if err != nil {
			return false
		}
		lengthOffset = tagLength
	}
	return lengthOffset < len(data) && data[lengthOffset] == 0x80
}

func hasGeneratedMode(options []DecodeOption, mode generatedDecodeMode) bool {
	for _, option := range options {
		if selected, ok := option.(generatedModeOption); ok && selected.mode == mode {
			return true
		}
		if form, ok := option.(berFormOption); ok && form.state != nil && form.state.forcedGeneratedMode() == mode {
			return true
		}
	}
	return false
}

func (source *validatedBERSource) validElement(data []byte) bool {
	if source == nil {
		return false
	}
	offset, ok := berSubsliceOffset(source.owned, data)
	end, exists := source.spanEnd(offset)
	return ok && exists && end == offset+len(data)
}

func (source *validatedBERSource) matchesValidated(data []byte) bool {
	if source == nil {
		return false
	}
	offset, ok := berSubsliceOffset(source.owned, data)
	if !ok || offset > len(source.validated) {
		return false
	}
	if len(data) > len(source.validated)-offset {
		return false
	}
	return bytes.Equal(data, source.validated[offset:offset+len(data)])
}

func (source *validatedBERSource) spanEnd(offset int) (int, bool) {
	if source.hasTinySpans {
		n := len(source.validated)
		if offset < 0 || offset >= n {
			return 0, false
		}
		end := source.validated[n : n*2][offset]
		return int(end), end != 0
	}
	if source.shortSpansPtr != nil {
		n := len(source.validated)
		if offset < 0 || offset >= n {
			return 0, false
		}
		end := unsafe.Slice(source.shortSpansPtr, n)[offset]
		return int(end), end != 0
	}
	end, exists := source.spans[offset]
	return end, exists
}

// decodeValidatedTLV checks the current bytes against the private preflight
// copy before using a recorded boundary. It scans changed bytes, then parses
// the current prefix. X.690 (02/2021) §8.1.3.6 includes EOC in an indefinite
// TLV, while its contents exclude those two octets.
func decodeValidatedTLV(data []byte, context *generatedDecodeOption, limits DecodeLimits, form *berFormState) (tag.Tag, int, []byte, error, bool) {
	if context.light {
		return tag.Tag{}, 0, nil, nil, false
	}
	if context.source == nil {
		return tag.Tag{}, 0, nil, fmt.Errorf("%w: invalid generated BER decode context", ErrInvalidValue), true
	}
	offset, within := berSubsliceOffset(context.source.owned, data)
	if !within {
		return tag.Tag{}, 0, nil, nil, false
	}
	end, exists := context.source.spanEnd(offset)
	if !exists {
		return tag.Tag{}, 0, nil, fmt.Errorf("%w: BER prefix is not a validated element", ErrInvalidValue), true
	}
	elementLen := end - offset
	if elementLen < 0 || elementLen > len(data) {
		return tag.Tag{}, 0, nil, ErrInvalidLength, true
	}
	if offset > len(context.source.validated) || elementLen > len(context.source.validated)-offset || !bytes.Equal(data[:elementLen], context.source.validated[offset:offset+elementLen]) {
		if err := validateBERElement(data[:elementLen], []DecodeOption{context}, true); err != nil {
			return tag.Tag{}, 0, nil, err, true
		}
	}
	if elementLen >= 2 && elementLen <= limits.MaxWork && data[0]&0x1f != 0x1f && data[1] < 0x80 && int(data[1])+2 == elementLen {
		tagClass := tag.Class(data[0] >> 6)
		constructed := data[0]&0x20 != 0
		tagNum := int(data[0] & 0x1f)
		if !constructed && (tagClass != tag.ClassUniversal || tagNum == tag.TagOctetString || tagNum == tag.TagNull || tagNum == tag.TagInteger || tagNum == tag.TagEnumerated || tagNum == tag.TagObjectID || tagNum == tag.TagRelativeOID) ||
			constructed && (tagClass != tag.ClassUniversal || tagNum == tag.TagSequence || tagNum == tag.TagSet) {
			return tag.Tag{Class: tagClass, Constructed: constructed, Number: tagNum}, elementLen, data[2:elementLen:elementLen], nil, true
		}
	}
	decodedTag, total, contents, err := decodeTLV(data, limits, form)
	if err != nil {
		return tag.Tag{}, 0, nil, err, true
	}
	if total != end-offset {
		return tag.Tag{}, 0, nil, ErrInvalidLength, true
	}
	return decodedTag, total, contents, nil, true
}

func sameBERSlice(first, second []byte) bool {
	return len(first) == len(second) && len(first) != 0 && unsafe.SliceData(first) == unsafe.SliceData(second)
}

func berSubsliceOffset(root, child []byte) (int, bool) {
	if len(root) == 0 || len(child) == 0 {
		return 0, false
	}
	start := uintptr(unsafe.Pointer(unsafe.SliceData(root)))
	position := uintptr(unsafe.Pointer(unsafe.SliceData(child)))
	if position < start {
		return 0, false
	}
	offset := position - start
	if offset > uintptr(len(root)) || uintptr(len(child)) > uintptr(len(root))-offset {
		return 0, false
	}
	return int(offset), true
}

func captureReplayNode(replay *ReplayState, original []byte, isRoot bool) *ReplayNode {
	var node *ReplayNode
	if isRoot && replay.root == nil {
		node = &replay.rootNode
		*node = ReplayNode{state: replay, original: original}
		replay.root = node
	} else {
		node = &ReplayNode{state: replay, original: original}
		if isRoot {
			replay.root = node
		}
	}
	replay.nodeCount++
	return node
}

// CaptureGeneratedBERReplay retains a view of the mode's working copy.
// Reconstructed IMPLICIT tags have no received subrange and get a separate
// copy; their enclosing received element remains replay authority.
func CaptureGeneratedBERReplay(data []byte, options []DecodeOption) *ReplayNode {
	for _, option := range options {
		if child, ok := option.(diagnosticChildOption); ok {
			return CaptureGeneratedBERReplay(data, child.options)
		}
		context, ok := option.(*generatedDecodeOption)
		if !ok || context == nil {
			continue
		}
		if context.light {
			state := context.form
			if state == nil {
				continue
			}
			proof := state.ensureProof()
			if proof.rootSource.replay == nil {
				proof.rootSource.replay = new(ReplayState)
			}
			replay := proof.rootSource.replay
			lightOwned := state.lightOwnedSlice()
			rootInput := state.rootInputSlice()
			if lightOwned == nil {
				lightOwned = bytes.Clone(rootInput)
				state.setLightOwned(lightOwned, false)
			}
			replayBuf := lightOwned
			if state.hasFlag(formFlagAliasedInput) {
				if state.lightReplayOwned() == nil {
					state.setLightReplayOwned(bytes.Clone(lightOwned))
				}
				replayBuf = state.lightReplayOwned()
			}
			original := data
			offset, owned := berSubsliceOffset(lightOwned, data)
			if owned {
				if state.hasFlag(formFlagAliasedInput) {
					original = replayBuf[offset : offset+len(data)]
				}
			} else if offset, received := berSubsliceOffset(rootInput, data); received {
				original = replayBuf[offset : offset+len(data)]
				owned = true
			}
			if !owned {
				original = append([]byte(nil), data...)
			}
			isRoot := owned && sameBERSlice(original, replayBuf)
			node := captureReplayNode(replay, original, isRoot)
			if owned {
				if wireTag, _, err := DecodeTag(data); err == nil {
					node.wireTag, node.wireTagKnown = wireTag, true
				}
			}
			return node
		}
		if context.source == nil {
			continue
		}
		replay := context.source.replay
		if replay == nil {
			form := context.formState()
			if form == nil {
				continue
			}
			proof := form.ensureProof()
			if proof.rootSource.replay == nil {
				proof.rootSource.replay = new(ReplayState)
			}
			replay = proof.rootSource.replay
			context.source.replay = replay
		}
		original := data
		offset, owned := berSubsliceOffset(context.source.owned, data)
		if owned {
			if !context.source.reconstructed {
				if form := context.formState(); form != nil && form.hasFlag(formFlagPooledOwned) {
					proof := form.ensureProof()
					if proof.replayOwned == nil {
						proof.replayOwned = bytes.Clone(context.source.owned)
					}
					original = proof.replayOwned[offset : offset+len(data)]
				}
			}
		} else {
			original = append([]byte(nil), data...)
		}
		isRoot := owned && !context.source.reconstructed && offset == 0 && len(data) == len(context.source.owned)
		node := captureReplayNode(replay, original, isRoot)
		if owned && !context.source.reconstructed {
			if wireTag, _, err := DecodeTag(data); err == nil {
				node.wireTag, node.wireTagKnown = wireTag, true
			}
		}
		return node
	}
	for _, option := range options {
		form, ok := option.(berFormOption)
		if !ok || form.state == nil || !form.state.hasFlag(formFlagLightActive) {
			continue
		}
		state := form.state
		proof := state.ensureProof()
		rootInput := state.rootInputSlice()
		if proof.rootSource.replay == nil {
			proof.rootSource.replay = new(ReplayState)
		}
		replay := proof.rootSource.replay
		lightOwned := state.lightOwnedSlice()
		if lightOwned == nil {
			lightOwned = bytes.Clone(rootInput)
			state.setLightOwned(lightOwned, false)
		}
		replayBuf := lightOwned
		if state.hasFlag(formFlagAliasedInput) {
			if state.lightReplayOwned() == nil {
				state.setLightReplayOwned(bytes.Clone(lightOwned))
			}
			replayBuf = state.lightReplayOwned()
		}
		original := data
		offset, owned := berSubsliceOffset(lightOwned, data)
		if owned {
			if state.hasFlag(formFlagAliasedInput) {
				original = replayBuf[offset : offset+len(data)]
			}
		} else if offset, received := berSubsliceOffset(rootInput, data); received {
			original = replayBuf[offset : offset+len(data)]
			owned = true
		}
		if !owned {
			original = bytes.Clone(data)
		}
		isRoot := owned && sameBERSlice(original, replayBuf)
		node := captureReplayNode(replay, original, isRoot)
		// X.690 (02/2021) §8.14: an IMPLICIT child can have a
		// reconstructed universal tag that was never received on the wire.
		if owned {
			if wireTag, _, err := DecodeTag(data); err == nil {
				node.wireTag, node.wireTagKnown = wireTag, true
			}
		}
		replay.lastCaptured = node
		return node
	}
	return nil
}

func hasRecordedDecodeViolations(scope *reportScope) bool {
	if scope == nil {
		return true
	}
	scope.mu.Lock()
	has := len(scope.ledger.records) != 0
	scope.mu.Unlock()
	return has
}

func findCompleteBERDecodeTarget(options []DecodeOption) (replay *ReplayState, form *berFormState, scope *reportScope, tolerant, light, checkComparator bool, lightRoot *ReplayNode) {
	for _, option := range options {
		if child, ok := option.(diagnosticChildOption); ok {
			if r, f, s, tol, l, chk, lr := findCompleteBERDecodeTarget(child.options); r != nil {
				return r, f, s, tol, l, chk, lr
			}
		}
		context, ok := option.(*generatedDecodeOption)
		if ok && context != nil && !context.isChild {
			if context.light {
				state := context.form
				if state == nil {
					continue
				}
				form = state
				if context.config != nil {
					scope = context.config.reportScope
					tolerant = context.config.tolerant
					checkComparator = context.config.checkReplayComparator
				}
				lr := state.lightReplayState()
				if lr == nil || lr.root == nil {
					continue
				}
				replay = lr
				light = true
				lightRoot = lr.root
			} else if context.source != nil {
				form = context.formState()
				replay = context.source.replay
				if replay == nil && form != nil && form.proof != nil {
					replay = form.proof.rootSource.replay
				}
				if context.config != nil {
					scope = context.config.reportScope
					tolerant = context.config.tolerant
					checkComparator = context.config.checkReplayComparator
				}
			}
		}
		if formOpt, ok := option.(berFormOption); ok && formOpt.state != nil {
			state := formOpt.state
			form = state
			if lr := state.lightReplayState(); lr != nil {
				if lr.root != nil {
					replay = lr
					light = true
					lightRoot = lr.root
				} else if last := state.lastCapturedNode(); last != nil {
					replayBuf := state.lightOwnedSlice()
					if ro := state.lightReplayOwned(); ro != nil {
						replayBuf = ro
					}
					if sameBERSlice(last.original, replayBuf) {
						replay = lr
						light = true
						lightRoot = last
						replay.root = lightRoot
					}
				}
			}
		}
	}
	return replay, form, scope, tolerant, light, checkComparator, lightRoot
}

func resolveCompleteBERDecode(options []DecodeOption) (replay *ReplayState, form *berFormState, scope *reportScope, tolerant, light, checkComparator bool, lightRoot *ReplayNode, err error) {
	replay, form, scope, tolerant, light, checkComparator, lightRoot = findCompleteBERDecodeTarget(options)
	if replay == nil {
		return nil, form, scope, tolerant, light, checkComparator, nil, nil
	}
	isSimpleSingleton := false
	if len(options) == 1 {
		switch opt := options[0].(type) {
		case *generatedDecodeOption:
			if opt != nil {
				isSimpleSingleton = true
			}
		case berFormOption:
			isSimpleSingleton = true
		}
	}
	if !isSimpleSingleton {
		config, err := decodeOptions(options)
		if err != nil {
			return nil, nil, nil, false, false, false, nil, err
		}
		scope = config.reportScope
		tolerant = config.tolerant
		checkComparator = config.checkReplayComparator
	}
	return replay, form, scope, tolerant, light, checkComparator, lightRoot, nil
}

// CompleteGeneratedBERDecode retains a detached typed baseline in both modes.
// An optional generated comparator avoids reflection during replay comparisons
// and defers canonical stream encoding until an unknown verdict requires it.
func CompleteGeneratedBERDecode[T any](options []DecodeOption, value *T, encode func(*T, ...EncodeOption) ([]byte, error), comparators ...BERReplayComparator[T]) error {
	if len(comparators) > 1 || (len(comparators) == 1 && comparators[0] == nil) {
		return fmt.Errorf("%w: invalid BER replay comparator", ErrInvalidValue)
	}
	replay, form, scope, tolerant, light, checkComparator, lightRoot, err := resolveCompleteBERDecode(options)
	if err != nil {
		return err
	}
	if form != nil {
		defer form.setFlag(formFlagCompleted)
	}
	if err := finishDeferredAlphabetStrings(options, form); err != nil {
		return err
	}
	if replay == nil {
		return nil
	}
	replay.decodeTolerant = tolerant && hasRecordedDecodeViolations(scope)
	var comparator BERReplayComparator[T]
	if len(comparators) == 1 {
		comparator = comparators[0]
		if checkComparator {
			original := comparator
			comparator = func(a, b *T, nodes *BERReplayComparisons) BERReplayVerdict {
				if err := CheckBERReplayComparatorForTesting(a, b, original); err != nil {
					panic(err)
				}
				return original(a, b, nodes)
			}
		}
	}
	if light && comparator == nil {
		// Decoded byte fields can borrow from the working input that also
		// backs received replay octets. Detach the returned value before a
		// caller can edit a field in place and corrupt those octets.
		holder := &typedReplayBaseline[T]{value: *value}
		if err := cloneBERFieldsInPlace(value); err != nil {
			*value = holder.value
			return err
		}
		collector := newReplayCollector(len(lightRoot.original))
		baseline, err := encode(value, replayModeOption{state: replay, baseline: true, collector: collector})
		if err != nil {
			replay.disabled.Store(true)
			return nil
		}
		if collector.finish(baseline) != nil {
			// Replay bookkeeping is optional. A valid decode still returns its
			// value if the encoder cannot identify a received child position.
			replay.disabled.Store(true)
			return nil
		}
		replay.baselineBytes = baseline
		replay.baselineNodes = collector.nodes
		replay.eagerBaseline = true
		replay.typed = holder
		return nil
	}
	// The typed decoder may have borrowed primitive contents from the
	// input. Keep its tree as the immutable baseline and give the caller an
	// independent tree before either can be mutated.
	holder := &typedReplayBaseline[T]{value: *value, encode: encode, comparator: comparator}
	if err := cloneBERFieldsInPlace(value); err != nil {
		*value = holder.value
		return err
	}
	if comparator != nil && checkComparator {
		comparator(value, &holder.value, nil)
	}
	replay.typed = holder
	return nil
}
