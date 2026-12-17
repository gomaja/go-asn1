// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/options.go; SHA-256 b573451ba36321c1963ba92e86393f4fa57eae7a8192a3550db34e3c5bdb1234.
package ber

import (
	"fmt"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// DecodeLimits bound BER work on untrusted input. Zero fields retain the
// defaults. X.690 (02/2021) places no depth or size ceiling on BER; callers
// can raise these operational limits for a trusted protocol profile.
type DecodeLimits struct {
	MaxDepth    int // constructed nesting levels
	MaxElements int // TLVs examined while scanning a constructed value
	MaxWork     int // aggregate encoded bytes visited by constructed decoders
	// MaxRealDecimalDigits bounds the total received mantissa and exponent
	// digits in each decimal REAL, including leading zeros. Zero is unlimited.
	// This is an operational limit, not an X.690 (02/2021) §8.5.8 restriction.
	MaxRealDecimalDigits int
}

// DefaultDecodeLimits returns the limits used when no option is supplied.
// They exceed the largest committed release vector (529 bytes) by a wide
// margin while bounding both nesting and aggregate parsing work.
func DefaultDecodeLimits() DecodeLimits {
	return DecodeLimits{MaxDepth: 128, MaxElements: 100000, MaxWork: 16 << 20}
}

// DiagnosticLimits bounds tolerance records produced by one decode operation.
// Zero fields retain the defaults. These are operational limits, not additional
// wire restrictions in X.690 (02/2021) §8.23.10.
type DiagnosticLimits struct {
	MaxRecords       int
	MaxObservedBytes int // total bytes retained in ObservedValue strings
}

// DefaultDiagnosticLimits permits 1024 reports and 64 KiB of observed values
// per decode. Each observed value is also capped by MaxObservedValueBytes.
func DefaultDiagnosticLimits() DiagnosticLimits {
	return DiagnosticLimits{MaxRecords: 1024, MaxObservedBytes: 64 << 10}
}

const (
	diagExplicitRecords uint8 = 1 << iota
	diagExplicitObservedBytes
)

// WithDiagnosticLimits overrides nonzero diagnostic limits. A generated decode
// shares the budget across preflight, typed checks and nested calls. Exhaustion
// returns ErrResourceLimit; diagnostics are never silently dropped.
func WithDiagnosticLimits(limits DiagnosticLimits) DecodeOption {
	return decodeOptionFunc(func(config *decodeConfig) error {
		if limits.MaxRecords != 0 {
			config.diagnostics.MaxRecords = limits.MaxRecords
			config.diagnosticsExplicit |= diagExplicitRecords
		}
		if limits.MaxObservedBytes != 0 {
			config.diagnostics.MaxObservedBytes = limits.MaxObservedBytes
			config.diagnosticsExplicit |= diagExplicitObservedBytes
		}
		return nil
	})
}

// DecodeOption configures a BER decode entry point.
type DecodeOption interface{ applyDecode(*decodeConfig) error }

type decodeOptionFunc func(*decodeConfig) error

func (option decodeOptionFunc) applyDecode(config *decodeConfig) error { return option(config) }

type opaqueEncodeConfig struct {
	options []EncodeOption
	path    string
	index   int
	active  bool
}

const (
	limitExplicitDepth uint8 = 1 << iota
	limitExplicitElements
	limitExplicitWork
	limitExplicitRealDigits
)

type decodeConfig struct {
	limits                DecodeLimits
	diagnostics           DiagnosticLimits
	violations            *ViolationLog
	reportScope           *reportScope
	reportJournal         *stageJournal
	form                  *berFormState
	limitsExplicit        uint8
	diagnosticsExplicit   uint8
	tolerant              bool
	hasPath               bool
	collectionSizeChecked bool
	generatedMode         generatedDecodeMode
	checkReplayComparator bool
}

type generatedDecodeMode uint8

const (
	generatedModeAdaptive generatedDecodeMode = iota
	generatedModeLight
	generatedModeProof
)

type generatedModeOption struct{ mode generatedDecodeMode }

func (option generatedModeOption) applyDecode(config *decodeConfig) error {
	config.generatedMode = option.mode
	return nil
}

// ForceGeneratedBERLightForTesting exercises the ordinary nested-validation
// path in differential tests. It must not be used by production callers.
func ForceGeneratedBERLightForTesting() DecodeOption { return generatedModeOption{generatedModeLight} }

// ForceGeneratedBERProofForTesting exercises the validated-span path in
// differential tests. It must not be used by production callers.
func ForceGeneratedBERProofForTesting() DecodeOption { return generatedModeOption{generatedModeProof} }

// WithDecodeLimits overrides the nonzero limit fields. Supply the same option
// to a generated UnmarshalBER entry point to admit a larger BER profile.
func WithDecodeLimits(limits DecodeLimits) DecodeOption {
	return decodeOptionFunc(func(config *decodeConfig) error {
		dst := &config.limits
		if limits.MaxDepth != 0 {
			dst.MaxDepth = limits.MaxDepth
			config.limitsExplicit |= limitExplicitDepth
		}
		if limits.MaxElements != 0 {
			dst.MaxElements = limits.MaxElements
			config.limitsExplicit |= limitExplicitElements
		}
		if limits.MaxWork != 0 {
			dst.MaxWork = limits.MaxWork
			config.limitsExplicit |= limitExplicitWork
		}
		if limits.MaxRealDecimalDigits != 0 {
			dst.MaxRealDecimalDigits = limits.MaxRealDecimalDigits
			config.limitsExplicit |= limitExplicitRealDigits
		}
		return nil
	})
}

var defaultDecodeConfig = decodeConfig{limits: DefaultDecodeLimits(), diagnostics: DefaultDiagnosticLimits()}

func decodeOptions(options []DecodeOption) (decodeConfig, error) {
	return resolveDecodeOptions(options, decodeOptionsSlow)
}

// Keep dispatch small so generated children can read their validated policy
// directly when option resolution is inlined.
func resolveDecodeOptions(options []DecodeOption, fallback func([]DecodeOption) (decodeConfig, error)) (decodeConfig, error) {
	if len(options) == 0 {
		return defaultDecodeConfig, nil
	}
	if len(options) == 1 {
		if context, _ := options[0].(*generatedDecodeOption); context != nil && context.validated {
			return context.resolvedConfig(), nil
		}
		if form, ok := options[0].(berFormOption); ok {
			cfg := defaultDecodeConfig
			cfg.form = form.state
			if form.state != nil && form.state.flags&formFlagsForcedModeMask != 0 {
				cfg.generatedMode = form.state.forcedGeneratedMode()
			}
			return cfg, nil
		}
	}
	return fallback(options)
}

func decodeOptionsSlow(options []DecodeOption) (decodeConfig, error) {
	// Keep the default path separate from the config passed through option
	// interfaces, whose implementations may retain its address.
	if len(options) == 0 {
		return defaultDecodeConfig, nil
	}
	if len(options) == 1 {
		if context, ok := options[0].(*generatedDecodeOption); ok {
			if err := context.validate(); err != nil {
				return decodeConfig{}, err
			}
			return validateDecodeConfig(context.resolvedConfig())
		}
	}
	config := defaultDecodeConfig
	for _, option := range options {
		switch value := option.(type) {
		case constraintPathOption:
			if !validConstraintPathComponent(string(value)) {
				return config, fmt.Errorf("%w: invalid BER constraint path component", ErrInvalidValue)
			}
			config.collectionSizeChecked = false
			config.hasPath = true
		case berFormOption:
			config.form = value.state
			if mode := value.state.forcedGeneratedMode(); mode != generatedModeAdaptive {
				config.generatedMode = mode
			}
		case parentCollectionSizeOption:
			config.collectionSizeChecked = true
		default:
			return decodeOptionsWithCustom(options)
		}
	}
	return validateDecodeConfig(config)
}

func decodeOptionsWithCustom(options []DecodeOption) (decodeConfig, error) {
	config := decodeConfig{limits: DefaultDecodeLimits(), diagnostics: DefaultDiagnosticLimits()}
	for _, option := range options {
		if option == nil {
			return config, fmt.Errorf("%w: nil BER decode option", ErrInvalidValue)
		}
		if err := option.applyDecode(&config); err != nil {
			return config, err
		}
	}
	return validateDecodeConfig(config)
}

func validateDecodeConfig(config decodeConfig) (decodeConfig, error) {
	if config.limits.MaxDepth <= 0 || config.limits.MaxElements <= 0 || config.limits.MaxWork <= 0 {
		return config, fmt.Errorf("%w: BER decode limits must be positive", ErrInvalidValue)
	}
	if config.limits.MaxRealDecimalDigits < 0 {
		return config, fmt.Errorf("%w: REAL decimal digit limit must be nonnegative", ErrInvalidValue)
	}
	if config.diagnostics.MaxRecords <= 0 || config.diagnostics.MaxObservedBytes <= 0 {
		return config, fmt.Errorf("%w: BER diagnostic limits must be positive", ErrInvalidValue)
	}
	return config, nil
}

// ValidateDecodeOptions rejects malformed options before reading any BER data.
// It uses the runtime's authoritative option validation without reading input
// or publishing constraint reports.
func ValidateDecodeOptions(options ...DecodeOption) error {
	if len(options) == 0 {
		return nil
	}
	if len(options) == 1 {
		if context, ok := options[0].(*generatedDecodeOption); ok && context != nil && context.validated {
			return nil
		}
		if _, ok := options[0].(berFormOption); ok {
			return nil
		}
	}
	_, err := decodeOptionsSlow(options)
	return err
}

func decodeLimits(options []DecodeOption) (DecodeLimits, error) {
	config, err := decodeOptions(options)
	return config.limits, err
}

// encodingStructureOption permits validation of a caller-supplied value
// without applying the untrusted-input decode budget to encoding.
func encodingStructureOption(data []byte) DecodeOption {
	bound := max(1, len(data))
	return WithDecodeLimits(DecodeLimits{MaxDepth: bound, MaxElements: bound, MaxWork: bound, MaxRealDecimalDigits: bound})
}

// DecodeEncodedTLV reads one TLV of a value being encoded, such as a retained
// unknown extension or a nested encoding the encoder re-wraps. Its limits
// scale with data instead of the untrusted-input defaults, so a value that a
// caller decoded under raised limits can be encoded again; X.690 (02/2021)
// §§8.1.3 and 8.7 place no ceiling on BER nesting.
func DecodeEncodedTLV(data []byte) (tag.Tag, int, []byte, error) {
	bound := max(1, len(data))
	return decodeTLV(data, DecodeLimits{MaxDepth: bound, MaxElements: bound, MaxWork: bound}, nil)
}
