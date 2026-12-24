// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/ber/external.go; SHA-256 197d556d274001ebf8f4e71a8364db420fdee8907c7432656ab533ed7d228709.
package ber

import (
	"bytes"
	"fmt"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/tag"
	"math"
)

type externalDecodeMode uint8

const (
	externalStandalone externalDecodeMode = iota
	externalPrepared
	externalView
)

// DecodeExternal decodes X.690 (02/2021) §8.18.1's UNIVERSAL 8 sequence.
func DecodeExternal(data []byte, options ...DecodeOption) (runtime.External, int, error) {
	return decodeExternal(data, options, externalStandalone)
}

func decodeExternal(data []byte, options []DecodeOption, mode externalDecodeMode) (runtime.External, int, error) {
	t, total, value, err := DecodeTLV(data, options...)
	if err != nil {
		return runtime.External{}, 0, err
	}
	if t.Class != tag.ClassUniversal || t.Number != tag.TagExternal {
		return runtime.External{}, 0, fmt.Errorf("%w: expected constructed EXTERNAL, got %s", unexpectedElementError(data[:total], options), t)
	}
	if !t.Constructed {
		return runtime.External{}, 0, fmt.Errorf("%w: expected constructed EXTERNAL, got %s", ErrInvalidTag, t)
	}
	result, err := decodeExternalValue(value, data[:total], options, mode)
	if err != nil {
		return runtime.External{}, 0, err
	}
	if mode != externalView && ReplayCaptureEnabled(options) {
		result.RememberBER(data[:total])
	}
	return result, total, nil
}

// DecodeExternalValue decodes the contents of an implicitly tagged EXTERNAL.
func DecodeExternalValue(value []byte, options ...DecodeOption) (runtime.External, error) {
	return decodeExternalValue(value, nil, options, externalStandalone)
}

func decodeExternalValue(value, element []byte, options []DecodeOption, mode externalDecodeMode) (runtime.External, error) {
	if err := ValidateDecodeOptions(options...); err != nil {
		return runtime.External{}, err
	}
	var result runtime.External
	offset := 0
	if offset < len(value) {
		t, _, _, err := DecodeTLV(value[offset:], options...)
		if err != nil {
			return result, err
		}
		if t.Class == tag.ClassUniversal && t.Number == tag.TagObjectID {
			oid, n, err := DecodeObjectIdentifier(value[offset:], options...)
			if err != nil {
				return result, err
			}
			result.DirectReference = oid
			if n <= 0 || n > len(value)-offset {
				return result, ErrInvalidLength
			}
			offset += n
		}
	}
	if offset < len(value) {
		t, _, _, err := DecodeTLV(value[offset:], options...)
		if err != nil {
			return result, err
		}
		if t.Class == tag.ClassUniversal && t.Number == tag.TagInteger {
			integer, n, err := DecodeBigInt(value[offset:], options...)
			if err != nil {
				return result, err
			}
			result.IndirectReference = integer
			if n <= 0 || n > len(value)-offset {
				return result, ErrInvalidLength
			}
			offset += n
		}
	}
	if offset < len(value) {
		t, _, _, err := DecodeTLV(value[offset:], options...)
		if err != nil {
			return result, err
		}
		if t.Class == tag.ClassUniversal && t.Number == tag.TagObjectDesc {
			descriptor, n, err := DecodeString(value[offset:], tag.TagObjectDesc, options...)
			if err != nil {
				return result, err
			}
			result.DataValueDescriptor = &descriptor
			if n <= 0 || n > len(value)-offset {
				return result, ErrInvalidLength
			}
			offset += n
		}
	}
	// X.690 (02/2021) §8.18.4 Table 2 and X.680 (02/2021) §37.5:
	// every permitted EXTERNAL identification has a direct or indirect reference.
	if result.DirectReference.IsZero() && result.IndirectReference == nil {
		return result, fmt.Errorf("%w: EXTERNAL identification requires a direct or indirect reference", ErrInvalidValue)
	}
	if offset >= len(value) {
		return result, fmt.Errorf("%w: EXTERNAL encoding choice is absent", ErrUnexpectedElement)
	}
	t, n, choice, err := DecodeTLV(value[offset:], options...)
	if err != nil {
		return result, err
	}
	if n <= 0 || n > len(value)-offset {
		return result, ErrInvalidLength
	}
	if offset+n != len(value) {
		// X.690 (02/2021) §§8.1.2, 8.18.1: only a complete extra
		// component is an abstract-syntax mismatch. Parse any tail before
		// classifying it so a malformed identifier or length keeps its BER
		// diagnostic.
		if err := validateExtraElements(value[offset:], options); err != nil {
			return result, err
		}
		return result, ErrUnexpectedElement
	}
	if t.Class != tag.ClassContextSpecific {
		return result, fmt.Errorf("%w: EXTERNAL encoding choice has tag %s", unexpectedElementError(value[offset:], options), t)
	}
	// Q.773 §4.1.1 was already checked by generated preflight. A direct
	// EXTERNAL call supplies the same TLV position before its typed form check.
	if mode == externalStandalone && t.Constructed && (t.Number == 1 || t.Number == 2) {
		if err := checkExternalStringForm(value, element, offset, &result, t.Number, options); err != nil {
			return result, err
		}
	}
	switch t.Number {
	case 0:
		if !t.Constructed {
			return result, fmt.Errorf("%w: single-ASN1-type must be explicit", ErrInvalidTag)
		}
		// X.690 (02/2021) §§8.14.3, 8.18.1: a complete empty
		// wrapper lacks its mandatory value; it is not truncated octets.
		if len(choice) == 0 {
			return result, ErrUnexpectedElement
		}
		innerTag, innerLen, _, err := DecodeTLV(choice, options...)
		if err != nil {
			return result, err
		}
		if innerLen != len(choice) {
			// X.690 (02/2021) §§8.1.2–8.1.3: malformed tail octets
			// retain their encoding error before an extra value is classified.
			if err := validateExtraElements(choice, options); err != nil {
				return result, err
			}
			return result, ErrUnexpectedElement
		}
		if mode == externalStandalone {
			// X.690 (02/2021) §§8.9.2, 8.18.1, 8.18.9 require complete
			// encodings throughout the open value. The validator reuses an
			// unchanged generated context's validated-element proof. Scan the
			// enclosing element when available so tolerant UTF-8 reports
			// (§8.23.10), as well as errors, have whole-element coordinates.
			scan := choice
			if element != nil {
				scan = element
			}
			config, err := decodeOptions(options)
			if err != nil {
				return result, err
			}
			// Q.773 (06/1997) §4.1.1 governs its own abstract syntaxes.
			// This scan checks X.690 (02/2021) §8.18.9 only; the generated
			// root and typed dialogue decoder retain protocol ownership.
			// Keep options intact for validated-element proofs and locations.
			config.profile, config.profileEncode, config.profileNested = false, false, false
			config.profileType, config.profileSource = "", ""

			if err := validateExternalStringRecords(scan, value, &result, element == nil, options, config); err != nil {
				if element != nil {
					return result, err
				}
				err = externalStructureError(err, value, choice, []int{externalChoiceIndex(&result), 0}, options)
				return result, err
			}
		}

		result.Encoding = runtime.ExternalSingleASN1Type
		// X.690 (02/2021) §§8.1.2.1, 8.1.2.5, 8.18.6: identify the inner value.
		if mode != externalView {
			choice = bytes.Clone(choice)
		}
		result.SingleASN1Type = runtime.RawValue{Class: int(innerTag.Class), Tag: innerTag.Number, Constructed: innerTag.Constructed, Bytes: choice}
	case 1:
		octets, err := decodeImplicitOctetStringValue(t.Constructed, choice, options, true)
		if err != nil {
			return result, err
		}
		result.Encoding = runtime.ExternalOctetAligned
		if mode != externalView && !t.Constructed {
			octets = bytes.Clone(octets)
		}
		result.OctetAligned = octets
	case 2:
		bits, unused, err := decodeImplicitBitStringValue(t.Constructed, choice, options, true)
		if err != nil {
			return result, err
		}
		result.Encoding = runtime.ExternalArbitrary
		bitLength, err := externalBitLength(len(bits), unused)
		if err != nil {
			return result, err
		}
		if mode != externalView && !t.Constructed {
			bits = bytes.Clone(bits)
		}
		result.Arbitrary = runtime.BitString{Bytes: bits, BitLength: bitLength}
	default:
		return result, fmt.Errorf("%w: EXTERNAL encoding choice %d", unexpectedElementError(value[offset:], options), t.Number)
	}
	return result, nil
}

// Only a generated call's private context or ownership state can use
// PrepareGeneratedBERInput's proof. Caller-made options get one full scan.
func prepareGeneratedExternalInput(data []byte, options []DecodeOption) ([]byte, []DecodeOption, error) {
	for _, option := range options {
		if context, ok := option.(*generatedDecodeOption); ok && context != nil {
			return PrepareGeneratedBERInput(data, options)
		}
		if form, ok := option.(berFormOption); ok && form.state != nil && form.state.generated {
			return PrepareGeneratedBERInput(data, options)
		}
	}
	if err := ValidateBERElement(data, options...); err != nil {
		return nil, nil, err
	}
	return data, options, nil
}

// DecodeGeneratedExternal is for generated code only. It prepares and validates
// a complete element, then decodes its EXTERNAL before returning. Tagging is
// "", "EXPLICIT", or "IMPLICIT". The prepared input and options are returned
// for the generated decoder's remaining tag checks, locations and replay.
//
// X.690 (02/2021) §§8.1, 8.18 and 8.23.10: PrepareGeneratedBERInput traverses
// every constructed child, including a single-ASN1-type open value, in light
// and adaptive modes; proof mode checks its immutable copy and boundaries.
// The skip is a private argument used only below, immediately after that
// validation in this same call. No option, received address, detached context
// or caller-made marker can claim it. Callers must not mutate input during
// decoding, as required by PrepareGeneratedBERInput.
func DecodeGeneratedExternal(data []byte, options []DecodeOption, tagging string) (runtime.External, []byte, []DecodeOption, error) {
	return decodeGeneratedExternal(data, options, tagging, externalPrepared)
}

// DecodeGeneratedExternalView is for generated dialogue decoders. It performs
// the same validation as DecodeGeneratedExternal and omits the replay snapshot.
// Treat the returned payload as read-only. It borrows the prepared input
// unless constructed segments or unused bits require reassembly or normalization.
func DecodeGeneratedExternalView(data []byte, options []DecodeOption, tagging string) (runtime.External, []byte, []DecodeOption, error) {
	return decodeGeneratedExternal(data, options, tagging, externalView)
}

func decodeGeneratedExternal(data []byte, options []DecodeOption, tagging string, mode externalDecodeMode) (runtime.External, []byte, []DecodeOption, error) {
	if tagging != "" && tagging != "EXPLICIT" && tagging != "IMPLICIT" {
		return runtime.External{}, nil, nil, fmt.Errorf("%w: invalid generated EXTERNAL tagging", ErrInvalidValue)
	}
	prepared, context, err := prepareGeneratedExternalInput(data, options)
	if err != nil {
		return runtime.External{}, nil, nil, err
	}
	input := prepared
	if tagging != "" {
		t, n, value, err := DecodeTLV(input, context...)
		if err != nil {
			return runtime.External{}, prepared, context, err
		}
		if n != len(input) {
			return runtime.External{}, prepared, context, ErrExtraData
		}
		if !t.Constructed {
			return runtime.External{}, prepared, context, ErrInvalidTag
		}
		if tagging == "IMPLICIT" {
			result, err := decodeExternalValue(value, input, context, mode)
			return result, prepared, context, err
		}
		input = value
		// X.690 (02/2021) §§8.14.3, 8.18.1:
		// the complete explicit wrapper still requires its one child.
		if len(input) == 0 {
			return runtime.External{}, prepared, context, ErrUnexpectedElement
		}
	}
	result, n, err := decodeExternal(input, context, mode)
	if err == nil && n != len(input) {
		err = ErrUnexpectedElement
	}
	return result, prepared, context, err
}

// DecodeGeneratedExternalSequence is for generated code only. It prepares a
// complete SEQUENCE containing untagged EXTERNAL children, then
// decodes those children in this call. On a child error it returns the decoded
// prefix so generated code can retain its element path and envelope location.
// Its validation evidence has the same
// scope as DecodeGeneratedExternal; it never issues a reusable bypass option.
func DecodeGeneratedExternalSequence(data []byte, options []DecodeOption) ([]runtime.External, []byte, []DecodeOption, error) {
	prepared, context, err := prepareGeneratedExternalInput(data, options)
	if err != nil {
		return nil, nil, nil, err
	}
	t, total, content, err := DecodeTLV(prepared, context...)
	if err != nil {
		return nil, prepared, context, err
	}
	if t.Class != tag.ClassUniversal || t.Number != tag.TagSequence {
		return nil, prepared, context, ErrUnexpectedElement
	}
	if !t.Constructed {
		return nil, prepared, context, ErrInvalidTag
	}
	if total != len(prepared) {
		return nil, prepared, context, ErrExtraData
	}
	var proof *validatedBERSource
	if len(context) != 0 {
		if generated, ok := context[0].(*generatedDecodeOption); ok && generated != nil && generated.source != nil && !generated.source.light {
			proof = generated.source
		}
	}
	var result []runtime.External
	for offset := 0; offset < len(content); {
		MarkPreflightElement(context, len(result), content[offset:])
		// Proof mode can bound the child from its authenticated element table.
		// DecodeTLV still compares that child's bytes with the immutable copy.
		// Light mode needs only its ordinary prefix decode. Do not delimit an
		// indefinite child twice, or compare every remaining sibling per child.
		child := content[offset:]
		if proof != nil {
			if start, within := berSubsliceOffset(proof.owned, child); within {
				if end, found := proof.spanEnd(start); found && end >= start {
					size := end - start
					if size <= len(child) {
						child = child[:size]
					}
				}
			}
		}
		external, n, err := decodeExternal(child, context, externalPrepared)
		if err != nil {
			return result, prepared, context, err
		}
		if n <= 0 || n > len(content)-offset {
			return result, prepared, context, ErrInvalidLength
		}
		result = append(result, external)
		offset += n
	}
	return result, prepared, context, nil
}

// externalStructureError translates a standalone open-value scan into its
// enclosing input. Generated locations already refer to the public root.
func externalStructureError(err error, input, child []byte, indexes []int, options []DecodeOption) error {
	located, ok := err.(*ElementError)
	config, optionErr := decodeOptions(options)
	if !ok || optionErr != nil || config.location != nil {
		return err
	}
	offset, ok := berSubsliceOffset(input, child)
	if !ok || located.offset < 0 || located.offset > len(input)-offset {
		return err
	}
	return &ElementError{offset: offset + located.offset, childIndexes: append(indexes, located.childIndexes...), cause: located.cause}
}

// EncodeExternal writes a typed EXTERNAL value using BER (X.690 (02/2021)
// §8.18.1). WithoutBERReplay rebuilds typed alternatives and refuses the
// opaque single-ASN1-type alternative (§8.18.9). Default replay is unchanged.
func EncodeExternal(value runtime.External, options ...EncodeOption) ([]byte, error) {
	return encodeExternal(value, false, options...)
}

// EncodeExternalDER writes a typed EXTERNAL value using DER (X.690 §§10–11).
func EncodeExternalDER(value runtime.External) ([]byte, error) { return encodeExternal(value, true) }

func encodeExternal(value runtime.External, der bool, options ...EncodeOption) ([]byte, error) {
	if _, err := encodeOptions(options); err != nil {
		return nil, err
	}
	// Check before returning preserved BER too, so a changed value cannot evade
	// the required identification (X.690 §8.18.4 Table 2; X.680 §37.5).
	if value.DirectReference.IsZero() && value.IndirectReference == nil {
		return nil, fmt.Errorf("%w: EXTERNAL identification requires a direct or indirect reference", ErrInvalidValue)
	}
	if !der {
		if original := replayExternalForm(value, options); original != nil {
			return original, nil
		}
	}
	var children []byte
	if !value.DirectReference.IsZero() {
		oid, err := EncodeObjectIdentifierChecked(value.DirectReference)
		if err != nil {
			return nil, err
		}
		children = append(children, oid...)
	}
	if value.IndirectReference != nil {
		integer, err := EncodeBigInt(value.IndirectReference)
		if err != nil {
			return nil, err
		}
		children = append(children, integer...)
	}
	if value.DataValueDescriptor != nil {
		encodeDescriptor := EncodeStringTagChecked
		if der {
			encodeDescriptor = EncodeStringTagCheckedDER
		}
		descriptor, err := encodeDescriptor(tag.TagObjectDesc, *value.DataValueDescriptor)
		if err != nil {
			return nil, err
		}
		children = append(children, descriptor...)
	}
	switch value.Encoding {
	case runtime.ExternalSingleASN1Type:
		if err := CheckBEROpaqueReplay(options...); err != nil {
			return nil, err
		}
		inner := value.SingleASN1Type.Bytes
		if err := ValidateBERElement(inner, encodingStructureOption(inner)); err != nil {
			return nil, err
		}
		if der {
			if err := ValidateDEREncodedElement(inner); err != nil {
				return nil, err
			}
		}
		encoded, err := EncodeTLV(tag.Tag{Class: tag.ClassContextSpecific, Number: 0, Constructed: true}, inner)
		if err != nil {
			return nil, err
		}
		children = append(children, encoded...)
	case runtime.ExternalOctetAligned:
		encoded, err := EncodeTLV(tag.Tag{Class: tag.ClassContextSpecific, Number: 1}, value.OctetAligned)
		if err != nil {
			return nil, err
		}
		children = append(children, encoded...)
	case runtime.ExternalArbitrary:
		{
			bits := value.Arbitrary
			if bits.BitLength < 0 {
				return nil, fmt.Errorf("%w: EXTERNAL arbitrary bit length", ErrInvalidValue)
			}
			expectedOctets := bits.BitLength / 8
			unused := 0
			if rem := bits.BitLength % 8; rem != 0 {
				if expectedOctets >= math.MaxInt {
					return nil, fmt.Errorf("%w: EXTERNAL arbitrary bit length", ErrInvalidValue)
				}
				expectedOctets++
				unused = 8 - rem
			}
			if unused < 0 || unused > 7 || unused > 0 && len(bits.Bytes) == 0 {
				return nil, fmt.Errorf("%w: EXTERNAL arbitrary unused-bit count", ErrInvalidValue)
			}
			if len(bits.Bytes) != expectedOctets {
				return nil, fmt.Errorf("%w: EXTERNAL arbitrary bit length", ErrInvalidValue)
			}
			bitValue, err := EncodeBitStringValue(bits.Bytes, unused)
			if err != nil {
				return nil, err
			}
			encoded, err := EncodeTLV(tag.Tag{Class: tag.ClassContextSpecific, Number: 2}, bitValue)
			if err != nil {
				return nil, err
			}
			children = append(children, encoded...)
		}
	default:
		return nil, fmt.Errorf("%w: EXTERNAL encoding choice %d", ErrInvalidValue, value.Encoding)
	}
	encoded, err := EncodeTLV(tag.Tag{Class: tag.ClassUniversal, Number: tag.TagExternal, Constructed: true}, children)
	if err != nil {
		return nil, err
	}
	if der {
		if err := ValidateDEREncodedElement(encoded); err != nil {
			return nil, err
		}
	}
	if !der {
		encoded = replayExternalEditedParts(value, encoded, options)
	}
	return encoded, nil
}

// X.690 (02/2021) §8.6 represents a BIT STRING with an unused-bit count.
// The public BitString length uses int, so reject wire lengths beyond it.
func externalBitLength(octets, unused int) (int, error) {
	return BitStringBitLength(octets, unused)
}

// X.690 (02/2021) §§8.18.1, 8.23.3–8.23.5, 8.23.10: an implicit
// EXTERNAL has no enclosing identifier. Translate open-value records into
// the supplied contents; valid input needs no report storage or extra scan.
func validateExternalStringRecords(scan, value []byte, external *runtime.External, implicit bool, options []DecodeOption, config decodeConfig) error {
	if !implicit || !config.tolerant || config.location != nil {
		return validateBERElement(scan, options, config)
	}
	return validateBERElement(scan, options, config, stringReportOrigin{input: value, external: external})
}

// The optional X.690 (02/2021) §8.18.1 identification fields precede
// the encoding choice. Only a finding needs their structural ordinal.
func externalChoiceIndex(value *runtime.External) int {
	index := 0
	if !value.DirectReference.IsZero() {
		index++
	}
	if value.IndirectReference != nil {
		index++
	}
	if value.DataValueDescriptor != nil {
		index++
	}
	return index
}

// A standalone implicit EXTERNAL scans only its single-ASN1-type. This
// translation is consumed only when that scan has a string finding.
type stringReportOrigin struct {
	input    []byte
	external *runtime.External
}

// Only a constructed-string finding needs a path or wire coordinates.
// X.690 (02/2021) §8.18 names the encoding alternatives; Q.773 §4.1.1
// governs their representation in the containing TCAP syntax.
func checkExternalStringForm(value, element []byte, offset int, external *runtime.External, choice int, options []DecodeOption) error {
	config, err := decodeOptions(options)
	if err != nil {
		return err
	}
	if !config.profile || config.profileNested {
		return nil
	}
	path, rule := "encoding.octet-aligned", "primitive-octet-string"
	if choice == 2 {
		path, rule = "encoding.arbitrary", "primitive-bit-string"
	}
	indexes := []int{externalChoiceIndex(external)}
	position := offset
	if element != nil {
		if absolute, ok := berSubsliceOffset(element, value[offset:]); ok {
			position = absolute
		}
	}
	if config.location != nil {
		if absolute, ok := config.location.wireOffset(value[offset:]); ok {
			position = absolute
			indexes, err = config.location.decodeOrigin().ancestry(absolute)
			if err != nil {
				return err
			}
		}
	}
	source := profileRuleSource(config.profileSource, qualifyConstraintPath(options, path))
	return checkDecodedConstraint(options, Violation{Path: path, Source: source, Offset: new(position), ChildIndexes: indexes, Constraint: "Q.773 §4.1.1: " + rule, ObservedValue: "constructed string"})
}
