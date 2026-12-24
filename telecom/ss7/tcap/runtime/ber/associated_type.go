// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/ber/associated_type.go; SHA-256 ca7ca9f089362fee5a9921738db8b592f88bb6958b9aa106c8156a8f699ca90b.
package ber

import (
	"fmt"
	"github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/tag"
)

// Recursive decoders retain a ceiling even with raised or encoding-sized limits.
const maxRecursiveDepth = 10_000

// berAssociatedState combines associated-type identity and EXTERNAL progress.
// EXTERNAL components advance in the order of X.690 (02/2021) §8.18.1.
type berAssociatedState byte

const (
	berNoAssociatedType berAssociatedState = iota
	berEmbeddedPDV
	berCharacterString
	berExplicitAssociatedValue
	berIdentification
	berSyntaxes
	berContextNegotiation
	berCheckedExternalBeforeDirect
	berCheckedExternalAfterDirect
	berCheckedExternalAfterIndirect
	berCheckedExternalAfterDescriptor
	berCheckedExternalDescriptorWithoutReference
	berCheckedExternalAfterEncoding
	berCheckedExternalEncodingWithoutReference
	berInvalidAssociatedComponents
)

// stepAssociated advances the parent without visiting any descendants.
// X.690 (02/2021) §§8.14.3–8.14.4, 8.17.1, 8.18.1, 8.24.1. Primitive
// indefinite lengths retain their own framing error under §8.1.3.2(a).
func (s *berAssociatedState) stepAssociated(t tag.Tag, index int, indefinite bool) (berAssociatedState, int, error) {
	child, implicit := s.associatedChild(t, index)
	if child == berNoAssociatedType && t.Constructed {
		child = berAssociatedType(t)
	}
	if !t.Constructed && !indefinite {
		switch child {
		case berIdentification:
			return 0, 0, fmt.Errorf("%w: identification must be explicit", ErrInvalidTag)
		case berExplicitAssociatedValue:
			return 0, 0, fmt.Errorf("%w: single-ASN1-type must be explicit", ErrInvalidTag)
		}
	}
	if implicit != 0 && (!indefinite || t.Constructed) {
		if err := checkUniversalForm(tag.Tag{Class: tag.ClassUniversal, Number: implicit, Constructed: t.Constructed}); err != nil {
			return 0, 0, err
		}
	}
	return child, implicit, nil
}

// berAssociatedType returns the initial universal associated-type state; it
// does not infer a schema for application or context-specific open values.
// X.690 (02/2021) §§8.17.1, 8.18.1, 8.24.1.
func berAssociatedType(t tag.Tag) berAssociatedState {
	if t.Class == tag.ClassUniversal {
		switch t.Number {
		case tag.TagExternal:
			return berCheckedExternalBeforeDirect
		case tag.TagEmbeddedPDV:
			return berEmbeddedPDV
		case tag.TagCharacterString:
			return berCharacterString
		}
	}
	return berNoAssociatedType
}

// associatedChild follows the automatically tagged components of X.680
// (02/2021) §§36.5, 44.5 and the EXTERNAL sequence of X.690 §8.18.1.
// Structural mismatches are delayed until close: §8.9.2 requires "one data value"
// per mandatory component, but malformed TLVs retain their
// encoding errors. No child is rescanned or materialized.
func (s *berAssociatedState) associatedChild(t tag.Tag, index int) (berAssociatedState, int) {
	switch *s {
	case berEmbeddedPDV, berCharacterString:
		switch {
		case index == 0 && t.Class == tag.ClassContextSpecific && t.Number == 0:
			return berIdentification, 0
		case index == 1 && t.Class == tag.ClassContextSpecific && t.Number == 2:
			// X.680 §§36.5, 44.5: "data-value-descriptor ABSENT".
			// X.690 §§8.7.1, 8.17.1, 8.24.1 allow constructed OCTET STRINGs.
			return berNoAssociatedType, tag.TagOctetString
		default:
			*s = berInvalidAssociatedComponents
		}
	case berIdentification:
		// X.690 (02/2021) §8.14.3 admits one complete base value.
		// Later context tags have no inferred base type; close checks the
		// cardinality after ordinary BER validation of every extra value.
		if index != 0 {
			return berNoAssociatedType, 0
		}
		if t.Class != tag.ClassContextSpecific || t.Number > 5 {
			*s = berInvalidAssociatedComponents
			return berNoAssociatedType, 0
		}
		// X.680 §§36.5, 44.5 list six identification alternatives. X.690
		// §8.14.4: implicit tagging retains "the contents octets" of the base
		// encoding, including INTEGER minimality (§8.3.2), OIDs (§8.19), NULL (§8.8).
		switch t.Number {
		case 0:
			return berSyntaxes, tag.TagSequence
		case 1, 4:
			return berNoAssociatedType, tag.TagObjectID
		case 2:
			return berNoAssociatedType, tag.TagInteger
		case 3:
			return berContextNegotiation, tag.TagSequence
		case 5:
			return berNoAssociatedType, tag.TagNull
		}
	case berSyntaxes, berContextNegotiation:
		if index > 1 || t.Class != tag.ClassContextSpecific || t.Number != index {
			*s = berInvalidAssociatedComponents
			return berNoAssociatedType, 0
		}
		if *s == berContextNegotiation && index == 0 {
			return berNoAssociatedType, tag.TagInteger
		}
		return berNoAssociatedType, tag.TagObjectID
	case berCheckedExternalBeforeDirect, berCheckedExternalAfterDirect, berCheckedExternalAfterIndirect, berCheckedExternalAfterDescriptor, berCheckedExternalDescriptorWithoutReference:
		switch {
		case *s == berCheckedExternalBeforeDirect && t.Class == tag.ClassUniversal && t.Number == tag.TagObjectID:
			*s = berCheckedExternalAfterDirect
		case *s <= berCheckedExternalAfterDirect && t.Class == tag.ClassUniversal && t.Number == tag.TagInteger:
			*s = berCheckedExternalAfterIndirect
		case *s <= berCheckedExternalAfterIndirect && t.Class == tag.ClassUniversal && t.Number == tag.TagObjectDesc:
			if *s == berCheckedExternalBeforeDirect {
				*s = berCheckedExternalDescriptorWithoutReference
			} else {
				*s = berCheckedExternalAfterDescriptor
			}
		default:
			if t.Class != tag.ClassContextSpecific || t.Number > 2 {
				*s = berInvalidAssociatedComponents
				return berNoAssociatedType, 0
			}
			// X.690 §8.18.4 requires the reference mapping in "Table 2".
			// Every admitted identification needs a reference.
			if *s == berCheckedExternalBeforeDirect || *s == berCheckedExternalDescriptorWithoutReference {
				*s = berCheckedExternalEncodingWithoutReference
			} else {
				*s = berCheckedExternalAfterEncoding
			}
			switch t.Number {
			case 0:
				return berExplicitAssociatedValue, 0
			case 1:
				return berNoAssociatedType, tag.TagOctetString
			case 2:
				return berNoAssociatedType, tag.TagBitString
			}
		}
	case berCheckedExternalAfterEncoding, berCheckedExternalEncodingWithoutReference:
		*s = berInvalidAssociatedComponents
	}
	return berNoAssociatedType, 0
}

func (s berAssociatedState) closeAssociated(count int) error {
	switch s {
	case berExplicitAssociatedValue, berIdentification:
		// X.690 §8.14.3: "the complete base encoding" is one value.
		if count != 1 {
			return ErrUnexpectedElement
		}
	case berEmbeddedPDV, berCharacterString, berSyntaxes, berContextNegotiation:
		// X.690 §8.9.2 requires every listed mandatory component once.
		if count != 2 {
			return ErrUnexpectedElement
		}
	case berCheckedExternalBeforeDirect, berCheckedExternalDescriptorWithoutReference, berCheckedExternalEncodingWithoutReference:
		// X.690 §8.18.4 Table 2 admits syntax, presentation-context-id,
		// context-negotiation; none omits both reference components.
		return fmt.Errorf("%w: EXTERNAL identification requires a direct or indirect reference", ErrInvalidValue)
	case berCheckedExternalAfterDirect, berCheckedExternalAfterIndirect, berCheckedExternalAfterDescriptor, berInvalidAssociatedComponents:
		return ErrUnexpectedElement
	}
	return nil
}

// derComponent reads only the immediate header and bounds its contents.
// X.690 §10.1 excludes indefinite lengths. validateDERTLV checks canonical
// headers and descends into constructed values under the caller's depth limit.
func derComponent(data []byte) (tag.Tag, int, []byte, error) {
	t, id, err := DecodeTag(data)
	if err != nil {
		return tag.Tag{}, 0, nil, err
	}
	length, indefinite, size, err := DecodeLength(data[id:])
	if err != nil {
		return tag.Tag{}, 0, nil, err
	}
	start := id + size
	if indefinite {
		// A final explicit [0] must contain exactly one child even in BER.
		// Bound it by the final EOC so a missing or extra child retains its
		// cardinality error. validateDERTLV still rejects the indefinite header.
		if t.Class == tag.ClassContextSpecific && t.Number == 0 && t.Constructed && len(data)-start >= 2 && data[len(data)-2] == 0 && data[len(data)-1] == 0 {
			return t, len(data), data[start : len(data)-2], nil
		}
		return tag.Tag{}, 0, nil, ErrIndefiniteLength
	}
	if length > len(data)-start {
		return tag.Tag{}, 0, nil, ErrTruncated
	}
	end := start + length
	return t, end, data[start:end:end], nil
}

// X.690 §§8.14.3, 8.18.1, 8.18.4 (Table 2), 8.18.6, 10.2. The ordinary DER walk
// validates universal children, including the descriptor. Only the implicit
// BIT STRING needs a contents check here (§11.2.1).
func validateDERExternal(value []byte) error {
	state := berCheckedExternalBeforeDirect
	for len(value) != 0 {
		t, n, contents, err := derComponent(value)
		if err != nil {
			return err
		}
		child, implicit := state.associatedChild(t, 0)
		if state == berInvalidAssociatedComponents {
			return ErrUnexpectedElement
		}
		if child == berExplicitAssociatedValue {
			if !t.Constructed || len(contents) == 0 {
				return fmt.Errorf("EXTERNAL single-ASN1-type requires a nonempty explicit wrapper")
			}
			_, used, _, err := derComponent(contents)
			if err != nil {
				return err
			}
			if used != len(contents) {
				return fmt.Errorf("EXTERNAL single-ASN1-type contains trailing data")
			}
		} else if t.Constructed {
			return fmt.Errorf("EXTERNAL component must be primitive")
		} else if implicit == tag.TagBitString {
			if err := validateDERUniversalValue(tag.Tag{Class: tag.ClassUniversal, Number: implicit}, contents); err != nil {
				return err
			}
		}
		value = value[n:]
	}
	return state.closeAssociated(0)
}

// X.690 (02/2021) §8.17.1 encodes the associated type in X.680
// (02/2021) §36.5. Automatic tags give identification [0] EXPLICIT,
// its alternatives [0]–[5], and data-value [2] IMPLICIT OCTET STRING.
// X.680 §44.5 and X.690 §8.24.1 use the same layout for CHARACTER STRING.
// Both associated types forbid data-value-descriptor.
func validateDERAssociatedType(value []byte, name string) error {
	ident, n, choice, err := DecodeEncodedTLV(value)
	if err != nil {
		return err
	}
	if ident.Class != tag.ClassContextSpecific || ident.Number != 0 || !ident.Constructed {
		return fmt.Errorf("%s identification must be [0] EXPLICIT", name)
	}
	alt, altLen, altValue, err := DecodeEncodedTLV(choice)
	if err != nil {
		return err
	}
	if altLen != len(choice) || alt.Class != tag.ClassContextSpecific {
		return fmt.Errorf("%s identification must contain one alternative", name)
	}
	checkImplicit := func(number int, constructed bool, contents []byte) error {
		return validateDERUniversalValue(tag.Tag{Class: tag.ClassUniversal, Number: number, Constructed: constructed}, contents)
	}
	checkPair := func(contents []byte, first, second int) error {
		left, used, leftValue, err := DecodeEncodedTLV(contents)
		if err != nil {
			return err
		}
		if used < 0 || used > len(contents) {
			return fmt.Errorf("%s identification pair exceeds contents", name)
		}
		right, rightLen, rightValue, err := DecodeEncodedTLV(contents[used:])
		if err != nil {
			return err
		}
		if rightLen < 0 || rightLen > len(contents)-used {
			return fmt.Errorf("%s identification pair exceeds contents", name)
		}
		if used+rightLen != len(contents) || left.Class != tag.ClassContextSpecific || left.Number != 0 || left.Constructed || right.Class != tag.ClassContextSpecific || right.Number != 1 || right.Constructed {
			return fmt.Errorf("%s identification pair has invalid components", name)
		}
		if err := checkImplicit(first, false, leftValue); err != nil {
			return err
		}
		return checkImplicit(second, false, rightValue)
	}
	switch alt.Number {
	case 0: // syntaxes: SEQUENCE { abstract OID, transfer OID }
		if !alt.Constructed {
			return fmt.Errorf("%s syntaxes must be constructed", name)
		}
		err = checkPair(altValue, tag.TagObjectID, tag.TagObjectID)
	case 1, 4: // syntax or transfer-syntax: OID
		if alt.Constructed {
			return fmt.Errorf("%s OID identification must be primitive", name)
		}
		err = checkImplicit(tag.TagObjectID, false, altValue)
	case 2: // presentation-context-id: INTEGER
		if alt.Constructed {
			return fmt.Errorf("%s context id must be primitive", name)
		}
		err = checkImplicit(tag.TagInteger, false, altValue)
	case 3: // context-negotiation: SEQUENCE { context id, transfer OID }
		if !alt.Constructed {
			return fmt.Errorf("%s context negotiation must be constructed", name)
		}
		err = checkPair(altValue, tag.TagInteger, tag.TagObjectID)
	case 5: // fixed: NULL
		if alt.Constructed {
			return fmt.Errorf("%s fixed must be primitive", name)
		}
		err = checkImplicit(tag.TagNull, false, altValue)
	default:
		return fmt.Errorf("%s identification alternative %d", name, alt.Number)
	}
	if err != nil {
		return err
	}
	if n < 0 || n > len(value) {
		return fmt.Errorf("%s data-value exceeds contents", name)
	}
	dataTag, dataLen, _, err := DecodeEncodedTLV(value[n:])
	if err != nil {
		return err
	}
	if dataLen < 0 || dataLen > len(value)-n {
		return fmt.Errorf("%s data-value exceeds contents", name)
	}
	if n+dataLen != len(value) || dataTag.Class != tag.ClassContextSpecific || dataTag.Number != 2 || dataTag.Constructed {
		return fmt.Errorf("%s requires one primitive [2] data-value", name)
	}
	return nil
}
