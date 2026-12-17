// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/external.go; SHA-256 d4e97fad36f7c8264b35788cad1a40e855725a6ecf9736f212da56619ac38d4f.
package runtime

import (
	"bytes"
	"math/big"
)

// ExternalEncoding selects the X.690 (02/2021) §8.18 encoding alternative.
type ExternalEncoding uint8

const (
	ExternalSingleASN1Type ExternalEncoding = iota + 1
	ExternalOctetAligned
	ExternalArbitrary
)

// External represents the fields of the BER EXTERNAL value in X.690 §8.18.1.
// SingleASN1Type is an open value: its complete inner TLV remains raw until
// the direct or indirect reference identifies a schema for it.
type External struct {
	// X.690 (02/2021) §8.18.1: an absent direct-reference is OPTIONAL.
	DirectReference     ObjectIdentifier `json:"DirectReference,omitzero"`
	IndirectReference   *big.Int
	DataValueDescriptor *string
	Encoding            ExternalEncoding
	SingleASN1Type      RawValue
	OctetAligned        []byte
	Arbitrary           BitString
	originalBER         []byte
	originalFields      *External
}

func (e External) fieldsCopy() External {
	e.originalBER = nil
	e.originalFields = nil
	if e.IndirectReference != nil {
		e.IndirectReference = new(big.Int).Set(e.IndirectReference)
	}
	if e.DataValueDescriptor != nil {
		value := *e.DataValueDescriptor
		e.DataValueDescriptor = &value
	}
	e.SingleASN1Type.Bytes = append([]byte(nil), e.SingleASN1Type.Bytes...)
	e.OctetAligned = append([]byte(nil), e.OctetAligned...)
	e.Arbitrary.Bytes = append([]byte(nil), e.Arbitrary.Bytes...)
	return e
}

// RememberBER preserves the original form for an unchanged decoded value.
func (e *External) RememberBER(wire []byte) {
	copy := e.fieldsCopy()
	e.originalFields = &copy
	e.originalBER = append([]byte(nil), wire...)
}

func (e External) equalFields(other *External) bool {
	if other == nil || e.DirectReference != other.DirectReference || e.Encoding != other.Encoding {
		return false
	}
	if (e.IndirectReference == nil) != (other.IndirectReference == nil) ||
		(e.IndirectReference != nil && e.IndirectReference.Cmp(other.IndirectReference) != 0) {
		return false
	}
	if (e.DataValueDescriptor == nil) != (other.DataValueDescriptor == nil) ||
		(e.DataValueDescriptor != nil && *e.DataValueDescriptor != *other.DataValueDescriptor) {
		return false
	}
	if e.SingleASN1Type.Class != other.SingleASN1Type.Class ||
		e.SingleASN1Type.Tag != other.SingleASN1Type.Tag ||
		e.SingleASN1Type.Constructed != other.SingleASN1Type.Constructed ||
		!bytes.Equal(e.SingleASN1Type.Bytes, other.SingleASN1Type.Bytes) {
		return false
	}
	if !bytes.Equal(e.OctetAligned, other.OctetAligned) {
		return false
	}
	if e.Arbitrary.BitLength != other.Arbitrary.BitLength ||
		!bytes.Equal(e.Arbitrary.Bytes, other.Arbitrary.Bytes) {
		return false
	}
	return true
}

// UnchangedBER returns the original BER if no typed field was modified.
func (e External) UnchangedBER() []byte {
	if e.originalFields != nil && e.equalFields(e.originalFields) {
		return append([]byte(nil), e.originalBER...)
	}
	return nil
}
