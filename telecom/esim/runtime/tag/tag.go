// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/tag/tag.go; SHA-256 c2b451585c3f10257a75627018f9acfa4ddaa01080f017fa236310e6d90a67f4.
// Package tag provides ASN.1 tag definitions and utilities.
package tag

import "fmt"

// Class represents an ASN.1 tag class.
type Class uint8

const (
	ClassUniversal       Class = 0
	ClassApplication     Class = 1
	ClassContextSpecific Class = 2
	ClassPrivate         Class = 3
)

// String returns the ASN.1 class label, or CLASS(n) for an unknown class.
func (c Class) String() string {
	switch c {
	case ClassUniversal:
		return "UNIVERSAL"
	case ClassApplication:
		return "APPLICATION"
	case ClassContextSpecific:
		return "CONTEXT"
	case ClassPrivate:
		return "PRIVATE"
	default:
		return fmt.Sprintf("CLASS(%d)", c)
	}
}

// Universal tag numbers as defined in X.680 (02/2021) Table 1 and §44.2.
const (
	TagBoolean         = 1
	TagInteger         = 2
	TagBitString       = 3
	TagOctetString     = 4
	TagNull            = 5
	TagObjectID        = 6
	TagObjectDesc      = 7
	TagExternal        = 8
	TagReal            = 9
	TagEnumerated      = 10
	TagEmbeddedPDV     = 11
	TagUTF8String      = 12
	TagRelativeOID     = 13
	TagTime            = 14
	TagSequence        = 16
	TagSet             = 17
	TagNumericString   = 18
	TagPrintableString = 19
	TagT61String       = 20
	TagVideotexString  = 21
	TagIA5String       = 22
	TagUTCTime         = 23
	TagGeneralizedTime = 24
	TagGraphicString   = 25
	TagVisibleString   = 26
	TagGeneralString   = 27
	TagUniversalString = 28
	TagCharacterString = 29
	TagBMPString       = 30
	TagDate            = 31
	TagTimeOfDay       = 32
	TagDateTime        = 33
	TagDuration        = 34
	TagOIDIRI          = 35
	TagRelativeOIDIRI  = 36
)

// Tag represents a fully decoded ASN.1 tag.
type Tag struct {
	Class       Class
	Number      int
	Constructed bool
}

// New constructs a tag with a representable class and number.
func New(class Class, number int, constructed bool) (Tag, error) {
	t := Tag{Class: class, Number: number, Constructed: constructed}
	if err := t.Valid(); err != nil {
		return Tag{}, err
	}
	return t, nil
}

// Valid checks the two-bit class and non-negative number of an identifier
// (ITU-T X.690 (02/2021) §8.1.2).
func (t Tag) Valid() error {
	if t.Class > ClassPrivate || t.Number < 0 {
		return fmt.Errorf("invalid tag class %d number %d", t.Class, t.Number)
	}
	return nil
}

// Equal returns true if two tags have the same class and number.
func (t Tag) Equal(other Tag) bool {
	return t.Class == other.Class && t.Number == other.Number
}

// String formats the class, number and primitive or constructed form.
func (t Tag) String() string {
	form := "PRIMITIVE"
	if t.Constructed {
		form = "CONSTRUCTED"
	}
	return fmt.Sprintf("[%s %d %s]", t.Class, t.Number, form)
}

// Encode returns the identifier octets per ITU-T X.690 (02/2021) §8.1.2
// and Erratum 1 (09/2021), Figure 4.
func (t Tag) Encode() ([]byte, error) {
	if err := t.Valid(); err != nil {
		return nil, err
	}
	first := byte(t.Class) << 6
	if t.Constructed {
		first |= 0x20
	}
	if t.Number < 31 {
		return []byte{first | byte(t.Number)}, nil
	}

	// Only the final base-128 digit has its continuation bit clear.
	var buf [11]byte
	i := len(buf) - 1
	buf[i] = byte(t.Number & 0x7f)
	for n := t.Number >> 7; n != 0; n >>= 7 {
		i--
		buf[i] = 0x80 | byte(n&0x7f)
	}
	i--
	buf[i] = first | 0x1f
	return append([]byte(nil), buf[i:]...), nil
}
