// Code generated from ASN.1 module "TCAPMessages". DO NOT EDIT.

// Runtime source: runtime/ber/graphic_string.go; SHA-256 49cd8d5d95d1f97dfd20d5a53a57d207c60fd9f441822022cd499c8c030b87cd.
package ber

import (
	"fmt"
	"strings"
)

type graphicSet uint8

const (
	graphicInitial graphicSet = iota // ISO-IR 6 in G0, empty elsewhere
	graphicEmpty
	graphicISOIR6
	graphicISOIR100
	graphicOther94
	graphicOther96
	graphicMulti94
	graphicMulti96
)

func (set graphicSet) multibyte() bool {
	return set == graphicMulti94 || set == graphicMulti96
}

func (set graphicSet) has96Positions() bool {
	return set == graphicISOIR100 || set == graphicOther96 || set == graphicMulti96
}

const (
	graphicText uint8 = iota
	graphicEscape
	graphicMulti
	graphicFinal
	graphicRevision
	graphicRevisionESC
)

const (
	graphic96 uint8 = 1 << iota
	graphicMultibyte
	graphicRevised
	graphicIntermediate
)

// X.680 (02/2021) Table 8 and X.690 (02/2021) §§8.23.2–8.23.5,
// Table 3. Each GraphicString or ObjectDescriptor starts with ISO-IR 6
// in GL. OCTET STRING fragments continue the same designation and shift state.
// We read §8.23.5.1's registered escapes together with §11.4's requirement
// to designate and invoke sets. With no C0 set, ESC-coded locking shifts
// are the only way to invoke G1–G3. Announcers are excluded (§8.23.5.4).
type graphicStringState struct {
	sets        [4]graphicSet
	trailing    [4]uint8 // continuation octets per multibyte character
	left, right uint8
	phase       uint8
	slot, class uint8
	pending     uint8
	pendingGR   bool
	foreign     bool
}

func (s *graphicStringState) complete() bool {
	return s.phase == graphicText && s.pending == 0
}

func (s *graphicStringState) set(slot uint8) graphicSet {
	if set := s.sets[slot]; set != graphicInitial {
		return set
	}
	if slot == 0 {
		return graphicISOIR6
	}
	return graphicEmpty
}

func (s *graphicStringState) designate(b byte) bool {
	switch {
	case b >= 0x28 && b <= 0x2b:
		s.slot = b - 0x28
	case b >= 0x2d && b <= 0x2f:
		s.slot = b - 0x2c
		s.class |= graphic96
	default:
		return false
	}
	s.phase = graphicFinal
	return true
}

func (s *graphicStringState) escape(b byte) bool {
	switch s.phase {
	case graphicEscape:
		switch {
		case b == 0x24:
			s.class |= graphicMultibyte
			s.phase, s.foreign = graphicMulti, true
			return true
		case s.class == graphicRevised:
			return s.designate(b)
		case b == 0x26:
			s.phase = graphicRevision
			return true
		case b == 0x6e || b == 0x6f:
			s.left = b - 0x6c
			if s.set(s.left) == graphicEmpty {
				return false
			}
		case b >= 0x7c && b <= 0x7e:
			s.right = 0x7f - b
			if s.set(s.right) == graphicEmpty {
				return false
			}
		default:
			return s.designate(b)
		}
	case graphicMulti:
		if b < 0x40 || b > 0x42 {
			return s.designate(b)
		}
		// ISO/IEC 2022:1994 §14.3.2 Table 6 omits the G0 intermediate
		// for the original three double-byte designations.
		s.sets[0], s.trailing[0] = graphicMulti94, 1
	case graphicFinal:
		if b >= 0x21 && b <= 0x23 && s.class == 0 {
			s.class, s.foreign = graphicIntermediate, true
			return true
		}
		switch {
		case b < 0x40 || b > 0x7e:
			return false
		case b == 0x7e:
			s.sets[s.slot] = graphicEmpty
		case s.class == 0 && b == 0x42:
			s.sets[s.slot] = graphicISOIR6
		case s.class == graphic96 && b == 0x41:
			s.sets[s.slot] = graphicISOIR100
		case s.class&graphicMultibyte != 0:
			s.sets[s.slot] = graphicMulti94
			if s.class&graphic96 != 0 {
				s.sets[s.slot] = graphicMulti96
			}
			// ISO/IEC 2022:1994 §14.3.3. For column 7 the structural
			// check covers four-byte sets, the minimum specified width.
			switch {
			case b < 0x60:
				s.trailing[s.slot] = 1
			case b < 0x70:
				s.trailing[s.slot] = 2
			default:
				s.trailing[s.slot] = 3
			}
		case s.class&graphic96 != 0:
			s.sets[s.slot], s.foreign = graphicOther96, true
		default:
			s.sets[s.slot], s.foreign = graphicOther94, true
		}
	case graphicRevision:
		s.phase, s.foreign = graphicRevisionESC, true
		return b >= 0x40 && b <= 0x7e
	case graphicRevisionESC:
		s.phase, s.class = graphicEscape, graphicRevised
		return b == 0x1b
	}
	s.phase = graphicText
	return true
}

// scanGraphicString validates one fragment. Only a second pass over a
// noncanonical value needs an output buffer. Unknown repertoires are checked
// structurally in BER and never transcoded.
func scanGraphicString[T string | []byte](s *graphicStringState, src T, out *strings.Builder) bool {
	invoked := false
	for i := 0; i < len(src); {
		if s.phase != graphicText {
			if !s.escape(src[i]) {
				return false
			}
			i++
			continue
		}
		left := s.set(s.left)
		if out == nil && s.pending == 0 && left != graphicEmpty && !left.multibyte() {
			for i < len(src) && src[i] >= 0x20 && src[i] <= 0x7e {
				i++
			}
			if i == len(src) {
				break
			}
		}
		b := src[i]
		i++
		// ISO/IEC 2022:1994 §§6.3.1, 8.3.1–8.3.2. All octets of a
		// character use the same area, even across OCTET STRING leaves.
		gr := b >= 0xa0
		if s.pending != 0 && (b == 0x1b || gr != s.pendingGR) {
			return false
		}
		slot, set := s.left, left
		switch {
		case b == 0x1b:
			s.phase, s.class = graphicEscape, 0
			continue
		case b < 0x20 || b >= 0x80 && b < 0xa0:
			return false
		case gr:
			if s.right == 0 {
				return false
			}
			slot, set = s.right, s.set(s.right)
		case b == 0x20 && (set == graphicEmpty || set == graphicMulti94):
			// SPACE is independent of a 94-position GL set (§§6.2.3, 8.3.1).
			if s.pending != 0 {
				return false
			}
			set = graphicISOIR6
		}
		if set == graphicEmpty || (b == 0x7f || b == 0xa0 || b == 0xff) && !set.has96Positions() {
			return false
		}
		if set.multibyte() {
			if s.pending == 0 {
				s.pending, s.pendingGR = s.trailing[slot], gr
			} else {
				s.pending--
			}
			continue
		}
		if out != nil {
			if set == graphicISOIR100 {
				if !invoked {
					out.WriteString(graphicLatin1)
					invoked = true
				}
				out.WriteByte(b | 0x80)
			} else {
				out.WriteByte(b & 0x7f)
			}
		}
	}
	return true
}

func invalidGraphicString() error {
	return fmt.Errorf("%w: invalid GraphicString or ObjectDescriptor (X.690 §8.23.5)", ErrInvalidValue)
}

func validateGraphicString[T string | []byte](src T, der bool) error {
	var state graphicStringState
	if !scanGraphicString(&state, src, nil) || !state.complete() {
		return invalidGraphicString()
	}
	if der && state.foreign {
		return fmt.Errorf("%w: DER GraphicString repertoire outside ISO-IR 6 and 100", ErrUnsupported)
	}
	return nil
}

// X.690 §11.4 uses the lowest numbered slot and designates ISO-IR 100
// in G1 immediately before its first use in GR.
const graphicLatin1 = "\x1b-A\x1b~"

func isCanonicalGraphicString[T string | []byte](src T) bool {
	i := 0
	for i < len(src) && src[i] >= 0x20 && src[i] <= 0x7e {
		i++
	}
	if i == len(src) {
		return true
	}
	if len(src)-i <= len(graphicLatin1) || string(src[i:i+len(graphicLatin1)]) != graphicLatin1 {
		return false
	}
	i += len(graphicLatin1)
	if src[i] < 0xa0 {
		return false
	}
	for ; i < len(src); i++ {
		if src[i] < 0x20 || src[i] > 0x7e && src[i] < 0xa0 {
			return false
		}
	}
	return true
}

func validateDERGraphicString(src []byte) error {
	if isCanonicalGraphicString(src) {
		return nil
	}
	if err := validateGraphicString(src, true); err != nil {
		return err
	}
	return fmt.Errorf("%w: noncanonical GraphicString designation or invocation (X.690 §11.4)", ErrInvalidValue)
}

func canonicalGraphicString(src string) (string, error) {
	if isCanonicalGraphicString(src) {
		return src, nil
	}
	if err := validateGraphicString(src, true); err != nil {
		return "", err
	}
	// The single G1 designation and shift replace at least as many octets.
	var out strings.Builder
	out.Grow(len(src))
	var state graphicStringState
	scanGraphicString(&state, src, &out)
	return out.String(), nil
}
