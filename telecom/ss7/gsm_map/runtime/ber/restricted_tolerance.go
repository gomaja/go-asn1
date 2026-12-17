// Code generated from MAP runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/restricted_tolerance.go; SHA-256 43c5c8a9e8f8119feb4f953afa208da002f935ca219ef6ea057373d05cef1344.
package ber

import (
	"fmt"

	"github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime/tag"
)

func inspectAlphabetContentsState(number int, contents []byte, controls *stringControlState) (repertoireInvalid, controlInvalid bool) {
	for _, b := range contents {
		if !alphabetOctet(number, b) {
			repertoireInvalid = true
		}
		if number == tag.TagIA5String && controls.consume(number, rune(b)) {
			controlInvalid = true
		}
	}
	return repertoireInvalid, controlInvalid
}

func validAlphabetContentsState(number int, contents []byte, controls *stringControlState) bool {
	repertoireInvalid, controlInvalid := inspectAlphabetContentsState(number, contents, controls)
	return !repertoireInvalid && !controlInvalid
}

func checkAlphabetString(number int, contents []byte, source *byte, logicalOffset int, config decodeConfig, options []DecodeOption, preflight bool, position *Violation, initial ...stringControlState) error {
	controls := stringControlState{}
	if len(initial) != 0 {
		controls = initial[0]
	}
	repertoireInvalid, controlInvalid := inspectAlphabetContentsState(number, contents, &controls)
	if !repertoireInvalid && !controlInvalid {
		return nil
	}
	if !config.tolerant {
		if repertoireInvalid {
			return fmt.Errorf("%w: %s", ErrInvalidValue, alphabetRule(number))
		}
		return invalidStringControl(number)
	}
	return reportStringOctets(number, contents, source, logicalOffset, config, options, preflight, position, initial...)
}

func alphabetRuleRef(number int) RuleRef {
	clause := "8.23.5"
	if number == 18 || number == 19 {
		clause = "8.23.4"
	}
	return RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: clause}
}
