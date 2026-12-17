// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/utf8.go; SHA-256 9a13814404478995c7dcc2b794a7940d58e3f7b6959e38016a9eccf2771e207d.
package ber

import (
	"fmt"
	"unicode/utf8"
	"weak"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// X.690 (02/2021) §8.23.10 and ISO/IEC 10646 Annex D require
// shortest-form UTF-8 scalar text, including for implicit string values.
func checkDecodedUTF8String(contents []byte, source *byte, options []DecodeOption) error {
	if validUTF8Contents(contents) {
		return nil
	}
	config, err := decodeOptions(options)
	if err != nil {
		return err
	}
	return checkUTF8String(contents, source, nil, config, options, "", false)
}

func checkUTF8String(contents []byte, source, elementStart *byte, config decodeConfig, options []DecodeOption, opaquePath string, preflight bool) error {
	if validUTF8Contents(contents) {
		return nil
	}
	if !config.tolerant {
		if !validStringControls(tag.TagUTF8String, string(contents)) {
			return invalidStringControl(tag.TagUTF8String)
		}
		return fmt.Errorf("%w: UTF8String is not shortest-form UTF-8 scalar text", ErrInvalidValue)
	}
	path := qualifyConstraintPath(options, "")
	if opaquePath != "" {
		path = opaquePath
	}
	return reportStringContents(tag.TagUTF8String, contents, source, elementStart, config, path, preflight, false)
}

func checkAlphabetString(number int, contents []byte, source, elementStart *byte, config decodeConfig, options []DecodeOption, opaquePath string, preflight bool) error {
	if err := validateRestrictedStringContents(number, contents); err == nil {
		return nil
	}
	if !config.tolerant {
		if number == tag.TagIA5String && !validStringControls(number, string(contents)) {
			return invalidStringControl(number)
		}
		return fmt.Errorf("%w: %s", ErrInvalidValue, alphabetRule(number))
	}
	path := qualifyConstraintPath(options, "")
	if opaquePath != "" {
		path = opaquePath
	}
	return reportStringContents(number, contents, source, elementStart, config, path, preflight, false)
}

// reportStringContents appends one Violation per invalid octet,
// noncharacter, or forbidden code-extension control sequence. Generated
// alphabets own repertoire/FROM diagnostics; their control check passes
// controlsOnly=true so out-of-alphabet octets are not reported twice.
func reportStringContents(number int, contents []byte, source, elementStart *byte, config decodeConfig, path string, preflight, controlsOnly bool) error {
	constraint := alphabetRule(number)
	if number == tag.TagUTF8String {
		constraint = "UTF8String shortest-form UTF-8 scalar text (X.690 (02/2021) §8.23.10)"
	}
	canonicalSource := canonicalWireByte(config.form, source)
	canonicalStart := canonicalWireByte(config.form, elementStart)
	var controls stringControlState
	// DecodeRune consumes one octet on an invalid encoding. Report each such
	// octet separately, so equal bad octets at different locations stay distinct.
	// Never format the entire remaining string for each report: that is quadratic.
	for offset := 0; offset < len(contents); {
		size := 1
		forbiddenControl := false
		noncharacter := false
		invalid := !alphabetOctet(number, contents[offset])
		switch number {
		case tag.TagUTF8String:
			var r rune
			r, size = utf8.DecodeRune(contents[offset:])
			forbiddenControl = controls.consume(number, r)
			noncharacter = isUnicodeNoncharacter(r)
			// ISO/IEC 10646:2003 §§7 a), 8 also exclude permanently reserved noncharacters.
			invalid = r == utf8.RuneError && size == 1 || noncharacter || forbiddenControl
		case tag.TagIA5String:
			forbiddenControl = controls.consume(number, rune(contents[offset]))
			invalid = invalid || forbiddenControl
		}
		if controlsOnly {
			invalid = forbiddenControl
		}
		if invalid {
			location := offset
			rule := constraint
			ruleRef := RuleRef{Document: "ITU-T X.680", Edition: "02/2021", Clause: "41"}
			if number == tag.TagUTF8String {
				ruleRef = RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.23.10"}
			}
			if noncharacter {
				rule = unicodeNoncharacterConstraint
				ruleRef = unicodeNoncharacterRule()
			}
			if forbiddenControl {
				rule = stringControlConstraint(number)
				if number == tag.TagIA5String {
					ruleRef = RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.23.5.3"}
				} else {
					ruleRef = RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.23.10"}
				}
			}
			record := Violation{
				Path:          path,
				Rule:          ruleRef,
				Constraint:    rule,
				ObservedValue: fmt.Sprintf("%02x", contents[offset]),
				OctetOffset:   &location,
				source:        weak.Make(canonicalSource),
				preflight:     preflight,
				scope:         config.reportScope,
			}
			if err := config.violations.appendWithJournal(record, config.diagnostics, config.reportJournal); err != nil {
				return err
			}
			if preflight && config.form != nil && canonicalStart != nil {
				recordPreflightReportIndex(config.form, canonicalStart, wireViolationKey{
					scope:      config.reportScope,
					constraint: rule,
					source:     weak.Make(canonicalSource),
					offset:     location,
				})
			}
		}
		offset += size
	}
	if config.form != nil {
		config.form.markPreserve()
	}
	return nil
}

func decodeStringValueTagOptions(tagNum int, contents []byte, source *byte, options []DecodeOption) (string, error) {
	if tagNum == tag.TagIA5String && !validStringControls(tagNum, string(contents)) {
		config, err := decodeOptions(options)
		if err != nil {
			return "", err
		}
		if !config.tolerant {
			return "", invalidStringControl(tagNum)
		}
		// Generated typed alphabet checks still own repertoire/FROM findings in
		// the same value; standalone decoders own both checks.
		controlsOnly := inActiveGeneratedPreflight(config.form, source)
		path := qualifyConstraintPath(options, "")
		if err := reportStringContents(tagNum, contents, source, nil, config, path, false, controlsOnly); err != nil {
			return "", err
		}
		claimDeferredAlphabet(config.form, source, config.reportJournal)
		return string(contents), nil
	}
	if isAlphabetString(tagNum) {
		if form := decodeFormState(options); inActiveGeneratedPreflight(form, source) {
			// X.680 (02/2021) §§41, 51.7: generated typed alphabet checks own
			// the intersection of base repertoire and FROM constraints once.
			claimDeferredAlphabet(form, source, decodeReportJournal(options))
			return string(contents), nil
		}
		config, err := decodeOptions(options)
		if err != nil {
			return "", err
		}
		if err := checkAlphabetString(tagNum, contents, source, nil, config, options, "", false); err != nil {
			return "", err
		}
		return string(contents), nil
	}
	if tagNum == tag.TagUTF8String {
		if err := checkDecodedUTF8String(contents, source, options); err != nil {
			return "", err
		}
		// Converting bytes directly keeps tolerated octets; ranging over runes
		// would replace malformed sequences and destroy unchanged-value replay.
		return string(contents), nil
	}
	return DecodeStringValueTag(tagNum, contents)
}

// EncodeBERUTF8String encodes a UTF8String under the caller's BER encode
// options. Strict encoding rejects invalid UTF-8, permanently reserved
// noncharacters, and forbidden code-extension controls with ErrInvalidValue
// (ITU-T X.690 (02/2021) §8.23.10; ISO/IEC 10646:2003 §§7 a), 8, 15).
// Explicit constraint tolerance preserves the octets and records each violation.
func EncodeBERUTF8String(v string, options ...EncodeOption) ([]byte, error) {
	contents := []byte(v)
	if validUTF8Contents(contents) && len(options) != 0 {
		if _, ok := options[0].(generatedEncodeMarker); ok {
			// Generated callers validate options once at entry; skip O(depth)
			// path-slice rescans for valid UTF8String leaves in recursive types.
			return EncodeTLV(tag.Tag{Class: tag.ClassUniversal, Number: tag.TagUTF8String}, contents)
		}
	}
	config, err := encodeOptions(options)
	if err != nil {
		return nil, err
	}
	if !validUTF8Contents(contents) {
		if !config.tolerant {
			if !validStringControls(tag.TagUTF8String, v) {
				return nil, invalidStringControl(tag.TagUTF8String)
			}
			return nil, fmt.Errorf("%w: UTF8String is not shortest-form UTF-8 scalar text", ErrInvalidValue)
		}
		path := qualifyConstraintPath(options, "")
		var controls stringControlState
		for offset := 0; offset < len(v); {
			r, size := utf8.DecodeRuneInString(v[offset:])
			forbiddenControl := controls.consume(tag.TagUTF8String, r)
			noncharacter := isUnicodeNoncharacter(r)
			if r == utf8.RuneError && size == 1 || noncharacter || forbiddenControl {
				location := offset
				rule := "UTF8String shortest-form UTF-8 scalar text (X.690 (02/2021) §8.23.10)"
				ruleRef := RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.23.10"}
				if noncharacter {
					rule = unicodeNoncharacterConstraint
					ruleRef = unicodeNoncharacterRule()
				}
				if forbiddenControl {
					rule = stringControlConstraint(tag.TagUTF8String)
					ruleRef = RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.23.10"}
				}
				if err := config.violations.appendWithJournal(Violation{
					Path:          path,
					Rule:          ruleRef,
					Constraint:    rule,
					ObservedValue: fmt.Sprintf("%02x", v[offset]),
					OctetOffset:   &location,
					scope:         config.reportScope,
				}, DiagnosticLimits{}, config.reportJournal); err != nil {
					return nil, err
				}
			}
			offset += size
		}
	}
	return EncodeTLV(tag.Tag{Class: tag.ClassUniversal, Number: tag.TagUTF8String}, contents)
}

// CheckEncodedIA5Controls enforces the X.690 (02/2021) §8.23.5.3 prohibition on
// explicit ISO/IEC 2022 escape sequences in IA5String independently of the
// generated per-octet repertoire and FROM checks.
func CheckEncodedIA5Controls(options []EncodeOption, path, value string) error {
	if validStringControls(tag.TagIA5String, value) && len(options) != 0 {
		if _, ok := options[0].(generatedEncodeMarker); ok {
			return nil
		}
	}
	config, err := encodeOptions(options)
	if err != nil {
		return err
	}
	if validStringControls(tag.TagIA5String, value) {
		return nil
	}
	if !config.tolerant {
		return invalidStringControl(tag.TagIA5String)
	}
	fullPath := qualifyConstraintPath(options, path)
	var controls stringControlState
	for offset := 0; offset < len(value); offset++ {
		if controls.consume(tag.TagIA5String, rune(value[offset])) {
			location := offset
			if err := config.violations.appendWithJournal(Violation{
				Path:          fullPath,
				Rule:          RuleRef{Document: "ITU-T X.690", Edition: "02/2021", Clause: "8.23.5.3"},
				Constraint:    stringControlConstraint(tag.TagIA5String),
				ObservedValue: fmt.Sprintf("%02x", value[offset]),
				OctetOffset:   &location,
				scope:         config.reportScope,
			}, DiagnosticLimits{}, config.reportJournal); err != nil {
				return err
			}
		}
	}
	return nil
}
