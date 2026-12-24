// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/work.go; SHA-256 39700a4d87897bb01ac16c5e278b1f84b8fd906e921e003a222bead2155f7774.
package ber

import (
	"bytes"
	"fmt"
	"unsafe"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// ValidateBEREncodedElement checks that caller-supplied open-type bytes hold
// exactly one complete value. An end-of-contents marker is not a value.
// Encoding uses input-sized limits so a decoded value can be emitted again.
// ITU-T X.690 (02/2021) §§8.1.5, 8.15.
func ValidateBEREncodedElement(data []byte) error {
	bound := max(1, len(data))
	config := decodeConfig{
		limits:      DecodeLimits{MaxDepth: bound, MaxElements: bound, MaxWork: bound, MaxRealDecimalDigits: bound},
		diagnostics: DefaultDiagnosticLimits(),
	}
	return validateBERElementConfig(data, config, opaqueEncodeConfig{}, nil, false)
}

// ValidateBERElement checks exactly one complete BER value, including universal
// contents and recursive string segment rules, with a single linear scan.
// For TIME, DATE, TIME-OF-DAY, DATE-TIME, DURATION, OID-IRI and RELATIVE-OID-IRI,
// generic BER and DER validation check only the primitive form (X.690
// §§8.21–8.22, 8.26). The shipped modules do not use these types.
// X.690 (02/2021) §§8.1.3 and 8.7 permit indefinite constructed values;
// the limits are operational safeguards, not restrictions in X.690.
// Wire failures wrap their original cause in an ElementError; invalid options
// are rejected before input inspection and have no element location.
// Tolerant preflight also reports malformed opaque strings. A later typed
// decoder qualifies the same report with its schema path instead of duplicating it.
func ValidateBERElement(data []byte, options ...DecodeOption) error {
	return validateBERElement(data, options, false)
}

func validateBERElement(data []byte, options []DecodeOption, deferAlphabet bool) error {
	config, err := decodeOptions(options)
	if err != nil {
		return err
	}
	return validateBERElementConfig(data, config, opaqueEncodeConfig{}, options, deferAlphabet)
}

func validateBERElementConfig(data []byte, config decodeConfig, opaque opaqueEncodeConfig, options []DecodeOption, deferAlphabet bool) (returnErr error) {
	if config.form != nil && config.generatedMode == generatedModeProof && !config.form.hasFlag(formFlagLightActive) {
		config.form.setFlag(formFlagProofNeeded)
	}
	if config.form != nil && config.form.rootLen == 0 && len(data) != 0 {
		config.form.setRootInput(data)
	}
	var detachedContext *generatedDecodeOption
	skipProbeCheck := false
	if len(options) == 1 {
		switch opt := options[0].(type) {
		case berFormOption:
			skipProbeCheck = true
		case *generatedDecodeOption:
			skipProbeCheck = true
			if opt != nil && !opt.light && opt.source != nil {
				if _, within := berSubsliceOffset(opt.source.owned, data); within {
					if !opt.source.validElement(data) {
						return fmt.Errorf("%w: generated BER child is not a validated element", ErrInvalidValue)
					}
					if config.limits == opt.source.limits && opt.source.matchesValidated(data) && (deferAlphabet || !opt.source.hasDeferredAlphabet) {
						return nil
					}
				} else {
					detachedContext = opt
				}
			}
		}
	} else if len(options) != 0 {
		if context, ok := options[0].(*generatedDecodeOption); ok && context != nil && !context.light && context.source != nil {
			if _, within := berSubsliceOffset(context.source.owned, data); within {
				if !context.source.validElement(data) {
					return fmt.Errorf("%w: generated BER child is not a validated element", ErrInvalidValue)
				}
			} else {
				detachedContext = context
			}
		}
	}
	if !skipProbeCheck && len(options) != 0 {
		probeOptions := options
		for _, option := range options {
			if _, diagnostic := option.(diagnosticChildOption); diagnostic {
				probeOptions = expandGeneratedDecodeOptions(options)
				break
			}
		}
		if len(probeOptions) != 0 {
			if probe, ok := probeOptions[0].(preflightProbeOption); ok && probe.state != nil && probe.state.active {
				return nil
			}
		}
	}
	limits := config.limits
	// Fast path for a single canonical primitive element or a flat canonical
	// SEQUENCE/SET/tagged-constructed element whose direct children are all
	// single-byte-tag short-length canonical primitives needing no universal
	// content scan (non-universal primitive, primitive OCTET STRING, or empty
	// NULL). Handles light mode, small (<=255 B) proof roots, and small (<=63 B)
	// reconstructed proof children without frame-stack or defer overhead.
	if len(data) >= 2 && len(data) <= limits.MaxWork && limits.MaxElements >= 1 && limits.MaxDepth >= 1 &&
		data[0]&0x1f != 0x1f && data[1] < 0x80 && int(data[1]) == len(data)-2 {
		if data[0]&0x20 == 0 &&
			(data[0]&0xc0 != 0 || data[0] == tag.TagOctetString || (data[0] == tag.TagNull && data[1] == 0)) {
			if detachedContext == nil {
				needsProof := config.form != nil && config.form.proofOwned() != nil && (len(options) == 0 || !isGeneratedDecodeContext(options[0]))
				if !needsProof {
					if config.form != nil && sameBERSlice(config.form.rootInputSlice(), data) {
						config.form.setFlag(formFlagPreflightValidated)
						if config.tolerant {
							config.form.setFlag(formFlagPreflightTolerant)
						} else {
							config.form.flags &^= formFlagPreflightTolerant
						}
					}
					return nil
				}
				if len(data) <= 0xff {
					proof := config.form.ensureProof()
					var tinyBuf []byte
					if proof.inlineBytes != nil {
						tinyBuf = proof.inlineBytes[:len(data)*2]
						clear(tinyBuf[len(data):])
					} else {
						tinyBuf = make([]byte, len(data)*2)
					}
					validated := tinyBuf[:len(data)]
					copy(validated, data)
					tinyBuf[len(data)] = uint8(len(data))
					proof.rootSource = validatedBERSource{
						owned:               data,
						validated:           validated,
						limits:              limits,
						hasDeferredAlphabet: deferAlphabet && config.form.hasDeferred(),
						hasTinySpans:        true,
					}
					if sameBERSlice(config.form.rootInputSlice(), data) {
						config.form.setFlag(formFlagPreflightValidated)
						if config.tolerant {
							config.form.setFlag(formFlagPreflightTolerant)
						} else {
							config.form.flags &^= formFlagPreflightTolerant
						}
					}
					return nil
				}
			} else if len(data) <= pooledSubByteMax {
				if form := detachedContext.formState(); form != nil && form.proof != nil && form.proof.pooled != nil {
					if sub := form.proof.pooled.allocSubProof(); sub != nil {
						tinyBuf := sub.bytes[:len(data)*2]
						clear(tinyBuf[len(data):])
						validated := tinyBuf[:len(data)]
						copy(validated, data)
						tinyBuf[len(data)] = uint8(len(data))
						var replay *ReplayState
						if detachedContext.source != nil {
							replay = detachedContext.source.replay
						}
						sub.source = validatedBERSource{
							owned:               data,
							validated:           validated,
							limits:              limits,
							hasDeferredAlphabet: deferAlphabet && config.form != nil && config.form.hasDeferred(),
							hasTinySpans:        true,
							replay:              replay,
						}
						form.proof.pending = &sub.source
						form.proof.pendingSub = sub
						return nil
					}
				}
			}
		} else if data[0]&0x20 != 0 && (data[0]&0xc0 != 0 || data[0] == 0x30 || data[0] == 0x31) {
			fastOK := true
			pos := 2
			elems := 1
			for pos < len(data) {
				if elems >= limits.MaxElements || len(data)-pos < 2 {
					fastOK = false
					break
				}
				b := data[pos]
				l := data[pos+1]
				if b&0x20 != 0 || b&0x1f == 0x1f || l >= 0x80 ||
					(b&0xc0 == 0 && b != tag.TagOctetString && (b != tag.TagNull || l != 0)) {
					fastOK = false
					break
				}
				step := 2 + int(l)
				if step > len(data)-pos {
					fastOK = false
					break
				}
				pos += step
				elems++
			}
			if fastOK {
				if detachedContext == nil {
					needsProof := config.form != nil && config.form.proofOwned() != nil && (len(options) == 0 || !isGeneratedDecodeContext(options[0]))
					if !needsProof {
						if config.form != nil && sameBERSlice(config.form.rootInputSlice(), data) {
							config.form.setFlag(formFlagPreflightValidated)
							if config.tolerant {
								config.form.setFlag(formFlagPreflightTolerant)
							} else {
								config.form.flags &^= formFlagPreflightTolerant
							}
						}
						return nil
					}
					if len(data) <= 0xff {
						proof := config.form.ensureProof()
						var tinyBuf []byte
						if proof.inlineBytes != nil {
							tinyBuf = proof.inlineBytes[:len(data)*2]
							clear(tinyBuf[len(data):])
						} else {
							tinyBuf = make([]byte, len(data)*2)
						}
						validated := tinyBuf[:len(data)]
						tinySpans := tinyBuf[len(data):]
						copy(validated, data)
						tinySpans[0] = uint8(len(data))
						for p := 2; p < len(data); {
							end := p + 2 + int(data[p+1])
							tinySpans[p] = uint8(end)
							p = end
						}
						proof.rootSource = validatedBERSource{
							owned:               data,
							validated:           validated,
							limits:              limits,
							hasDeferredAlphabet: deferAlphabet && config.form.hasDeferred(),
							hasTinySpans:        true,
						}
						if sameBERSlice(config.form.rootInputSlice(), data) {
							config.form.setFlag(formFlagPreflightValidated)
							if config.tolerant {
								config.form.setFlag(formFlagPreflightTolerant)
							} else {
								config.form.flags &^= formFlagPreflightTolerant
							}
						}
						return nil
					}
				} else if len(data) <= pooledSubByteMax {
					if form := detachedContext.formState(); form != nil && form.proof != nil && form.proof.pooled != nil {
						if sub := form.proof.pooled.allocSubProof(); sub != nil {
							tinyBuf := sub.bytes[:len(data)*2]
							validated := tinyBuf[:len(data)]
							tinySpans := tinyBuf[len(data):]
							clear(tinySpans)
							copy(validated, data)
							tinySpans[0] = uint8(len(data))
							for p := 2; p < len(data); {
								end := p + 2 + int(data[p+1])
								tinySpans[p] = uint8(end)
								p = end
							}
							var replay *ReplayState
							if detachedContext.source != nil {
								replay = detachedContext.source.replay
							}
							sub.source = validatedBERSource{
								owned:               data,
								validated:           validated,
								limits:              limits,
								hasDeferredAlphabet: deferAlphabet && config.form != nil && config.form.hasDeferred(),
								hasTinySpans:        true,
								replay:              replay,
							}
							form.proof.pending = &sub.source
							form.proof.pendingSub = sub
							return nil
						}
					}
				}
			}
		}
	}
	type frame struct {
		end              int
		indefinite       bool
		segmentTag       int
		associatedType   berAssociatedState
		unusedBits       int
		segmentOffset    int
		segmentIndex     int
		utf8Contents     *[]byte
		utf8Root         bool
		utf8Source       *byte
		restrictedRoot   bool
		restrictedSource *byte
		offset           int
		index            int
		nextChild        int
	}
	var spans map[int]int
	var shortSpans []uint16
	var tinyBuf []byte
	var tinySpans []uint8
	var pooledSub *berSubProof
	if detachedContext != nil || config.form != nil && config.form.proofOwned() != nil && (len(options) == 0 || !isGeneratedDecodeContext(options[0])) {
		if len(data) <= 0xff {
			if detachedContext != nil {
				if form := detachedContext.formState(); form != nil && form.proof != nil && form.proof.pooled != nil && len(data) <= pooledSubByteMax {
					if sub := form.proof.pooled.allocSubProof(); sub != nil {
						pooledSub = sub
						tinyBuf = sub.bytes[:len(data)*2]
						tinySpans = tinyBuf[len(data):]
						clear(tinySpans)
					}
				}
			} else if config.form != nil {
				proof := config.form.ensureProof()
				if proof.inlineBytes != nil {
					tinyBuf = proof.inlineBytes[:len(data)*2]
					tinySpans = tinyBuf[len(data):]
					clear(tinySpans)
				}
			}
			if tinyBuf == nil {
				tinyBuf = make([]byte, len(data)*2)
				tinySpans = tinyBuf[len(data):]
			}
		} else if len(data) <= 0xffff {
			shortSpans = make([]uint16, len(data))
		} else {
			spans = make(map[int]int)
		}
	}
	var initial [8]frame
	initial[0].end = len(data)
	stack := initial[:1]
	failureOffset, failureDepth, failureIndex := 0, 1, 0
	defer func() {
		if returnErr == nil {
			return
		}
		var indexes []int
		if failureDepth > 1 {
			// The sentinel and root frames have no child position in the path.
			for _, ancestor := range stack[2:failureDepth] {
				indexes = append(indexes, ancestor.index)
			}
			indexes = append(indexes, failureIndex)
		}
		returnErr = &ElementError{offset: failureOffset, childIndexes: indexes, cause: returnErr}
	}()
	if len(data) == 0 {
		return ErrTruncated
	}
	if len(data) > limits.MaxWork {
		return fmt.Errorf("%w: BER total-work limit exceeded", ErrResourceLimit)
	}

	pos, elements := 0, 0
	var restricted restrictedStringState
	restrictedActive := false
	currentChildIndexes := func(depth, index int) []int {
		if depth <= 1 {
			return nil
		}
		indexes := make([]int, 0, depth-1)
		for _, ancestor := range stack[2:depth] {
			indexes = append(indexes, ancestor.index)
		}
		return append(indexes, index)
	}
	opaqueReportPath := func(depth, index int) string {
		if !opaque.active {
			return ""
		}
		return resolveOpaqueEncodePath(opaque, currentChildIndexes(depth, index))
	}
	// X.690 (02/2021) §8.6.4.1: the final nested segment supplies
	// the unused-bit count of its containing BIT STRING segment.
	closeFrame := func() error {
		if len(stack) == 0 {
			return ErrInvalidLength
		}
		closed := stack[len(stack)-1]
		if len(stack) > 1 {
			if tinySpans != nil {
				tinySpans[closed.offset] = uint8(pos)
			} else if shortSpans != nil {
				shortSpans[closed.offset] = uint16(pos)
			} else if spans != nil {
				spans[closed.offset] = pos
			}
		}
		failureOffset, failureDepth, failureIndex = closed.offset, len(stack)-1, closed.index
		if closed.associatedType != berNoAssociatedType {
			if err := closed.associatedType.closeAssociated(closed.nextChild); err != nil {
				return err
			}
		}
		if closed.utf8Root && !validUTF8Contents(*closed.utf8Contents) {
			var elemStart *byte
			if closed.offset < len(data) {
				elemStart = &data[closed.offset]
			}
			if err := checkUTF8String(*closed.utf8Contents, closed.utf8Source, elemStart, config, options, opaqueReportPath(len(stack)-1, closed.index), true); err != nil {
				return err
			}
		}
		if closed.restrictedRoot {
			restrictedActive = false
			if err := restricted.finish(); err != nil {
				if isAlphabetString(restricted.number) {
					if deferAlphabet && config.form != nil {
						if err := deferAlphabetString(config, data, closed.offset, pos, closed.restrictedSource, restricted.number, currentChildIndexes(len(stack)-1, closed.index), qualifyConstraintPath(options, "")); err != nil {
							return err
						}
					} else if !config.tolerant {
						return err
					} else {
						budget := berWorkBudget{limits: config.limits, form: config.form}
						var reassembled []byte
						if _, _, segErr := decodeStringSegments(data[closed.offset:pos], restricted.number, 0, &budget, &reassembled); segErr != nil {
							return segErr
						}
						var elemStart *byte
						if closed.offset < len(data) {
							elemStart = &data[closed.offset]
						}
						if reportErr := checkAlphabetString(restricted.number, reassembled, closed.restrictedSource, elemStart, config, options, opaqueReportPath(len(stack)-1, closed.index), true); reportErr != nil {
							return reportErr
						}
					}
				} else {
					return err
				}
			}
		}
		stack = stack[:len(stack)-1]
		if len(stack) != 0 && stack[len(stack)-1].segmentTag == tag.TagBitString {
			stack[len(stack)-1].unusedBits = closed.unusedBits
			stack[len(stack)-1].segmentOffset = closed.offset
			stack[len(stack)-1].segmentIndex = closed.index
		}
		return nil
	}
	for len(stack) != 0 {
		parent := stack[len(stack)-1]
		failureOffset, failureDepth, failureIndex = pos, len(stack), parent.nextChild
		if pos == parent.end {
			if parent.indefinite {
				failureOffset, failureDepth, failureIndex = parent.offset, len(stack)-1, parent.index
				return ErrTruncated
			}
			if err := closeFrame(); err != nil {
				return err
			}
			continue
		}
		if pos < 0 || pos > parent.end {
			return ErrInvalidLength
		}
		if len(stack) == 1 && elements > 0 {
			return ErrExtraData
		}
		if parent.indefinite && parent.end-pos >= 2 && data[pos] == 0 && data[pos+1] == 0 {
			pos += 2
			if err := closeFrame(); err != nil {
				return err
			}
			continue
		}
		if parent.segmentTag == tag.TagBitString && parent.unusedBits != 0 {
			// X.690 (02/2021) §8.6.4: the previous segment, rather
			// than the next identifier, violates the octet-alignment rule.
			failureOffset, failureIndex = parent.segmentOffset, parent.segmentIndex
			return fmt.Errorf("%w: non-final BIT STRING segment has unused bits", ErrInvalidValue)
		}
		t, tagLen, err := DecodeTag(data[pos:parent.end])
		if err != nil {
			return err
		}
		if tagLen < 0 || tagLen > parent.end-pos {
			return ErrInvalidLength
		}
		length, indefinite, lenLen, err := DecodeLength(data[pos+tagLen : parent.end])
		if err != nil {
			return err
		}
		if lenLen < 0 || lenLen > parent.end-pos-tagLen {
			return ErrInvalidLength
		}
		if t.Class == tag.ClassUniversal && t.Number == 0 {
			return fmt.Errorf("%w: standalone BER end-of-contents", ErrInvalidTag)
		}
		if parent.segmentTag != 0 && (t.Class != tag.ClassUniversal || t.Number != parent.segmentTag) {
			return fmt.Errorf("%w: expected universal string segment tag %d, got %s", ErrInvalidTag, parent.segmentTag, t)
		}
		var associatedType berAssociatedState
		var implicitUniversal int
		// Ordinary elements have no associated-type grammar. Keep its component
		// checks off their path (X.690 (02/2021) §§8.17, 8.18, 8.24).
		if parent.associatedType != berNoAssociatedType || t.Constructed && t.Class == tag.ClassUniversal &&
			(t.Number == tag.TagExternal || t.Number == tag.TagEmbeddedPDV || t.Number == tag.TagCharacterString) {
			associatedType, implicitUniversal, err = parent.associatedType.stepAssociated(t, parent.nextChild, indefinite)
			if err != nil {
				return err
			}
			stack[len(stack)-1].associatedType = parent.associatedType
		}
		// Checked before either length branch, so an indefinite length
		// cannot carry a constructed primitive-only type past it.
		if err := checkUniversalForm(t); err != nil {
			return err
		}
		if elements >= limits.MaxElements {
			return fmt.Errorf("%w: BER element limit exceeded", ErrResourceLimit)
		}
		elements++
		// Each counted child consumes an element, bounding this index by
		// the checked MaxElements budget above.
		stack[len(stack)-1].nextChild++
		start := pos + tagLen + lenLen
		var contents []byte
		if !indefinite && length <= parent.end-start {
			contents = data[start : start+length]
		}
		markBERForm(config.form, t, data[pos+tagLen:start], indefinite, contents)
		// X.690 (02/2021) §§8.23.3, 8.23.10: UTF-8 characters may span
		// OCTET STRING fragments. Share one bounded concatenation across
		// nested fragments and validate it when the UTF8String closes.
		utf8Contents := parent.utf8Contents
		utf8Source := parent.utf8Source
		utf8Root := t.Constructed && t.Class == tag.ClassUniversal && t.Number == tag.TagUTF8String
		if utf8Root {
			utf8Contents = new([]byte)
			if start < len(data) {
				utf8Source = &data[start]
			}
		}
		restrictedRoot := t.Constructed && t.Class == tag.ClassUniversal && isCheckedRestrictedString(t.Number)
		var restrictedSource *byte
		if restrictedRoot {
			restricted = restrictedStringState{number: t.Number}
			restrictedActive = true
			if start < len(data) {
				restrictedSource = &data[start]
			}
		}

		segmentTag := berSegmentTag(t)
		if implicitUniversal == tag.TagOctetString || implicitUniversal == tag.TagBitString {
			segmentTag = implicitUniversal
		}
		if indefinite {
			if config.form != nil && !config.form.hasFlag(formFlagLightActive) && config.generatedMode != generatedModeLight {
				config.form.setFlag(formFlagProofNeeded)
			}
			if !t.Constructed {
				return fmt.Errorf("%w: indefinite length used with primitive tag %s", ErrInvalidLength, t)
			}
			if len(stack) > limits.MaxDepth {
				return fmt.Errorf("%w: BER nesting depth exceeded", ErrResourceLimit)
			}
			stack = append(stack, frame{end: parent.end, indefinite: true, segmentTag: segmentTag, associatedType: associatedType, utf8Contents: utf8Contents, utf8Root: utf8Root, utf8Source: utf8Source, restrictedRoot: restrictedRoot, restrictedSource: restrictedSource, offset: pos, index: parent.nextChild})
			pos = start
			continue
		}
		if start > parent.end {
			return ErrTruncated
		}
		if length > parent.end-start {
			return ErrTruncated
		}
		end := start + length
		if implicitUniversal != 0 && !t.Constructed {
			if err := validateBERUniversalContents(implicitUniversal, data[start:end], limits.MaxRealDecimalDigits); err != nil {
				return err
			}
		}
		if !t.Constructed && t.Class == tag.ClassUniversal {
			if t.Number == tag.TagUTF8String {
				if !validUTF8Contents(data[start:end]) {
					var source *byte
					if start < end {
						source = &data[start]
					}
					if err := checkUTF8String(data[start:end], source, &data[pos], config, options, opaqueReportPath(len(stack), parent.nextChild), true); err != nil {
						return err
					}
				}
			} else if isCheckedRestrictedString(t.Number) {
				if isAlphabetString(t.Number) {
					if err := validateRestrictedStringContents(t.Number, data[start:end]); err != nil {
						var source *byte
						if start < end {
							source = &data[start]
						}
						if deferAlphabet && config.form != nil {
							if err := deferAlphabetString(config, data, pos, end, source, t.Number, currentChildIndexes(len(stack), parent.nextChild), qualifyConstraintPath(options, "")); err != nil {
								return err
							}
						} else if err := checkAlphabetString(t.Number, data[start:end], source, &data[pos], config, options, opaqueReportPath(len(stack), parent.nextChild), true); err != nil {
							return err
						}
					}
				} else if err := validateRestrictedStringContents(t.Number, data[start:end]); err != nil {
					return err
				}
			}
			if utf8Contents != nil {
				*utf8Contents = append(*utf8Contents, data[start:end]...)
			}
			if restrictedActive {
				restricted.consume(data[start:end])
			}
			if err := validateBERUniversalContents(t.Number, data[start:end], limits.MaxRealDecimalDigits); err != nil {
				return err
			}
			if parent.segmentTag == tag.TagBitString {
				stack[len(stack)-1].unusedBits = int(data[start])
				stack[len(stack)-1].segmentOffset = pos
				stack[len(stack)-1].segmentIndex = parent.nextChild
			}
		}
		if t.Constructed {
			// A chain becomes cheaper with a proof after eight constructed
			// levels. Shallow definite values keep ordinary nested checks.
			if config.form != nil && !config.form.hasFlag(formFlagLightActive) && config.generatedMode != generatedModeLight && len(stack) > 8 {
				config.form.setFlag(formFlagProofNeeded)
			}
			if len(stack) > limits.MaxDepth {
				return fmt.Errorf("%w: BER nesting depth exceeded", ErrResourceLimit)
			}
			stack = append(stack, frame{end: end, segmentTag: segmentTag, associatedType: associatedType, utf8Contents: utf8Contents, utf8Root: utf8Root, utf8Source: utf8Source, restrictedRoot: restrictedRoot, restrictedSource: restrictedSource, offset: pos, index: parent.nextChild})
			pos = start
		} else {
			if tinySpans != nil {
				tinySpans[pos] = uint8(end)
			} else if shortSpans != nil {
				shortSpans[pos] = uint16(end)
			} else if spans != nil {
				spans[pos] = end
			}
			pos = end
		}
	}
	if pos != len(data) {
		return ErrExtraData
	}
	if spans != nil || shortSpans != nil || tinySpans != nil {
		var validated []byte
		if tinySpans != nil {
			validated = tinyBuf[:len(data)]
			copy(validated, data)
		} else {
			validated = append([]byte(nil), data...)
		}
		var shortPtr *uint16
		if len(shortSpans) != 0 {
			shortPtr = unsafe.SliceData(shortSpans)
		}
		hasDeferred := deferAlphabet && config.form != nil && config.form.hasDeferred()
		if detachedContext != nil {
			var replay *ReplayState
			if detachedContext.source != nil {
				replay = detachedContext.source.replay
			}
			var pending *validatedBERSource
			if pooledSub != nil {
				pooledSub.source = validatedBERSource{
					owned:               data,
					validated:           validated,
					limits:              limits,
					hasDeferredAlphabet: hasDeferred,
					spans:               spans,
					shortSpansPtr:       shortPtr,
					hasTinySpans:        tinySpans != nil,
					replay:              replay,
				}
				pending = &pooledSub.source
			} else {
				pending = &validatedBERSource{
					owned:               data,
					validated:           validated,
					limits:              limits,
					hasDeferredAlphabet: hasDeferred,
					spans:               spans,
					shortSpansPtr:       shortPtr,
					hasTinySpans:        tinySpans != nil,
					replay:              replay,
				}
			}
			if form := detachedContext.formState(); form != nil {
				proof := form.ensureProof()
				proof.pending = pending
				proof.pendingSub = pooledSub
			}
		} else {
			proof := config.form.ensureProof()
			proof.rootSource = validatedBERSource{
				owned:               data,
				validated:           validated,
				limits:              limits,
				hasDeferredAlphabet: hasDeferred,
				spans:               spans,
				shortSpansPtr:       shortPtr,
				hasTinySpans:        tinySpans != nil,
			}
		}
	}
	if config.form != nil && sameBERSlice(config.form.rootInputSlice(), data) {
		config.form.setFlag(formFlagPreflightValidated)
		if config.tolerant {
			config.form.setFlag(formFlagPreflightTolerant)
		} else {
			config.form.flags &^= formFlagPreflightTolerant
		}
	}
	return nil
}

// X.690 (02/2021) §§8.6.4.1, 8.7.3.2, 8.23.3: restricted
// character strings are implicitly tagged OCTET STRINGs; their segments
// retain universal tag 4, while BIT STRING segments retain tag 3.
func berSegmentTag(t tag.Tag) int {
	if t.Class != tag.ClassUniversal || !t.Constructed {
		return 0
	}
	switch t.Number {
	case tag.TagBitString:
		return tag.TagBitString
	case tag.TagOctetString, tag.TagObjectDesc, tag.TagUTF8String,
		tag.TagNumericString, tag.TagPrintableString, tag.TagT61String,
		tag.TagVideotexString, tag.TagIA5String, tag.TagGraphicString,
		tag.TagVisibleString, tag.TagGeneralString, tag.TagUniversalString,
		tag.TagBMPString, tag.TagUTCTime, tag.TagGeneralizedTime:
		return tag.TagOctetString
	}
	return 0
}

func validateBERUniversalContents(number int, contents []byte, maxRealDecimalDigits int) error {
	// X.690 (02/2021) §§8.2.1, 8.3.2, 8.4, 8.5, 8.6.2, 8.8.2,
	// 8.19.2, 8.20.2. BER permits non-ff TRUE and arbitrary unused bits.
	switch number {
	case tag.TagBoolean:
		if len(contents) != 1 {
			return fmt.Errorf("%w: BOOLEAN requires exactly one contents octet", ErrInvalidValue)
		}
	case tag.TagNull:
		if len(contents) != 0 {
			return fmt.Errorf("%w: NULL requires empty contents", ErrInvalidValue)
		}
	case tag.TagReal:
		// X.690 (02/2021) §8.5 permits every BER representation;
		// the DER-only normalization of §11.3 is not applied here.
		return validateBERRealContents(contents, maxRealDecimalDigits)
	case tag.TagInteger, tag.TagEnumerated:
		return validateMinimalIntegerContents(contents)
	case tag.TagBitString:
		return validatePrimitiveBitStringContents(contents)
	case tag.TagObjectID, tag.TagRelativeOID:
		// Validate the base-128 spelling, without a uint64 arc ceiling.
		if err := validateBase128Subidentifiers(contents); err != nil {
			return fmt.Errorf("%w: universal tag %d: %s", ErrInvalidValue, number, err)
		}
	}
	return nil
}

// validateBERRealContents checks X.690 (02/2021) §8.5 without constructing a
// numeric value. Decimal forms follow the same lexical rules as the decoder;
// DER normalization in §11.3 does not apply to BER.
func validateBERRealContents(value []byte, maxRealDecimalDigits int) error {
	if len(value) == 0 {
		return nil
	} // §8.5.2: zero
	info := value[0]
	if info&0xc0 == 0x40 {
		if len(value) != 1 || info > 0x43 {
			return fmt.Errorf("%w: invalid REAL special value", ErrInvalidValue)
		} // §8.5.9
		return nil
	}
	if info&0x80 != 0 {
		if info&0x30 == 0x30 {
			return fmt.Errorf("%w: reserved REAL binary base", ErrInvalidValue)
		} // §8.5.7.2
		expLen := [...]int{1, 2, 3, 0}[info&3]
		body := value[1:]
		if info&3 == 3 {
			if len(body) == 0 {
				return fmt.Errorf("%w: REAL exponent length truncated", ErrTruncated)
			}
			expLen = int(body[0])
			body = body[1:]
			if expLen == 0 {
				return fmt.Errorf("%w: REAL exponent length is zero", ErrInvalidValue)
			}
		}
		if expLen >= len(body) {
			return fmt.Errorf("%w: REAL exponent or mantissa truncated", ErrTruncated)
		}
		exponent := body[:expLen]
		// §8.5.7.4 d): the long-form exponent's first nine bits differ.
		if info&3 == 3 && expLen > 1 && (exponent[0] == 0 && exponent[1]&0x80 == 0 || exponent[0] == 0xff && exponent[1]&0x80 != 0) {
			return fmt.Errorf("%w: REAL long exponent violates the first-nine-bits rule", ErrInvalidValue)
		}
		for _, b := range body[expLen:] {
			if b != 0 {
				return nil
			}
		}
		return fmt.Errorf("%w: REAL mantissa is zero", ErrInvalidValue)
	}
	// §8.5.8: only NR1, NR2 and NR3 decimal forms are assigned.
	if info < 1 || info > 3 {
		return fmt.Errorf("%w: reserved REAL decimal form %d", ErrInvalidValue, info)
	}
	if err := checkRealDecimalDigits(value, maxRealDecimalDigits); err != nil {
		return err
	}
	text := value[1:]
	for len(text) > 0 && text[0] == ' ' {
		text = text[1:]
	}
	if len(text) > 0 && (text[0] == '+' || text[0] == '-') {
		text = text[1:]
	}
	digits, nonzero, mark, exp := false, false, false, false
	expDigits, expNonzero, expPlus, expSign := false, false, false, false
	for _, b := range text {
		if expSign {
			expSign = false
			if b == '+' || b == '-' {
				expPlus = b == '+'
				continue
			}
		}
		if b >= '0' && b <= '9' {
			if exp {
				expDigits = true
				expNonzero = expNonzero || b != '0'
			} else {
				digits = true
				nonzero = nonzero || b != '0'
			}
			continue
		}
		if !exp && info >= 2 && !mark && (b == '.' || b == ',') {
			mark = true
			continue
		}
		if !exp && info == 3 && mark && (b == 'E' || b == 'e') {
			exp, expSign = true, true
			continue
		}
		return fmt.Errorf("%w: invalid REAL decimal form", ErrInvalidValue)
	}
	if !digits || !nonzero || info >= 2 && !mark || info == 3 && (!exp || !expDigits || !expNonzero && !expPlus) {
		return fmt.Errorf("%w: invalid REAL decimal form", ErrInvalidValue)
	}
	return nil
}

// checkUniversalForm rejects a universal type in the form X.690 (02/2021)
// forbids for it. BOOLEAN (§8.2.1), INTEGER (§8.3.1), ENUMERATED (§8.4),
// REAL (§8.5.1), NULL (§8.8.1), OBJECT IDENTIFIER (§8.19.1), RELATIVE-OID
// (§8.20.1), the OID and relative OID IRI types (§§8.21.1, 8.22.1) and TIME,
// DATE, TIME-OF-DAY, DATE-TIME and DURATION (§§8.26.1.1–8.26.5.1) are
// primitive. SEQUENCE and SEQUENCE OF (§§8.9.1, 8.10.1), SET and SET OF
// (§§8.11.1, 8.12.1), EMBEDDED PDV (§8.17.1), EXTERNAL (§8.18.1) and
// CHARACTER STRING (§8.24.1) are encoded as sequences, so constructed.
// validateDERUniversalValue applies the same forms.
func checkUniversalForm(t tag.Tag) error {
	if t.Class != tag.ClassUniversal {
		return nil
	}
	switch t.Number {
	case tag.TagBoolean, tag.TagInteger, tag.TagEnumerated, tag.TagReal,
		tag.TagNull, tag.TagObjectID, tag.TagRelativeOID, tag.TagOIDIRI,
		tag.TagRelativeOIDIRI, tag.TagTime, tag.TagDate, tag.TagTimeOfDay,
		tag.TagDateTime, tag.TagDuration:
		if t.Constructed {
			return fmt.Errorf("%w: X.690 (02/2021) requires primitive universal tag %d", ErrInvalidTag, t.Number)
		}
	case tag.TagSequence, tag.TagSet, tag.TagExternal, tag.TagEmbeddedPDV,
		tag.TagCharacterString:
		if !t.Constructed {
			return fmt.Errorf("%w: X.690 (02/2021) requires constructed universal tag %d", ErrInvalidTag, t.Number)
		}
	}
	return nil
}

// markBERForm records, on a decode that tracks BER forms, one element whose
// valid BER form the DER encoder would change. lengthOctets are the element's
// length octets; contents are its contents octets when the length is definite
// and within the input, else nil. The checks read only this element, so the
// whole-element scanner and every typed decoder share them.
func markBERForm(form *berFormState, t tag.Tag, lengthOctets []byte, indefinite bool, contents []byte) {
	if form == nil || form.hasFlag(formFlagPreserve) {
		return
	}
	// X.690 (02/2021) §§8.1.3, 10.1: BER permits indefinite and
	// nonminimal definite lengths; DER uses the shortest definite form.
	if indefinite || len(lengthOctets) > 1 &&
		(lengthOctets[1] == 0 || len(lengthOctets) == 2 && lengthOctets[1] < 0x80) {
		form.markPreserve()
		return
	}
	if t.Class != tag.ClassUniversal {
		return
	}
	// X.690 (02/2021) §§8.2.1, 8.6.2, 8.7.3,
	// 10.2, 11.1–11.2: these BER values have a different DER form.
	switch t.Number {
	case tag.TagBitString, tag.TagOctetString, tag.TagObjectDesc,
		tag.TagUTF8String, tag.TagNumericString, tag.TagPrintableString,
		tag.TagT61String, tag.TagVideotexString, tag.TagIA5String,
		tag.TagGraphicString, tag.TagVisibleString, tag.TagGeneralString,
		tag.TagUniversalString, tag.TagBMPString:
		if t.Constructed {
			form.markPreserve()
		} else if t.Number == tag.TagBitString && len(contents) > 1 && contents[0] <= 7 &&
			contents[len(contents)-1]&byte((1<<contents[0])-1) != 0 {
			// X.690 (02/2021) §§8.6.2.2, 11.2.1: retain BER padding
			// separately from the clean abstract value.
			form.markPreserve()
		}
	case tag.TagBoolean:
		if !t.Constructed && len(contents) == 1 && contents[0] != 0 && contents[0] != 0xff {
			form.markPreserve()
		}
	case tag.TagUTCTime, tag.TagGeneralizedTime:
		// The decoded value keeps any X.680 (02/2021) §46.3/§47.3 lexical
		// form, so only the constructed form (X.690 (02/2021) §8.23.6) needs
		// the original element.
		if t.Constructed {
			form.markPreserve()
		}
	case tag.TagReal:
		if !t.Constructed && contents != nil {
			if len(contents) != 0 && contents[0]&0xc0 == 0 {
				// X.690 (02/2021) §11.3.2: the decimal DER form is
				// identifiable from its spelling, before bigint conversion.
				// The typed decoder validates the numeric value separately.
				if !canonicalDecimalRealContents(contents) {
					form.markPreserve()
				}
				break
			}
			if decoded, decodeErr := decodeRealContents(contents); decodeErr == nil {
				if canonical, encodeErr := EncodeRealValue(decoded); encodeErr != nil || !bytes.Equal(contents, canonical) {
					form.markPreserve()
				}
			}
		}
	}
}
