// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/generated_context_test.go; SHA-256 7b089dedd73428717733b122e0dfc19644d1dd173d87266d885cb0a8b6f9e3e2.
package ber

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

func TestGeneratedDecodeContextBindsExactValidatedElements(t *testing.T) {
	input := []byte{0x30, 0x06, 0x04, 0x01, 0x41, 0x04, 0x01, 0x42}
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	copied, err := OwnGeneratedBERInput(input, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(copied, options...); err != nil {
		t.Fatal(err)
	}
	owned, contextOptions, err := PrepareGeneratedBERInput(copied, options)
	if err != nil {
		t.Fatal(err)
	}
	input[4] = 0x43
	if !bytes.Equal(owned, []byte{0x30, 0x06, 0x04, 0x01, 0x41, 0x04, 0x01, 0x42}) {
		t.Fatalf("owned input changed with caller's buffer: %x", owned)
	}
	child := ChildDecodeOptions(contextOptions, "field")
	if err := ValidateBERElement(owned[2:5], child...); err != nil {
		t.Fatalf("validated child rejected: %v", err)
	}
	if err := ValidateBERElement(owned[3:5], child...); err == nil {
		t.Fatal("interior primitive bytes accepted as a validated element")
	}
	if err := ValidateBERElement(owned[2:4], child...); err == nil {
		t.Fatal("truncated child accepted as a validated element")
	}
	if err := ValidateBERElement(owned[5:8], child...); err != nil {
		t.Fatalf("second validated child rejected: %v", err)
	}
	if err := ValidateBERElement(owned[2:5], ChildDecodeContext(contextOptions, "bad.path")); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("invalid context path = %v", err)
	}
	indexOption := ChildDecodeIndexContext(contextOptions, 7)
	if err := CheckDecodedLength([]DecodeOption{indexOption}, "field", "SIZE (2)", 1); err == nil || err.(*ValidationError).Path != "element[7].field" {
		t.Fatalf("indexed path = %v", err)
	}
	primitiveWithTLV := []byte{0x30, 0x04, 0x04, 0x02, 0x05, 0x00}
	otherOptions := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	otherCopied, err := OwnGeneratedBERInput(primitiveWithTLV, otherOptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(otherCopied, otherOptions...); err != nil {
		t.Fatal(err)
	}
	otherOwned, otherContext, err := PrepareGeneratedBERInput(otherCopied, otherOptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(otherOwned[4:6], ChildDecodeOptions(otherContext, "field")...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("valid TLV inside primitive contents = %v", err)
	}
}

func TestGeneratedDecodeContextValidatesItsOwnedInput(t *testing.T) {
	input := []byte{0x30, 0x03, 0x04, 0x01, 'A'}
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput(input, options)
	if err != nil {
		t.Fatal(err)
	}
	input[4] = 'B'
	if err := ValidateBERElement(owned, options...); err != nil {
		t.Fatal(err)
	}
	prepared, contextOptions, err := PrepareGeneratedBERInput(owned, options)
	if err != nil || !bytes.Equal(prepared, []byte{0x30, 0x03, 0x04, 0x01, 'A'}) {
		t.Fatalf("prepared input = %x, %v", prepared, err)
	}
	if &prepared[0] != &owned[0] {
		t.Fatal("preparation copied the already validated buffer")
	}
	source := contextOptions[0].(*generatedDecodeOption).source
	if !bytes.Equal(source.validated, prepared) || &source.validated[0] == &prepared[0] {
		t.Fatal("validation proof does not own a private copy")
	}
	if err := ValidateBERElement(prepared[2:], ChildDecodeContext(contextOptions, "data")); err != nil {
		t.Fatalf("child lost its validated span: %v", err)
	}
}

func TestGeneratedDecodeContextRevalidatesChangedValidContents(t *testing.T) {
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput([]byte{0x30, 0x03, 0x04, 0x01, 'A'}, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(owned, options...); err != nil {
		t.Fatal(err)
	}
	owned[4] = 'B'
	prepared, context, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(prepared, []byte{0x30, 0x03, 0x04, 0x01, 'B'}) {
		t.Fatalf("prepared input = %x", prepared)
	}
	if err := ValidateBERElement(prepared[2:], ChildDecodeContext(context, "data")); err != nil {
		t.Fatalf("revalidated child = %v", err)
	}
	if !bytes.Equal(context[0].(*generatedDecodeOption).source.validated, prepared) {
		t.Fatal("new proof does not cover changed contents")
	}
}

func TestGeneratedDecodeContextSpanBoundaries(t *testing.T) {
	for _, size := range []int{65535, 65536} {
		child, err := EncodeOctetString(bytes.Repeat([]byte{'A'}, size-8))
		if err != nil {
			t.Fatal(err)
		}
		wire, err := EncodeSequence(child)
		if err != nil || len(wire) != size {
			t.Fatalf("size %d: encoded length %d, %v", size, len(wire), err)
		}
		options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
		owned, err := OwnGeneratedBERInput(wire, options)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateBERElement(owned, options...); err != nil {
			t.Fatal(err)
		}
		owned, options, err = PrepareGeneratedBERInput(owned, options)
		if err != nil {
			t.Fatal(err)
		}
		_, _, contents, err := DecodeTLV(owned, options...)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateBERElement(contents, ChildDecodeContext(options, "data")); err != nil {
			t.Fatalf("size %d: validated child rejected: %v", size, err)
		}
	}
}

func TestGeneratedDecodeContextRejectsOversizedInputBeforeCopy(t *testing.T) {
	input := []byte{0x30, 0x03, 0x04, 0x01, 'A'}
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting(), WithDecodeLimits(DecodeLimits{MaxWork: 4})})
	owned, err := OwnGeneratedBERInput(input, options)
	if err != nil || &owned[0] != &input[0] {
		t.Fatalf("oversized input copied: %v", err)
	}
	if err := ValidateBERElement(owned, options...); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("oversized input = %v, want resource limit", err)
	}
}

func TestGeneratedDecodeContextChecksReconstructedUniversalTag(t *testing.T) {
	original := []byte{0x80, 0x02, 0x00, 0x00}
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput(original, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(owned, options...); err != nil {
		t.Fatal(err)
	}
	_, contextOptions, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	reconstructed := []byte{0x01, 0x02, 0x00, 0x00}
	if err := ValidateBERElement(reconstructed, contextOptions...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("reconstructed BOOLEAN = %v, want invalid contents", err)
	}
	if err := ValidateBERElement(reconstructed, options...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("original entry = %v, want invalid contents", err)
	}
}

func TestGeneratedDecodeContextKeepsReceivedOctetsSeparateFromValues(t *testing.T) {
	for _, test := range []struct {
		name   string
		wire   []byte
		decode func([]byte, []DecodeOption) ([]byte, error)
	}{
		{name: "implicit octet string", wire: []byte{0x80, 0x02, 'A', 'B'}, decode: func(value []byte, options []DecodeOption) ([]byte, error) {
			return DecodeImplicitOctetStringValue(false, value, options...)
		}},
		{name: "implicit bit string", wire: []byte{0x80, 0x02, 0, 0x80}, decode: func(value []byte, options []DecodeOption) ([]byte, error) {
			decoded, _, err := DecodeImplicitBitStringValue(false, value, options...)
			return decoded, err
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
			owned, err := OwnGeneratedBERInput(test.wire, options)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateBERElement(owned, options...); err != nil {
				t.Fatal(err)
			}
			owned, options, err = PrepareGeneratedBERInput(owned, options)
			if err != nil {
				t.Fatal(err)
			}
			_, _, contents, err := DecodeTLV(owned, options...)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := test.decode(contents, options)
			if err != nil {
				t.Fatal(err)
			}
			original := bytes.Clone(owned)
			decoded[0] ^= 0xff
			if !bytes.Equal(owned, original) {
				t.Fatalf("decoded value changed retained BER: %x, want %x", owned, original)
			}
		})
	}
}

func TestGeneratedDecodeContextUsesRecordedIndefiniteBoundaries(t *testing.T) {
	wire := []byte{0x30, 0x80, 0x30, 0x80, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00}
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	copied, err := OwnGeneratedBERInput(wire, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(copied, options...); err != nil {
		t.Fatal(err)
	}
	owned, contextOptions, err := PrepareGeneratedBERInput(copied, options)
	if err != nil {
		t.Fatal(err)
	}
	_, total, outerContents, err := DecodeTLV(owned, contextOptions...)
	if err != nil || total != len(owned) {
		t.Fatalf("outer = %d, %v", total, err)
	}
	_, total, innerContents, err := DecodeTLV(outerContents, contextOptions...)
	if err != nil || total != len(outerContents) {
		t.Fatalf("inner = %d, %v", total, err)
	}
	_, total, _, err = DecodeTLV(innerContents, contextOptions...)
	if err != nil || total != len(innerContents) {
		t.Fatalf("leaf = %d, %v", total, err)
	}
}

func TestGeneratedDecodeContextRechecksIndefiniteTree(t *testing.T) {
	wire := nestedIndefiniteBER(4)
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput(wire, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(owned, options...); err != nil {
		t.Fatal(err)
	}
	prepared, contextOptions, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	// Rechecking uses the current limits even after the earlier scan proved
	// this buffer valid. A recorded boundary cannot bypass a later limit.
	contextOptions[0].(*generatedDecodeOption).config.limits.MaxDepth = 1
	_, total, _, err := DecodeTLV(prepared, contextOptions...)
	if !errors.Is(err, ErrResourceLimit) || total != 0 {
		t.Fatalf("nested root = %d/%d, %v; want resource limit", total, len(prepared), err)
	}
}

func TestGeneratedDecodeContextRequiresCompletedValidation(t *testing.T) {
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	if _, _, err := PrepareGeneratedBERInput([]byte{0x05, 0x00}, options); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("unvalidated input = %v", err)
	}
	if err := ValidateBERElement([]byte{0x05, 0x00}, options...); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PrepareGeneratedBERInput([]byte{0x05, 0x00}, options); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("input not owned by the context = %v", err)
	}
	var zero generatedDecodeOption
	if err := ValidateBERElement([]byte{0x05, 0x00}, &zero); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("zero context = %v", err)
	}
	if _, err := OwnGeneratedBERInput([]byte{0x05, 0x00}, []DecodeOption{&zero}); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("zero context ownership = %v", err)
	}
}

func TestGeneratedAdaptiveProofOwnsWorkingInput(t *testing.T) {
	deep := []byte{0x05, 0x00}
	for range 10 {
		deep = append([]byte{0x30, byte(len(deep))}, deep...)
	}
	for _, test := range []struct {
		name string
		wire []byte
	}{
		{"root indefinite", []byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00}},
		{"nested indefinite", []byte{0x30, 0x06, 0x30, 0x80, 0x05, 0x00, 0x00, 0x00}},
		{"deep definite", deep},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := bytes.Clone(test.wire)
			options := TrackBERForm(nil)
			owned, err := OwnGeneratedBERInput(input, options)
			if err != nil {
				t.Fatal(err)
			}
			prepared, context, err := PrepareGeneratedBERInput(owned, options)
			if err != nil {
				t.Fatal(err)
			}
			ctx, ok := context[0].(*generatedDecodeOption)
			if len(context) != 1 || !ok || ctx == nil || ctx.light || ctx.source == nil {
				t.Fatal("adaptive mode did not engage the proof")
			}
			if sameBERSlice(input, prepared) {
				t.Fatal("proof retained the caller's mutable input")
			}
			input[len(input)-1] ^= 1
			if !bytes.Equal(prepared, test.wire) {
				t.Fatal("caller mutation changed the prepared input")
			}
		})
	}
}

func TestGeneratedProofRequiresFormTracker(t *testing.T) {
	_, err := OwnGeneratedBERInput([]byte{0x05, 0x00}, []DecodeOption{ForceGeneratedBERProofForTesting()})
	if !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("proof without form tracker = %v, want invalid value", err)
	}
}

func TestGeneratedProofEmptyInputReportsWireError(t *testing.T) {
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput(nil, options)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = PrepareGeneratedBERInput(owned, options)
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("empty proof input = %v, want truncated wire error", err)
	}
}

func TestGeneratedLightReplayDoesNotClaimReconstructedWireTag(t *testing.T) {
	options := TrackBERForm(nil)
	owned, err := OwnGeneratedBERInput([]byte{0x80, 0x01, 0x00}, options)
	if err != nil {
		t.Fatal(err)
	}
	_, options, err = PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	node := CaptureGeneratedBERReplay([]byte{0x01, 0x01, 0x00}, options)
	if node == nil || node.wireTagKnown {
		t.Fatalf("reconstructed IMPLICIT tag claimed to be received: %+v", node)
	}
}

func TestGeneratedLightChildPreflightMarkerAvoidsAllocations(t *testing.T) {
	options := TrackBERForm(nil)
	child := []DecodeOption{ChildDecodeContext(options, "field")}
	wire := []byte{0x05, 0x00}
	allocs := testing.AllocsPerRun(1000, func() {
		MarkPreflightTarget(child, "leaf", wire)
	})
	if allocs != 0 {
		t.Fatalf("successful child preflight marker allocated %.0f times", allocs)
	}
}

func TestGeneratedLightChildStagingAvoidsAllocations(t *testing.T) {
	wire := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	rootOpts, rootStage := StageGeneratedBERDecode(nil)
	defer rootStage.Finish(true)
	owned, err := OwnGeneratedBERInput(wire, rootOpts)
	if err != nil {
		t.Fatal(err)
	}
	_, preparedOpts, err := PrepareGeneratedBERInput(owned, rootOpts)
	if err != nil {
		t.Fatal(err)
	}
	childOpts := ChildDecodeOptions(preparedOpts, "field")
	allocs := testing.AllocsPerRun(1000, func() {
		staged, stage := StageGeneratedBERDecode(childOpts)
		stage.Finish(true)
		_ = staged
	})
	if allocs != 0 {
		t.Fatalf("successful child report and form staging allocated %.0f times", allocs)
	}
}

func TestGeneratedLightChildOptionUsesOneAllocation(t *testing.T) {
	options := TrackBERForm(nil)
	allocs := testing.AllocsPerRun(1000, func() {
		_ = ChildDecodeContext(options, "field")
	})
	if allocs > 1 {
		t.Fatalf("light child option allocated %.0f times, want at most one", allocs)
	}
}

func TestGeneratedLightChildKeepsNestedConstraintPaths(t *testing.T) {
	root := TrackBERForm(nil)
	outer := []DecodeOption{ChildDecodeContext(root, "outer")}
	inner := []DecodeOption{ChildDecodeContext(outer, "inner")}
	var constraint *ValidationError
	if err := CheckDecodedLength(inner, "leaf", "SIZE (2)", 1); !errors.As(err, &constraint) || constraint.Path != "outer.inner.leaf" {
		t.Fatalf("nested light constraint path = %v", err)
	}
	collection := []DecodeOption{ParentCollectionSizeDecodeContext(inner, "items")}
	if err := CheckDecodedCollectionLength(collection, "items", "SIZE (2)", 1); err != nil {
		t.Fatalf("parent checked collection size again: %v", err)
	}
}

func TestGeneratedProofChildOptionSliceUsesOneAllocation(t *testing.T) {
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput([]byte{0x30, 0x02, 0x05, 0x00}, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(owned, options...); err != nil {
		t.Fatal(err)
	}
	_, context, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(1000, func() {
		_ = ChildDecodeOptions(context, "child")
	})
	if allocs > 1 {
		t.Fatalf("proof child option allocated %.0f times, want at most one", allocs)
	}
}

func TestGeneratedAdaptiveLightUsesOneWorkingCopy(t *testing.T) {
	input := []byte{0x04, 0x81, 0x01, 'A'}
	options := TrackBERForm(nil)
	owned, err := OwnGeneratedBERInput(input, options)
	if err != nil {
		t.Fatal(err)
	}
	if sameBERSlice(input, owned) {
		t.Fatal("light input still aliases the caller")
	}
	prepared, result, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	if !sameBERSlice(owned, prepared) || len(result) != len(options) {
		t.Fatal("shallow definite input did not use light mode")
	}
	config, err := decodeOptions(result)
	if err != nil {
		t.Fatal(err)
	}
	if config.form.proofValidated() != nil || config.form.proofOwned() != nil || !sameBERSlice(config.form.lightOwnedSlice(), prepared) || !config.form.hasFlag(formFlagLightActive) || !sameBERSlice(config.form.rootInputSlice(), prepared) {
		t.Fatal("light mode did not retain exactly its working input")
	}
	node := CaptureGeneratedBERReplay(prepared, result)
	if node == nil || !sameBERSlice(node.original, prepared) || !sameBERSlice(config.form.lightOwnedSlice(), node.original) {
		t.Fatal("light replay did not reuse the one working copy")
	}
	input[1] = 0x02
	if !bytes.Equal(node.original, []byte{0x04, 0x81, 0x01, 'A'}) {
		t.Fatal("caller mutation changed captured received octets")
	}
}

func TestGeneratedAdaptiveCanonicalLightUsesOneWorkingCopy(t *testing.T) {
	input := []byte{0x04, 0x01, 'A'}
	options := TrackBERForm(nil)
	owned, err := OwnGeneratedBERInput(input, options)
	if err != nil {
		t.Fatal(err)
	}
	prepared, result, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	if sameBERSlice(input, owned) || !sameBERSlice(owned, prepared) || len(result) != len(options) {
		t.Fatal("canonical light decode did not use one working copy")
	}
	config, err := decodeOptions(result)
	if err != nil {
		t.Fatal(err)
	}
	if !sameBERSlice(config.form.lightOwnedSlice(), owned) || config.form.proofValidated() != nil {
		t.Fatal("canonical light decode did not retain its working input")
	}
}

func TestGeneratedLightReplayRetainsValueBeforeCallerMutation(t *testing.T) {
	type value struct {
		contents byte
		node     *ReplayNode
	}
	input := []byte{0x04, 0x81, 0x01, 'A'}
	options := TrackBERForm(nil)
	owned, err := OwnGeneratedBERInput(input, options)
	if err != nil {
		t.Fatal(err)
	}
	data, options, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &value{contents: 'A', node: CaptureGeneratedBERReplay(data, options)}
	encodes := 0
	encode := func(v *value, options ...EncodeOption) ([]byte, error) {
		encodes++
		if _, err := PrepareBERReplay(v.node, options, nil, v); err != nil {
			return nil, err
		}
		return PreserveEncodedBERNode([]byte{0x04, 0x01, v.contents}, v.node, options), nil
	}
	if err := CompleteGeneratedBERDecode(options, decoded, encode); err != nil {
		t.Fatal(err)
	}
	if encodes != 1 {
		t.Fatalf("light decode encoded baseline %d times, want one", encodes)
	}
	input[3] = 'X'
	prepared, err := PrepareBERReplay(decoded.node, nil, func(mode EncodeOption) ([]byte, error) {
		return encode(decoded, mode)
	}, decoded)
	if err != nil {
		t.Fatal(err)
	}
	if replay, ok := PreparedBERReplay(decoded.node, prepared); !ok || !bytes.Equal(replay, []byte{0x04, 0x81, 0x01, 'A'}) {
		t.Fatalf("unchanged replay = %x, enabled %t", replay, ok)
	}
	decoded.contents = 'B'
	prepared, err = PrepareBERReplay(decoded.node, nil, func(mode EncodeOption) ([]byte, error) {
		return encode(decoded, mode)
	}, decoded)
	if err != nil {
		t.Fatal(err)
	}
	if replay, ok := PreparedBERReplay(decoded.node, prepared); !ok || !bytes.Equal(replay, []byte{0x04, 0x01, 'B'}) {
		t.Fatalf("changed replay = %x, enabled %t", replay, ok)
	}
}

func TestGeneratedLightReplayBaselineFailureDoesNotRejectDecode(t *testing.T) {
	type value struct {
		contents byte
		node     *ReplayNode
	}
	input := []byte{0x04, 0x81, 0x01, 'A'}
	options := TrackBERForm(nil)
	owned, err := OwnGeneratedBERInput(input, options)
	if err != nil {
		t.Fatal(err)
	}
	data, options, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &value{contents: 'A', node: CaptureGeneratedBERReplay(data, options)}
	if err := CompleteGeneratedBERDecode(options, decoded, func(*value, ...EncodeOption) ([]byte, error) {
		return nil, errors.New("baseline unavailable")
	}); err != nil {
		t.Fatalf("valid decode rejected by replay baseline: %v", err)
	}
	if !decoded.node.state.disabled.Load() {
		t.Fatal("replay remains enabled after a failed baseline")
	}
	prepared, err := PrepareBERReplay(decoded.node, nil, nil, decoded)
	if err != nil || len(prepared) != 0 {
		t.Fatalf("fresh encode preparation after failed baseline: options=%d error=%v", len(prepared), err)
	}
}

func TestGeneratedAdaptiveNestedIndefiniteToleranceMatchesForcedModes(t *testing.T) {
	// The malformed UTF8String is reported in tolerant mode. Its indefinite
	// wrapper is nested, so adaptive preparation scans it a second time.
	wire := []byte{0x30, 0x07, 0x2c, 0x80, 0x04, 0x01, 0xc3, 0x00, 0x00}
	var baseline []byte
	for _, test := range []struct {
		name string
		mode DecodeOption
	}{
		{"light", ForceGeneratedBERLightForTesting()},
		{"proof", ForceGeneratedBERProofForTesting()},
		{"adaptive", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reports ViolationLog
			options := []DecodeOption{WithTolerance(&reports)}
			if test.mode != nil {
				options = append(options, test.mode)
			}
			options = TrackBERForm(options)
			owned, err := OwnGeneratedBERInput(bytes.Clone(wire), options)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = PrepareGeneratedBERInput(owned, options)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(reports.Snapshot())
			if err != nil {
				t.Fatal(err)
			}
			if test.name == "light" {
				baseline = got
			} else if !bytes.Equal(got, baseline) {
				t.Fatalf("tolerance reports differ: %s vs %s", got, baseline)
			}
		})
	}
}

func nestedIndefiniteBER(depth int) []byte {
	wire := make([]byte, 0, depth*4+2)
	for range depth {
		wire = append(wire, 0x30, 0x80)
	}
	wire = append(wire, 0x05, 0x00)
	for range depth {
		wire = append(wire, 0x00, 0x00)
	}
	return wire
}

func decodeNestedGeneratedContext(wire []byte, depth int) error {
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput(wire, options)
	if err != nil {
		return err
	}
	if err := ValidateBERElement(owned, options...); err != nil {
		return err
	}
	current, contextOptions, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		return err
	}
	for range depth {
		_, total, contents, err := DecodeTLV(current, contextOptions...)
		if err != nil || total != len(current) {
			return fmt.Errorf("nested BER element: consumed %d/%d: %w", total, len(current), err)
		}
		current = contents
	}
	_, total, _, err := DecodeTLV(current, contextOptions...)
	if err != nil || total != len(current) {
		return fmt.Errorf("nested BER leaf: consumed %d/%d: %w", total, len(current), err)
	}
	return nil
}

func TestGeneratedDecodeContextDepthAllocationsAreLinear(t *testing.T) {
	measure := func(depth int) float64 {
		wire := nestedIndefiniteBER(depth)
		return testing.AllocsPerRun(3, func() {
			if err := decodeNestedGeneratedContext(wire, depth); err != nil {
				t.Fatal(err)
			}
		})
	}
	small, large := measure(10), measure(100)
	if large > small*15 {
		t.Fatalf("depth allocations: 10 levels %.0f, 100 levels %.0f", small, large)
	}
}

func TestGeneratedContextOptionResolutionDoesNotAllocate(t *testing.T) {
	options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	owned, err := OwnGeneratedBERInput([]byte{0x05, 0x00}, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBERElement(owned, options...); err != nil {
		t.Fatal(err)
	}
	_, contextOptions, err := PrepareGeneratedBERInput(owned, options)
	if err != nil {
		t.Fatal(err)
	}
	allocated := testing.AllocsPerRun(100, func() {
		if _, err := decodeOptions(contextOptions); err != nil {
			t.Fatal(err)
		}
	})
	if allocated != 0 {
		t.Fatalf("generated context option resolution allocated %.0f objects", allocated)
	}
}

func BenchmarkGeneratedDecodeContextDepth(b *testing.B) {
	for _, depth := range []int{10, 20, 40, 80, 120} {
		b.Run(fmt.Sprintf("Depth%d", depth), func(b *testing.B) {
			wire := nestedIndefiniteBER(depth)
			b.SetBytes(int64(len(wire)))
			b.ReportAllocs()
			for range b.N {
				if err := decodeNestedGeneratedContext(wire, depth); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func FuzzGeneratedBERContext(f *testing.F) {
	f.Add([]byte{0x05, 0x00})
	f.Add(nestedIndefiniteBER(4))
	f.Add([]byte{0x30, 0x04, 0x04, 0x02, 0x05, 0x00})
	f.Add([]byte{0x30, 0x80, 0x00})
	f.Fuzz(func(t *testing.T, wire []byte) {
		options := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting(), WithDecodeLimits(DecodeLimits{MaxDepth: 32, MaxElements: 128, MaxWork: 4096})})
		owned, err := OwnGeneratedBERInput(wire, options)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateBERElement(owned, options...); err != nil {
			return
		}
		prepared, contextOptions, err := PrepareGeneratedBERInput(owned, options)
		if err != nil {
			t.Fatal(err)
		}
		_, total, _, err := DecodeTLV(prepared, contextOptions...)
		if err != nil || total != len(prepared) {
			t.Fatalf("validated element decoded %d/%d bytes: %v", total, len(prepared), err)
		}
	})
}

func TestTrackBERFormSequentialStrictAndTolerantReuse(t *testing.T) {
	// Reusing TrackBERForm(nil) across independent decodes must never leak the
	// first operation's context, deferred alphabet state, or tolerance into
	// subsequent strict decodes or race with concurrent encoding of earlier values.
	type msg struct {
		text string
		node *ReplayNode
	}
	decodeMsg := func(wire []byte, opts []DecodeOption) (*msg, error) {
		owned, err := OwnGeneratedBERInput(wire, opts)
		if err != nil {
			return nil, err
		}
		data, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
		if err != nil {
			return nil, err
		}
		content, _, err := DecodeSequenceContent(data, ctxOpts...)
		if err != nil {
			return nil, err
		}
		out := &msg{node: CaptureGeneratedBERReplay(data, ctxOpts)}
		if len(content) > 0 {
			// Exercise the opaque open-type TLV path (exact H1 reproducer chain):
			// preflight defers invalid NumericString alphabet check to completion.
			_, n, _, err := DecodeTLV(content, ChildDecodeOptions(ctxOpts, "ext")...)
			if err != nil {
				return nil, err
			}
			out.text = string(content[:n])
		}
		encode := func(v *msg, eo ...EncodeOption) ([]byte, error) {
			if _, err := PrepareBERReplay(v.node, eo, nil, v); err != nil {
				return nil, err
			}
			var body []byte
			if v.text != "" {
				body = append([]byte{byte(tag.TagNumericString), byte(len(v.text))}, []byte(v.text)...)
			}
			enc, err := EncodeSequence(body)
			if err != nil {
				return nil, err
			}
			return PreserveEncodedBERNode(enc, v.node, eo), nil
		}
		if err := CompleteGeneratedBERDecode(ctxOpts, out, encode); err != nil {
			return nil, err
		}
		return out, nil
	}

	opts := TrackBERForm(nil)
	// 1. Canonical strict decode followed by strict decode containing invalid NumericString 'A'.
	first, err := decodeMsg([]byte{0x30, 0x00}, opts)
	if err != nil {
		t.Fatalf("first strict decode: %v", err)
	}
	if _, err := decodeMsg([]byte{0x30, 0x03, 0x12, 0x01, 'A'}, opts); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("second strict decode with invalid NumericString err = %v, want ErrInvalidValue", err)
	}

	// 2. Tolerant decode with a violation followed by strict decode on the same tracker.
	var log ViolationLog
	tolOpts := append([]DecodeOption{WithTolerance(&log)}, opts...)
	if _, err := decodeMsg([]byte{0x30, 0x03, 0x12, 0x01, 'A'}, tolOpts); err != nil {
		t.Fatalf("tolerant decode: %v", err)
	}
	if len(log.Snapshot()) == 0 {
		t.Fatal("expected tolerant violation for invalid NumericString")
	}
	if _, err := decodeMsg([]byte{0x30, 0x03, 0x12, 0x01, 'A'}, opts); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("strict decode after tolerant reuse err = %v, want ErrInvalidValue", err)
	}

	// 3. Concurrent marshal of first non-canonical decoded value while reusing tracker.
	nonCanon := []byte{0x30, 0x81, 0x00}
	v1, err := decodeMsg(nonCanon, opts)
	if err != nil {
		t.Fatalf("non-canonical decode: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			prepared, err := PrepareBERReplay(v1.node, nil, func(mode EncodeOption) ([]byte, error) {
				enc, err := EncodeSequence(nil)
				if err != nil {
					return nil, err
				}
				return PreserveEncodedBERNode(enc, v1.node, []EncodeOption{mode}), nil
			}, v1)
			if err != nil {
				t.Errorf("concurrent PrepareBERReplay: %v", err)
				return
			}
			if replay, ok := PreparedBERReplay(v1.node, prepared); !ok || !bytes.Equal(replay, nonCanon) {
				t.Errorf("concurrent replay = %x (%t), want %x", replay, ok, nonCanon)
				return
			}
		}
	}()
	for range 20 {
		if _, err := decodeMsg([]byte{0x30, 0x81, 0x03, 0x12, 0x01, '1'}, opts); err != nil {
			t.Fatalf("sequential reuse decode: %v", err)
		}
	}
	wg.Wait()
	_ = first
}

func TestCompactContextPreservesLimitsAndValidatesAncestors(t *testing.T) {
	wire := []byte{0x05, 0x00}
	opts := TrackBERForm(nil)
	owned, err := OwnGeneratedBERInput(wire, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, ctx, err := PrepareGeneratedBERInput(owned, opts)
	if err != nil {
		t.Fatal(err)
	}

	// Preceding explicit MaxWork=1 must survive applying a default light context.
	tightOpts := append([]DecodeOption{WithDecodeLimits(DecodeLimits{MaxWork: 1})}, ctx...)
	if err := ValidateBERElement(wire, tightOpts...); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("preceding MaxWork=1 with light context err = %v, want ErrResourceLimit", err)
	}

	// Preceding negative limit must still be rejected.
	negOpts := append([]DecodeOption{WithDecodeLimits(DecodeLimits{MaxWork: -1})}, ctx...)
	if err := ValidateBERElement(wire, negOpts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("preceding negative MaxWork with light context err = %v, want ErrInvalidValue", err)
	}

	// Invalid ancestor path must not be hidden by a valid child index segment.
	badAncestor := ChildDecodeOptions(ctx, "bad.path")
	childIdx := ChildDecodeIndexOptions(badAncestor, 0)
	if err := ValidateDecodeOptions(childIdx...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("ChildDecodeIndexOptions(bad ancestor) err = %v, want ErrInvalidValue", err)
	}

	// Proof reuse must not bypass a tightened child MaxWork limit.
	seqWire := []byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00}
	proofOpts := TrackBERForm([]DecodeOption{ForceGeneratedBERProofForTesting()})
	proofOwned, err := OwnGeneratedBERInput(seqWire, proofOpts)
	if err != nil {
		t.Fatal(err)
	}
	proofPrepared, proofCtx, err := PrepareGeneratedBERInput(proofOwned, proofOpts)
	if err != nil {
		t.Fatal(err)
	}
	tightChild := append(append([]DecodeOption(nil), proofCtx...), WithDecodeLimits(DecodeLimits{MaxWork: 1}))
	if err := ValidateBERElement(proofPrepared, tightChild...); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("proof reuse with tightened child MaxWork=1 err = %v, want ErrResourceLimit", err)
	}
	if _, _, _, err := DecodeTLV(proofPrepared, tightChild...); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("proof DecodeTLV with tightened child MaxWork=1 err = %v, want ErrResourceLimit", err)
	}

	// Per-field diagnostic limits must preserve prior fields and reject invalid prior fields.
	diagOpts := TrackBERForm([]DecodeOption{WithDiagnosticLimits(DiagnosticLimits{MaxRecords: 2})})
	diagOwned, err := OwnGeneratedBERInput(wire, diagOpts)
	if err != nil {
		t.Fatal(err)
	}
	_, diagCtx, err := PrepareGeneratedBERInput(diagOwned, diagOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDecodeOptions(WithDiagnosticLimits(DiagnosticLimits{MaxObservedBytes: -1}), diagCtx[0]); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("preceding invalid MaxObservedBytes with compact context err = %v, want ErrInvalidValue", err)
	}
	mergedDiag, err := decodeOptions([]DecodeOption{WithDiagnosticLimits(DiagnosticLimits{MaxObservedBytes: 1}), diagCtx[0]})
	if err != nil {
		t.Fatalf("merging per-field diagnostic limits failed: %v", err)
	}
	if mergedDiag.diagnostics.MaxRecords != 2 || mergedDiag.diagnostics.MaxObservedBytes != 1 {
		t.Fatalf("merged diagnostics = %+v, want MaxRecords=2 MaxObservedBytes=1", mergedDiag.diagnostics)
	}
}

func TestTrackBERFormReusedViaChildWrappersValidatesStrictlyAndIsRaceFree(t *testing.T) {
	type ext struct {
		OID   []byte
		Value []byte
		node  *ReplayNode
	}
	encodeExt := func(v *ext, opts ...EncodeOption) ([]byte, error) {
		opts, err := PrepareBERReplay(v.node, opts, func(mode EncodeOption) ([]byte, error) {
			body := append(append([]byte(nil), v.OID...), v.Value...)
			return append([]byte{0x30, byte(len(body))}, body...), nil
		}, v)
		if err != nil {
			return nil, err
		}
		if raw, ok := PreparedBERReplay(v.node, opts); ok {
			return raw, nil
		}
		body := append(append([]byte(nil), v.OID...), v.Value...)
		out := append([]byte{0x30, byte(len(body))}, body...)
		return PreserveEncodedBERNode(out, v.node, opts), nil
	}
	decodeExt := func(data []byte, options ...DecodeOption) (res ext, returnErr error) {
		opts := TrackBERForm(options)
		owned, err := OwnGeneratedBERInput(data, opts)
		if err != nil {
			return ext{}, err
		}
		prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
		if err != nil {
			return ext{}, err
		}
		opts = ctxOpts
		defer func() {
			if returnErr != nil || !BERNeedsPreservation(opts) {
				return
			}
			res.node = CaptureGeneratedBERReplay(prepared, opts)
			returnErr = CompleteGeneratedBERDecode(opts, &res, encodeExt)
		}()
		_, _, content, err := DecodeTLV(prepared, opts...)
		if err != nil {
			return ext{}, err
		}
		off := 0
		_, n, _, err := DecodeTLV(content[off:], opts...)
		if err != nil {
			return ext{}, err
		}
		res.OID = content[off : off+n]
		off += n
		if off < len(content) {
			if err := ValidateBERElement(content[off:], opts...); err != nil {
				return ext{}, err
			}
			res.Value = content[off:]
		}
		return res, nil
	}

	validCanonical := []byte{0x30, 0x04, 0x06, 0x02, 0x2a, 0x03}
	validNonCanonLight := []byte{0x30, 0x81, 0x04, 0x06, 0x02, 0x2a, 0x03}
	validNonCanonProof := []byte{0x30, 0x80, 0x06, 0x02, 0x2a, 0x03, 0x00, 0x00}
	invalidOpaque := []byte{0x30, 0x07, 0x06, 0x02, 0x2a, 0x03, 0x12, 0x01, 0x41}

	for _, tc := range []struct {
		name  string
		first []byte
	}{
		{"canonical-light", validCanonical},
		{"noncanonical-light", validNonCanonLight},
		{"noncanonical-proof", validNonCanonProof},
	} {
		for _, wrap := range []struct {
			name string
			fn   func([]DecodeOption) []DecodeOption
		}{
			{"ChildDecodeOptions", func(o []DecodeOption) []DecodeOption { return ChildDecodeOptions(o, "envelope") }},
			{"ChildDecodeContext", func(o []DecodeOption) []DecodeOption { return []DecodeOption{ChildDecodeContext(o, "envelope")} }},
			{"ChildDecodeIndexOptions", func(o []DecodeOption) []DecodeOption { return ChildDecodeIndexOptions(o, 0) }},
		} {
			t.Run(tc.name+"/"+wrap.name, func(t *testing.T) {
				opts := TrackBERForm(nil)
				first, err := decodeExt(tc.first, opts...)
				if err != nil {
					t.Fatalf("first decode: %v", err)
				}
				var wg sync.WaitGroup
				if first.node != nil {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for range 64 {
							if _, encErr := encodeExt(&first); encErr != nil {
								t.Errorf("concurrent encodeExt: %v", encErr)
								return
							}
						}
					}()
				}
				_, err = decodeExt(invalidOpaque, wrap.fn(opts)...)
				wg.Wait()
				if !errors.Is(err, ErrInvalidValue) {
					t.Fatalf("reused %s on invalid opaque NumericString err = %v, want ErrInvalidValue", wrap.name, err)
				}
			})
		}
	}

	// Also verify reuse when the second input is an aliased implicit slice from the first decode.
	opts := TrackBERForm(nil)
	outerWire := append([]byte{0x30, byte(2 + len(invalidOpaque)), 0x80, byte(len(invalidOpaque))}, invalidOpaque...)
	owned, err := OwnGeneratedBERInput(outerWire, opts)
	if err != nil {
		t.Fatal(err)
	}
	prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, _, outerBody, err := DecodeTLV(prepared, ctxOpts...)
	if err != nil {
		t.Fatal(err)
	}
	_, _, fieldVal, err := DecodeTLV(outerBody, ctxOpts...)
	if err != nil {
		t.Fatal(err)
	}
	aliasedField, err := DecodeImplicitOctetStringValue(false, fieldVal, ctxOpts...)
	if err != nil {
		t.Fatal(err)
	}
	if BERNeedsPreservation(ctxOpts) {
		t.Fatal("unexpected preservation for canonical outer")
	}
	if _, err := decodeExt(aliasedField, ChildDecodeOptions(opts, "envelope")...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("reused ChildDecodeOptions on aliased first field err = %v, want ErrInvalidValue", err)
	}
}

func TestDirectLightRootImplicitFieldsCapCapacity(t *testing.T) {
	t.Run("implicit-octet-string", func(t *testing.T) {
		wire := []byte{0x30, 0x06, 0x80, 0x01, 0x41, 0x81, 0x01, 0x42}
		opts := TrackBERForm(nil)
		owned, err := OwnGeneratedBERInput(wire, opts)
		if err != nil {
			t.Fatal(err)
		}
		prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ctxOpts[0].(berFormOption); !ok {
			t.Fatalf("expected direct light berFormOption root, got %T", ctxOpts[0])
		}
		_, _, body, err := DecodeTLV(prepared, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		_, n1, v1, err := DecodeTLV(body, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		a, err := DecodeImplicitOctetStringValue(false, v1, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		_, _, v2, err := DecodeTLV(body[n1:], ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		b, err := DecodeImplicitOctetStringValue(false, v2, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		if cap(a) != len(a) || cap(b) != len(b) {
			t.Fatalf("capacities not capped: cap(a)=%d len(a)=%d cap(b)=%d len(b)=%d", cap(a), len(a), cap(b), len(b))
		}
		a = append(a, 0, 0, 'X')
		_ = a
		if b[0] != 0x42 {
			t.Fatalf("appending to a corrupted b: got %x, want 42", b)
		}
	})

	t.Run("implicit-bit-string", func(t *testing.T) {
		wire := []byte{0x30, 0x08, 0x80, 0x02, 0x00, 0x41, 0x81, 0x02, 0x00, 0x42}
		opts := TrackBERForm(nil)
		owned, err := OwnGeneratedBERInput(wire, opts)
		if err != nil {
			t.Fatal(err)
		}
		prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
		if err != nil {
			t.Fatal(err)
		}
		_, _, body, err := DecodeTLV(prepared, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		_, n1, v1, err := DecodeTLV(body, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		a, _, err := DecodeImplicitBitStringValue(false, v1, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		_, _, v2, err := DecodeTLV(body[n1:], ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		b, _, err := DecodeImplicitBitStringValue(false, v2, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		if cap(a) != len(a) || cap(b) != len(b) {
			t.Fatalf("capacities not capped: cap(a)=%d len(a)=%d cap(b)=%d len(b)=%d", cap(a), len(a), cap(b), len(b))
		}
		a = append(a, 0, 0, 0, 'X')
		_ = a
		if b[0] != 0x42 {
			t.Fatalf("appending to a corrupted b: got %x, want 42", b)
		}
	})

	t.Run("universal-octet-string", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			wire []byte
		}{
			{"nonempty", []byte{0x30, 0x06, 0x04, 0x01, 0x41, 0x04, 0x01, 0x42}},
			{"empty-first", []byte{0x30, 0x05, 0x04, 0x00, 0x04, 0x01, 0x42}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				opts := TrackBERForm(nil)
				owned, err := OwnGeneratedBERInput(tc.wire, opts)
				if err != nil {
					t.Fatal(err)
				}
				prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
				if err != nil {
					t.Fatal(err)
				}
				_, _, body, err := DecodeTLV(prepared, ctxOpts...)
				if err != nil {
					t.Fatal(err)
				}
				a, n1, err := DecodeOctetString(body, ctxOpts...)
				if err != nil {
					t.Fatal(err)
				}
				b, _, err := DecodeOctetString(body[n1:], ctxOpts...)
				if err != nil {
					t.Fatal(err)
				}
				if cap(a) != len(a) || cap(b) != len(b) {
					t.Fatalf("capacities not capped: cap(a)=%d len(a)=%d cap(b)=%d len(b)=%d", cap(a), len(a), cap(b), len(b))
				}
				a = append(a, 0, 0, 'X')
				_ = a
				if len(b) != 1 || b[0] != 0x42 {
					t.Fatalf("appending to a corrupted b: got %x, want 42", b)
				}
			})
		}
	})

	t.Run("universal-bit-string", func(t *testing.T) {
		wire := []byte{0x30, 0x08, 0x03, 0x02, 0x00, 0x41, 0x03, 0x02, 0x00, 0x42}
		opts := TrackBERForm(nil)
		owned, err := OwnGeneratedBERInput(wire, opts)
		if err != nil {
			t.Fatal(err)
		}
		prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
		if err != nil {
			t.Fatal(err)
		}
		_, _, body, err := DecodeTLV(prepared, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		a, _, n1, err := DecodeBitString(body, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		b, _, _, err := DecodeBitString(body[n1:], ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		if cap(a) != len(a) || cap(b) != len(b) {
			t.Fatalf("capacities not capped: cap(a)=%d len(a)=%d cap(b)=%d len(b)=%d", cap(a), len(a), cap(b), len(b))
		}
		a = append(a, 0, 0, 0, 'X')
		_ = a
		if len(b) != 1 || b[0] != 0x42 {
			t.Fatalf("appending to a corrupted b: got %x, want 42", b)
		}
	})

	t.Run("universal-octet-string-light-replay-isolation", func(t *testing.T) {
		// Second sibling uses noncanonical long-form length so preservation
		// captures a replay node after universal OCTET STRING borrowed light input.
		wire := []byte{0x30, 0x07, 0x04, 0x01, 0x41, 0x04, 0x81, 0x01, 0x42}
		opts := TrackBERForm([]DecodeOption{generatedModeOption{mode: generatedModeLight}})
		owned, err := OwnGeneratedBERInput(wire, opts)
		if err != nil {
			t.Fatal(err)
		}
		prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
		if err != nil {
			t.Fatal(err)
		}
		_, _, body, err := DecodeTLV(prepared, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		a, n1, err := DecodeOctetString(body, ctxOpts...)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := DecodeOctetString(body[n1:], ctxOpts...); err != nil {
			t.Fatal(err)
		}
		node := CaptureGeneratedBERReplay(prepared, ctxOpts)
		if node == nil {
			t.Fatal("expected captured replay node")
		}
		a[0] = 'Z'
		if !bytes.Equal(node.original, wire) {
			t.Fatalf("mutating decoded universal OCTET STRING corrupted captured replay: got %x, want %x", node.original, wire)
		}
	})

	t.Run("mixed-options-implicit-replay-isolation", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode generatedDecodeMode
		}{
			{"direct-light", generatedModeLight},
			{"proof", generatedModeProof},
		} {
			for _, wrap := range []struct {
				name  string
				build func(opts, ctxOpts []DecodeOption) []DecodeOption
			}{
				{
					name: "prepended-limits",
					build: func(_, ctxOpts []DecodeOption) []DecodeOption {
						return append([]DecodeOption{WithDecodeLimits(DecodeLimits{MaxWork: 1024})}, ctxOpts...)
					},
				},
				{
					name: "leading-inactive-form-tracker",
					build: func(_, ctxOpts []DecodeOption) []DecodeOption {
						inactive := TrackBERForm(nil)
						return append([]DecodeOption{inactive[0]}, ctxOpts...)
					},
				},
				{
					name: "leading-form-tracker",
					build: func(opts, ctxOpts []DecodeOption) []DecodeOption {
						return append([]DecodeOption{opts[0]}, ctxOpts...)
					},
				},
				{
					name: "leading-form-tracker-only",
					build: func(opts, _ []DecodeOption) []DecodeOption {
						return []DecodeOption{opts[0]}
					},
				},
				{
					name: "nested-diagnostic-child",
					build: func(_, ctxOpts []DecodeOption) []DecodeOption {
						return []DecodeOption{diagnosticChildOption{options: ctxOpts, component: "field"}}
					},
				},
				{
					name: "prepended-limits-and-nested-diagnostic-child",
					build: func(_, ctxOpts []DecodeOption) []DecodeOption {
						return []DecodeOption{
							WithDecodeLimits(DecodeLimits{MaxWork: 1024}),
							diagnosticChildOption{options: ctxOpts, component: "field"},
						}
					},
				},
			} {
				t.Run(tc.name+"/"+wrap.name+"/octet-string", func(t *testing.T) {
					// Second field uses noncanonical long-form length so preservation triggers.
					wire := []byte{0x30, 0x07, 0x80, 0x01, 0x41, 0x81, 0x81, 0x01, 0x42}
					opts := TrackBERForm([]DecodeOption{generatedModeOption{mode: tc.mode}})
					owned, err := OwnGeneratedBERInput(wire, opts)
					if err != nil {
						t.Fatal(err)
					}
					prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
					if err != nil {
						t.Fatal(err)
					}
					mixed := wrap.build(opts, ctxOpts)
					_, _, body, err := DecodeTLV(prepared, mixed...)
					if err != nil {
						t.Fatal(err)
					}
					_, n1, v1, err := DecodeTLV(body, mixed...)
					if err != nil {
						t.Fatal(err)
					}
					a, err := DecodeImplicitOctetStringValue(false, v1, mixed...)
					if err != nil {
						t.Fatal(err)
					}
					if _, _, _, err := DecodeTLV(body[n1:], mixed...); err != nil {
						t.Fatal(err)
					}
					node := CaptureGeneratedBERReplay(prepared, ctxOpts)
					if node == nil {
						t.Fatal("expected captured replay node")
					}
					a[0] = 'Z'
					if !bytes.Equal(node.original, wire) {
						t.Fatalf("mutating implicit OCTET STRING (%s/%s) corrupted replay: got %x, want %x", tc.name, wrap.name, node.original, wire)
					}
				})

				t.Run(tc.name+"/"+wrap.name+"/bit-string", func(t *testing.T) {
					// Second field uses noncanonical long-form length so preservation triggers.
					wire := []byte{0x30, 0x09, 0x80, 0x02, 0x00, 0x41, 0x81, 0x81, 0x02, 0x00, 0x42}
					opts := TrackBERForm([]DecodeOption{generatedModeOption{mode: tc.mode}})
					owned, err := OwnGeneratedBERInput(wire, opts)
					if err != nil {
						t.Fatal(err)
					}
					prepared, ctxOpts, err := PrepareGeneratedBERInput(owned, opts)
					if err != nil {
						t.Fatal(err)
					}
					mixed := wrap.build(opts, ctxOpts)
					_, _, body, err := DecodeTLV(prepared, mixed...)
					if err != nil {
						t.Fatal(err)
					}
					_, n1, v1, err := DecodeTLV(body, mixed...)
					if err != nil {
						t.Fatal(err)
					}
					a, _, err := DecodeImplicitBitStringValue(false, v1, mixed...)
					if err != nil {
						t.Fatal(err)
					}
					if _, _, _, err := DecodeTLV(body[n1:], mixed...); err != nil {
						t.Fatal(err)
					}
					node := CaptureGeneratedBERReplay(prepared, ctxOpts)
					if node == nil {
						t.Fatal("expected captured replay node")
					}
					a[0] = 'Z'
					if !bytes.Equal(node.original, wire) {
						t.Fatalf("mutating implicit BIT STRING (%s/%s) corrupted replay: got %x, want %x", tc.name, wrap.name, node.original, wire)
					}
				})
			}
		}
	})
}

func TestParentCollectionSizeDecodeOptionsStaysChild(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"proof-root", []byte{0x30, 0x80, 0x30, 0x00, 0x12, 0x01, 0x41, 0x00, 0x00}},
		{"light-root", []byte{0x30, 0x05, 0x30, 0x00, 0x12, 0x01, 0x41}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := TrackBERForm(nil)
			owned, err := OwnGeneratedBERInput(tc.wire, opts)
			if err != nil {
				t.Fatal(err)
			}
			_, ctx, err := PrepareGeneratedBERInput(owned, opts)
			if err != nil {
				t.Fatal(err)
			}
			sizeOpts := ParentCollectionSizeDecodeOptions(ctx)
			type empty struct{}
			noop := func(*empty, ...EncodeOption) ([]byte, error) { return []byte{0x30, 0x00}, nil }
			if err := CompleteGeneratedBERDecode(sizeOpts, &empty{}, noop); err != nil {
				t.Fatalf("ParentCollectionSizeDecodeOptions triggered root completion prematurely: %v", err)
			}
			if err := CompleteGeneratedBERDecode(ctx, &empty{}, noop); !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("root completion err = %v, want ErrInvalidValue for sibling invalid NumericString", err)
			}
		})
	}
}

func TestStageDecodeReportsReturnsIndependentOptionSnapshot(t *testing.T) {
	opts := TrackBERForm(nil)
	a, _ := StageDecodeReports(opts)
	b, _ := StageDecodeReports(opts)
	opts[0] = nil
	a[0] = nil
	if err := ValidateDecodeOptions(b...); err != nil {
		t.Fatalf("mutating caller or sibling staged slice broke TrackBERForm snapshot: %v", err)
	}

	for _, modeOpt := range []DecodeOption{ForceGeneratedBERLightForTesting(), ForceGeneratedBERProofForTesting()} {
		mode := []DecodeOption{modeOpt}
		sa, _ := StageDecodeReports(mode)
		sb, _ := StageDecodeReports(mode)
		mode[0] = nil
		sa[0] = nil
		if err := ValidateDecodeOptions(sb...); err != nil {
			t.Fatalf("mutating caller or sibling staged slice broke forced-mode snapshot: %v", err)
		}
	}

	wire := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	root := TrackBERForm(nil)
	owned, err := OwnGeneratedBERInput(wire, root)
	if err != nil {
		t.Fatal(err)
	}
	_, ctxOpts, err := PrepareGeneratedBERInput(owned, root)
	if err != nil {
		t.Fatal(err)
	}
	childSlice := ChildDecodeOptions(ctxOpts, "field")
	ca, _ := StageDecodeReports(childSlice)
	cb, _ := StageDecodeReports(childSlice)
	childSlice[0] = nil
	ca[0] = nil
	if err := ValidateDecodeOptions(cb...); err != nil {
		t.Fatalf("mutating caller or sibling staged slice broke generatedDecodeOption snapshot: %v", err)
	}

	diagSlice := []DecodeOption{diagnosticChildOption{options: TrackBERForm(nil), component: "diag"}}
	da, _ := StageDecodeReports(diagSlice)
	db, _ := StageDecodeReports(diagSlice)
	diagSlice[0] = nil
	da[0] = nil
	if err := ValidateDecodeOptions(db...); err != nil {
		t.Fatalf("mutating caller or sibling staged slice broke diagnosticChildOption snapshot: %v", err)
	}

	// Mutating a parent slice captured inside ChildDecodeContext must not affect staged snapshots.
	parent := []DecodeOption{WithDecodeLimits(DecodeLimits{MaxWork: 1})}
	nestedDiag, _ := StageDecodeReports([]DecodeOption{ChildDecodeContext(parent, "field")})
	parent[0] = nil
	if err := ValidateDecodeOptions(nestedDiag...); err != nil {
		t.Fatalf("mutating nested diagnosticChildOption parent broke staged snapshot: %v", err)
	}
	var reportLog ViolationLog
	tolParent := []DecodeOption{WithDecodeLimits(DecodeLimits{MaxWork: 1})}
	tolNested, tolCommit := StageDecodeReports([]DecodeOption{WithTolerance(&reportLog), ChildDecodeContext(tolParent, "field")})
	tolParent[0] = nil
	if err := ValidateDecodeOptions(tolNested...); err != nil {
		t.Fatalf("mutating nested diagnosticChildOption parent under tolerance broke staged snapshot: %v", err)
	}
	tolCommit(false)

	forcedFresh := []DecodeOption{ForceGeneratedBERLightForTesting()}
	if allocs := testing.AllocsPerRun(50, func() {
		s, stage := StageGeneratedBERDecode(forcedFresh)
		stage.Finish(false)
		_ = s
	}); allocs != 1 {
		t.Fatalf("StageGeneratedBERDecode(forcedLight) allocated %.0f objects, want 1", allocs)
	}
}

func TestCompletedTrackerDoesNotBypassStandaloneAlphabetValidation(t *testing.T) {
	opts := TrackBERForm(nil)
	wire := []byte{0x30, 0x03, 0x48, 0x01, 'A'}

	staged, stage := StageGeneratedBERDecode(opts)
	owned, err := OwnGeneratedBERInput(wire, staged)
	if err != nil {
		t.Fatal(err)
	}
	prepared, ctx, err := PrepareGeneratedBERInput(owned, staged)
	if err != nil {
		t.Fatal(err)
	}
	_, content, _, err := DecodeConstructedContent(prepared)
	if err != nil {
		t.Fatal(err)
	}
	t0, _, val0, err := DecodeTLV(content, ctx...)
	if err != nil {
		t.Fatal(err)
	}
	otid, err := DecodeImplicitOctetStringValue(t0.Constructed, val0, ctx...)
	if err != nil {
		t.Fatal(err)
	}
	stage.Finish(true)

	if _, err := DecodeImplicitStringValue(tag.TagNumericString, false, otid, opts...); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("standalone DecodeImplicitStringValue after completed root = %v, want ErrInvalidValue", err)
	}
}

func TestFailedRootDecodeEndsPreflightForChildReuse(t *testing.T) {
	for _, tc := range []struct {
		name      string
		wrapChild func([]DecodeOption) []DecodeOption
	}{
		{"ChildDecodeOptions", func(o []DecodeOption) []DecodeOption { return ChildDecodeOptions(o, "envelope") }},
		{"ChildDecodeContext", func(o []DecodeOption) []DecodeOption { return []DecodeOption{ChildDecodeContext(o, "envelope")} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := TrackBERForm(nil)
			// SEQUENCE { [APPLICATION 8] IMPLICIT OCTET STRING { SEQUENCE { OID 2.2.3, NumericString "A" } } }
			wire := []byte{0x30, 0x0b, 0x48, 0x09, 0x30, 0x07, 0x06, 0x02, 0x2a, 0x03, 0x12, 0x01, 'A'}

			staged, stage := StageGeneratedBERDecode(opts)
			owned, err := OwnGeneratedBERInput(wire, staged)
			if err != nil {
				t.Fatal(err)
			}
			prepared, ctx, err := PrepareGeneratedBERInput(owned, staged)
			if err != nil {
				t.Fatal(err)
			}
			_, content, _, err := DecodeConstructedContent(prepared)
			if err != nil {
				t.Fatal(err)
			}
			t0, _, val0, err := DecodeTLV(content, ctx...)
			if err != nil {
				t.Fatal(err)
			}
			otid, err := DecodeImplicitOctetStringValue(t0.Constructed, val0, ctx...)
			if err != nil {
				t.Fatal(err)
			}
			// Simulate size-constraint failure before CompleteGeneratedBERDecode.
			stage.Finish(false)

			childOpts := tc.wrapChild(opts)
			s2, stage2 := StageGeneratedBERDecode(childOpts)
			defer stage2.Finish(false)
			owned2, err := OwnGeneratedBERInput(otid, s2)
			if err != nil {
				t.Fatal(err)
			}
			prep2, ctx2, err := PrepareGeneratedBERInput(owned2, s2)
			if err != nil {
				t.Fatal(err)
			}
			// Simulate generated PrivateExtension: DecodeTLV + MarkPreflightOpaque + CompleteGeneratedBERDecode.
			_, inner, _, err := DecodeConstructedContent(prep2)
			if err != nil {
				t.Fatal(err)
			}
			_, oidLen, _, err := DecodeTLV(inner)
			if err != nil {
				t.Fatal(err)
			}
			_, extLen, _, err := DecodeTLV(inner[oidLen:])
			if err != nil {
				t.Fatal(err)
			}
			MarkPreflightOpaque(ctx2, "extType", inner[oidLen:], extLen)
			type stub struct{ berReplayNode_ *ReplayNode }
			v := &stub{}
			if !BERNeedsPreservation(ctx2) {
				t.Fatal("expected deferred invalid NumericString to require preservation/finalization")
			}
			v.berReplayNode_ = CaptureGeneratedBERReplay(prep2, ctx2)
			err = CompleteGeneratedBERDecode(ctx2, v, func(*stub, ...EncodeOption) ([]byte, error) { return prep2, nil })
			if !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("second decode after failed root accepted invalid NumericString: %v", err)
			}
		})
	}
}

func TestReusedProofContextRespectsUpdatedMaxWorkOwnership(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		mut  int
	}{
		{"light-definite", []byte{0x30, 0x03, 0x48, 0x01, 'A'}, 4},
		{"proof-indefinite", []byte{0x30, 0x80, 0x48, 0x01, 'A', 0x00, 0x00}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := TrackBERForm([]DecodeOption{WithDecodeLimits(DecodeLimits{MaxWork: 4})})
			p, err := OwnGeneratedBERInput([]byte{0x30, 0x80, 0x00, 0x00}, opts)
			if err != nil {
				t.Fatal(err)
			}
			_, ctx, err := PrepareGeneratedBERInput(p, opts)
			if err != nil {
				t.Fatal(err)
			}

			wire := append([]byte(nil), tc.wire...)
			callOpts := []DecodeOption{ctx[0], WithDecodeLimits(DecodeLimits{MaxWork: len(wire)})}
			staged, stage := StageGeneratedBERDecode(callOpts)
			defer stage.Finish(true)
			owned, err := OwnGeneratedBERInput(wire, staged)
			if err != nil {
				t.Fatal(err)
			}
			prepared, ctx2, err := PrepareGeneratedBERInput(owned, staged)
			if err != nil {
				t.Fatal(err)
			}
			_, content, _, err := DecodeConstructedContent(prepared)
			if err != nil {
				t.Fatal(err)
			}
			t0, _, val0, err := DecodeTLV(content, ctx2...)
			if err != nil {
				t.Fatal(err)
			}
			otid, err := DecodeImplicitOctetStringValue(t0.Constructed, val0, ctx2...)
			if err != nil {
				t.Fatal(err)
			}
			node := CaptureGeneratedBERReplay(prepared, ctx2)

			wire[tc.mut] = 'B'
			if len(otid) != 1 || otid[0] != 'A' {
				t.Fatalf("decoded field aliased caller input after MaxWork increase: %q", otid)
			}
			if node != nil && node.original[tc.mut] != 'A' {
				t.Fatalf("captured replay aliased caller input after MaxWork increase: %x", node.original)
			}
		})
	}
}

func TestPackedProofSpan255Vs256BoundaryAndPooledProofSafety(t *testing.T) {
	makeSeq := func(totalLen int) []byte {
		// 30 81 <L> 04 81 <innerLen> <payload...>  (header: 3 + 3 = 6 bytes)
		innerLen := totalLen - 6
		buf := make([]byte, totalLen)
		buf[0] = 0x30
		buf[1] = 0x81
		buf[2] = byte(totalLen - 3)
		buf[3] = 0x04
		buf[4] = 0x81
		buf[5] = byte(innerLen)
		for i := 6; i < totalLen; i++ {
			buf[i] = byte('a' + (i % 26))
		}
		return buf
	}
	for _, tc := range []struct {
		name     string
		wire     []byte
		wantTiny bool
	}{
		{"seq-255-tiny", makeSeq(255), true},
		{"seq-256-short", makeSeq(256), false},
		{"prim-255-tiny", func() []byte {
			// Single canonical primitive: tag 0x48, short length 125 => 127 B (within fast path)
			b := make([]byte, 127)
			b[0] = 0x48
			b[1] = 125
			return b
		}(), true},
		{"prim-256-short", func() []byte {
			b := make([]byte, 256)
			b[0] = 0x48
			b[1] = 0x81
			b[2] = 253
			return b
		}(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			staged, stage := StageGeneratedBERDecode([]DecodeOption{ForceGeneratedBERProofForTesting()})
			owned, err := OwnGeneratedBERInput(tc.wire, staged)
			if err != nil {
				t.Fatal(err)
			}
			prepared, ctx, err := PrepareGeneratedBERInput(owned, staged)
			if err != nil {
				t.Fatal(err)
			}
			opt := ctx[0].(*generatedDecodeOption)
			if opt.source.hasTinySpans != tc.wantTiny {
				t.Fatalf("len=%d hasTinySpans=%v, want %v", len(tc.wire), opt.source.hasTinySpans, tc.wantTiny)
			}
			if !tc.wantTiny && opt.source.shortSpansPtr == nil {
				t.Fatalf("len=%d expected shortSpansPtr != nil", len(tc.wire))
			}
			if !opt.source.validElement(prepared) {
				t.Fatalf("len=%d root not recognized as validElement", len(tc.wire))
			}
			if tc.wire[0] == 0x30 {
				if !opt.source.validElement(prepared[3:]) {
					t.Fatalf("len=%d child OCTET STRING not recognized as validElement", len(tc.wire))
				}
				if _, total, _, err := DecodeTLV(prepared[3:], ctx...); err != nil || total != len(prepared)-3 {
					t.Fatalf("len=%d DecodeTLV child: total=%d err=%v", len(tc.wire), total, err)
				}
			}
			// Calling Finish twice must be idempotent and safe.
			stage.Finish(true)
			stage.Finish(true)
		})
	}

	// Concurrent stress test of pooled proof buffers (root + reconstructed IMPLICIT sub-proofs).
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			smallSeq := []byte{0x30, 0x06, 0x80, 0x01, byte(id), 0x81, 0x01, byte(id + 1)}
			primWire := []byte{0x48, 0x02, byte(id), 0x55}
			for iter := 0; iter < 150; iter++ {
				for _, wire := range [][]byte{smallSeq, primWire} {
					staged, stage := StageGeneratedBERDecode([]DecodeOption{ForceGeneratedBERProofForTesting()})
					owned, err := OwnGeneratedBERInput(wire, staged)
					if err != nil {
						t.Errorf("own err: %v", err)
						stage.Finish(false)
						return
					}
					prepared, ctx, err := PrepareGeneratedBERInput(owned, staged)
					if err != nil {
						t.Errorf("prepare err: %v", err)
						stage.Finish(false)
						return
					}
					if wire[0] == 0x30 {
						recon, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagOctetString, prepared[2:5])
						if err != nil {
							t.Errorf("reconstruct err: %v", err)
							stage.Finish(false)
							return
						}
						childOpts := ChildDecodeOptions(ctx, "f0")
						childOwned, err := OwnGeneratedBERInput(recon, childOpts)
						if err != nil {
							t.Errorf("child own err: %v", err)
							stage.Finish(false)
							return
						}
						if _, _, err := PrepareGeneratedBERInput(childOwned, childOpts); err != nil {
							t.Errorf("child prepare err: %v", err)
							stage.Finish(false)
							return
						}
					}
					stage.Finish(iter%2 == 0)
				}
			}
		}(g)
	}
	wg.Wait()

	// Spilling pooled inline provenance (> pooledWireProvCap) into form.diag must clear
	// all transferred backing entries before returning bp to berProofPool.
	root := []byte{0x30, 0x03, 0x80, 0x01, 0x01}
	stagedSpill, spillStage := StageGeneratedBERDecode([]DecodeOption{ForceGeneratedBERProofForTesting()})
	ownedSpill, err := OwnGeneratedBERInput(root, stagedSpill)
	if err != nil {
		t.Fatal(err)
	}
	_, ctxSpill, err := PrepareGeneratedBERInput(ownedSpill, stagedSpill)
	if err != nil {
		t.Fatal(err)
	}
	spillForm := decodeFormState(ctxSpill)
	if spillForm == nil || spillForm.proof == nil || spillForm.proof.pooled == nil {
		t.Fatal("expected pooled proof on private forced-proof stage")
	}
	bp := spillForm.proof.pooled
	for i := 0; i < pooledWireProvCap+1; i++ {
		if _, err := ReconstructImplicitBERElement(tag.ClassUniversal, tag.TagOctetString, ownedSpill[2:5], ctxSpill...); err != nil {
			t.Fatalf("retag %d: %v", i, err)
		}
	}
	if spillForm.diag == nil || spillForm.inlineProvCount != 0 {
		t.Fatalf("expected provenance spillover after %d retags, got diag=%v count=%d", pooledWireProvCap+1, spillForm.diag, spillForm.inlineProvCount)
	}
	for i, e := range bp.inlineProv {
		if e.dst != nil || e.hdrSrc != nil || e.bodySrc != nil {
			t.Fatalf("pooled inlineProv[%d] retained pointers after spill: %+v", i, e)
		}
	}
	spillStage.Finish(true)
}

func TestReconstructImplicitBERElementInvalidTagPrecedence(t *testing.T) {
	_, err := ReconstructImplicitBERElement(tag.ClassUniversal, -1, nil)
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("ReconstructImplicitBERElement(ClassUniversal, -1, nil) err = %v, want ErrTruncated", err)
	}
}
