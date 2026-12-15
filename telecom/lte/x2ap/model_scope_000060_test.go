// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	bytes "bytes"
	errors "errors"
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s10 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s10"
	s14 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s14"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	s16 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s16"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
	testing "testing"
)

func TestAllOutcomeSelectors(t *testing.T) {
	failure := x2SetupFailureapiMust(s10.NewX2SetupFailure(s04.X2SetupFailureIEContainer{x2SetupFailureIEFieldapiMust(s04.X2SetupFailureIEs().Cause().New(apiCause()))}))
	for _, opaque := range []bool{false, true} {
		initiating := initiatingMessageapiMust(s15.ErrorIndicationProcedure().Initiating().Build(s15.ErrorIndication{}))
		successful := successfulOutcomeapiMust(s15.ResetProcedure().Successful().Build(s14.ResetResponse{}))
		unsuccessful := unsuccessfulOutcomeapiMust(s16.X2SetupProcedure().Unsuccessful().Build(failure))
		if opaque {
			initiating = initiatingMessageapiMust(s15.NewOpaqueInitiatingMessage(250, s00.CriticalityIgnore, []byte{0}))
			successful = successfulOutcomeapiMust(s14.NewOpaqueSuccessfulOutcome(250, s00.CriticalityIgnore, []byte{0}))
			unsuccessful = unsuccessfulOutcomeapiMust(s10.NewOpaqueUnsuccessfulOutcome(250, s00.CriticalityIgnore, []byte{0}))
		}
		t.Run("initiating", func(t *testing.T) {
			wire := listByteapiMust(initiating.MarshalAPER())
			var received s15.InitiatingMessage
			if _, err := received.UnmarshalAPER(wire); err != nil {
				t.Fatal(err)
			}
			for _, v := range []s15.InitiatingMessage{initiating, received} {
				original := v.ProcedureCode
				v.ProcedureCode++
				bb := aper.NewBitBuffer()
				apiRefused(t, s15.X2apInternalInitiatingMessageMarshalAPERTo(&v, bb))
				if bb.BitPos() != 0 {
					t.Fatal("emitted envelope bits before selector refusal")
				}
				for _, options := range [][]aper.EncodeOption{nil, {aper.WithoutReplay()}} {
					_, err := v.MarshalAPER(options...)
					apiRefused(t, err)
				}
				pdu := s15.X2APPDU{Choice: s00.X2APPDUChoiceInitiatingMessage, InitiatingMessage: &v}
				r, err := s16.ValidateMessage(&pdu)
				if err != nil {
					t.Fatal(err)
				}
				apiHas(t, r, s00.ValueIDMismatch)
				_, err = s16.NewX2APPDUInitiatingMessage(v)
				var build *s08.BuildError
				if !errors.As(err, &build) {
					t.Fatal("PDU builder accepted selector mismatch")
				}
				v.ProcedureCode = original
				if !bytes.Equal(listByteapiMust(v.MarshalAPER()), wire) {
					t.Fatal("restored selector lost replay")
				}
			}
		})
		t.Run("successful", func(t *testing.T) {
			wire := listByteapiMust(successful.MarshalAPER())
			var received s14.SuccessfulOutcome
			if _, err := received.UnmarshalAPER(wire); err != nil {
				t.Fatal(err)
			}
			for _, v := range []s14.SuccessfulOutcome{successful, received} {
				original := v.ProcedureCode
				v.ProcedureCode++
				bb := aper.NewBitBuffer()
				apiRefused(t, s14.X2apInternalSuccessfulOutcomeMarshalAPERTo(&v, bb))
				if bb.BitPos() != 0 {
					t.Fatal("emitted envelope bits before selector refusal")
				}
				for _, options := range [][]aper.EncodeOption{nil, {aper.WithoutReplay()}} {
					_, err := v.MarshalAPER(options...)
					apiRefused(t, err)
				}
				pdu := s15.X2APPDU{Choice: s00.X2APPDUChoiceSuccessfulOutcome, SuccessfulOutcome: &v}
				r, err := s16.ValidateMessage(&pdu)
				if err != nil {
					t.Fatal(err)
				}
				apiHas(t, r, s00.ValueIDMismatch)
				_, err = s16.NewX2APPDUSuccessfulOutcome(v)
				var build *s08.BuildError
				if !errors.As(err, &build) {
					t.Fatal("PDU builder accepted selector mismatch")
				}
				v.ProcedureCode = original
				if !bytes.Equal(listByteapiMust(v.MarshalAPER()), wire) {
					t.Fatal("restored selector lost replay")
				}
			}
		})
		t.Run("unsuccessful", func(t *testing.T) {
			wire := listByteapiMust(unsuccessful.MarshalAPER())
			var received s10.UnsuccessfulOutcome
			if _, err := received.UnmarshalAPER(wire); err != nil {
				t.Fatal(err)
			}
			for _, v := range []s10.UnsuccessfulOutcome{unsuccessful, received} {
				original := v.ProcedureCode
				v.ProcedureCode++
				bb := aper.NewBitBuffer()
				apiRefused(t, s10.X2apInternalUnsuccessfulOutcomeMarshalAPERTo(&v, bb))
				if bb.BitPos() != 0 {
					t.Fatal("emitted envelope bits before selector refusal")
				}
				for _, options := range [][]aper.EncodeOption{nil, {aper.WithoutReplay()}} {
					_, err := v.MarshalAPER(options...)
					apiRefused(t, err)
				}
				pdu := s15.X2APPDU{Choice: s00.X2APPDUChoiceUnsuccessfulOutcome, UnsuccessfulOutcome: &v}
				r, err := s16.ValidateMessage(&pdu)
				if err != nil {
					t.Fatal(err)
				}
				apiHas(t, r, s00.ValueIDMismatch)
				_, err = s16.NewX2APPDUUnsuccessfulOutcome(v)
				var build *s08.BuildError
				if !errors.As(err, &build) {
					t.Fatal("PDU builder accepted selector mismatch")
				}
				v.ProcedureCode = original
				if !bytes.Equal(listByteapiMust(v.MarshalAPER()), wire) {
					t.Fatal("restored selector lost replay")
				}
			}
		})
	}
}
