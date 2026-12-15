// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	bytes "bytes"
	errors "errors"
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s01 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s01"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s09 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s09"
	s10 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s10"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	testing "testing"
)

// TS 36.423 V19.1.0 §§9.3.1, 9.3.4 and §10: decoding retains
// structurally readable messages; checked construction reports their errors.
func TestTypedStructuralValidation(t *testing.T) {
	table := s08.ErrorIndicationIEs()
	cause := errorIndicationIEFieldapiMust(table.Cause().New(apiCause()))
	diagnostics := errorIndicationIEFieldapiMust(table.CriticalityDiagnostics().New(s04.CriticalityDiagnostics{}))
	for _, tc := range []struct {
		name   string
		fields s08.ErrorIndicationIEContainer
		code   s00.ValidationCode
	}{
		{"unknown repeated", s08.ErrorIndicationIEContainer{errorIndicationIEFieldapiMust(table.NewOpaque(65532, s00.CriticalityIgnore, []byte{0})), errorIndicationIEFieldapiMust(table.NewOpaque(65532, s00.CriticalityIgnore, []byte{0}))}, s00.RepeatedIE},
		{"repeated", s08.ErrorIndicationIEContainer{cause, cause}, s00.RepeatedIE},
		{"order", s08.ErrorIndicationIEContainer{diagnostics, cause}, s00.WrongOrder},
		{"criticality", s08.ErrorIndicationIEContainer{func() s08.ErrorIndicationIEField {
			v := cause
			v.Criticality = s00.CriticalityReject
			return v
		}()}, s00.WrongCriticality},
		{"not allowed", s08.ErrorIndicationIEContainer{errorIndicationIEFieldapiMust(table.NewOpaque(405, s00.CriticalityIgnore, []byte{0}))}, s00.NotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := s15.ErrorIndication{ProtocolIEs: tc.fields}
			report, err := s15.ValidateErrorIndication(&body)
			if err != nil {
				t.Fatal(err)
			}
			apiHas(t, report, tc.code)
			_, err = s15.NewErrorIndication(tc.fields)
			var build *s08.BuildError
			if !errors.As(err, &build) {
				t.Fatalf("builder accepted invalid message: %v", err)
			}
			wire, err := body.MarshalAPER()
			if err != nil {
				t.Fatal(err)
			}
			var received s15.ErrorIndication
			if _, err = received.UnmarshalAPER(wire); err != nil {
				t.Fatal(err)
			}
			again, err := received.MarshalAPER()
			if err != nil || !bytes.Equal(wire, again) {
				t.Fatal("structural violation did not replay")
			}
		})
	}
	missing := s10.X2SetupFailure{}
	report, err := s10.ValidateX2SetupFailure(&missing)
	if err != nil {
		t.Fatal(err)
	}
	apiHas(t, report, s00.MissingMandatory)
	if _, err := s10.NewX2SetupFailure(nil); err == nil {
		t.Fatal("builder invented missing mandatory IE")
	}
	unknown := errorIndicationIEFieldapiMust(table.NewOpaque(65532, s00.CriticalityIgnore, []byte{0}))
	body := s15.ErrorIndication{ProtocolIEs: s08.ErrorIndicationIEContainer{cause, unknown, diagnostics}}
	report, err = s15.ValidateErrorIndication(&body)
	if err != nil {
		t.Fatal(err)
	}
	for _, issue := range report.Issues {
		if issue.Code == s00.WrongOrder || issue.Severity == s00.ValidationSeverityError {
			t.Errorf("unknown affected order: %+v", issue)
		}
	}
	if _, err := s15.NewErrorIndication(body.ProtocolIEs); err != nil {
		t.Fatal(err)
	}
	// A known extension ID is known even when absent from this empty extension table.
	cd := s04.CriticalityDiagnostics{IEExtensions: s01.CriticalityDiagnosticsExtIEsExtContainer{criticalityDiagnosticsExtIEsExtFieldapiMust(s04.CriticalityDiagnosticsExtIEs().NewOpaque(405, s00.CriticalityIgnore, []byte{0}))}}
	report = s08.ValidationReport{Complete: true}
	s09.X2apInternalWalkValidationCriticalityDiagnostics(&cd, &report, "CriticalityDiagnostics", false)
	apiHas(t, report, s00.NotAllowed)
}
