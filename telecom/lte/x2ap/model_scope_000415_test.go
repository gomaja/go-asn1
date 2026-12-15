// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	fmt "fmt"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s10 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s10"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
)

// Build validates the body and constructs the bound procedure message.
func (b ErrorIndicationUnsuccessfulBinding) Build(body s15.ErrorIndication, options ...aper.BuildOption) (s10.UnsuccessfulOutcome, error) {
	if b.validate == nil || b.encode == nil || b.decode == nil || b.inject == nil {
		return s10.UnsuccessfulOutcome{}, aper.OperationError(aper.ErrInvalidValue, "Build")
	}
	budget, err := aper.BuildBudget(options...)
	if err != nil {
		return s10.UnsuccessfulOutcome{}, aper.OperationError(err, "Build")
	}
	report, err := b.validate(&body, budget)
	if err != nil {
		return s10.UnsuccessfulOutcome{}, aper.OperationError(err, "Build")
	}
	if *s08.X2apInternalValidationReportFieldErr(&report) != nil {
		return s10.UnsuccessfulOutcome{}, aper.OperationError(*s08.X2apInternalValidationReportFieldErr(&report), "Build")
	}
	if issues := s08.X2apInternalBuildBlockingIssues(report); len(issues) != 0 {
		return s10.UnsuccessfulOutcome{}, aper.OperationError(&s08.BuildError{Issues: issues}, "Build")
	}
	_, err = b.encode(&body, false, budget)
	if err != nil {
		return s10.UnsuccessfulOutcome{}, aper.OperationError(fmt.Errorf("unsuccessfulOutcome.value: %w", err), "Build")
	}
	if err := aper.ChargeValue(aper.NewBudgetBuffer(budget), body); err != nil {
		return s10.UnsuccessfulOutcome{}, aper.OperationError(err, "Build")
	}
	return s10.UnsuccessfulOutcome{ProcedureCode: b.info.Code, Criticality: b.info.Criticality, Value: b.inject(body)}, aper.OperationError(nil, "Build")
}
