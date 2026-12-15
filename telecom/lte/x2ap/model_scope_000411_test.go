// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	fmt "fmt"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s14 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s14"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
)

// Build validates the body and constructs the bound procedure message.
func (b ErrorIndicationSuccessfulBinding) Build(body s15.ErrorIndication, options ...aper.BuildOption) (s14.SuccessfulOutcome, error) {
	if b.validate == nil || b.encode == nil || b.decode == nil || b.inject == nil {
		return s14.SuccessfulOutcome{}, aper.OperationError(aper.ErrInvalidValue, "Build")
	}
	budget, err := aper.BuildBudget(options...)
	if err != nil {
		return s14.SuccessfulOutcome{}, aper.OperationError(err, "Build")
	}
	report, err := b.validate(&body, budget)
	if err != nil {
		return s14.SuccessfulOutcome{}, aper.OperationError(err, "Build")
	}
	if *s08.X2apInternalValidationReportFieldErr(&report) != nil {
		return s14.SuccessfulOutcome{}, aper.OperationError(*s08.X2apInternalValidationReportFieldErr(&report), "Build")
	}
	if issues := s08.X2apInternalBuildBlockingIssues(report); len(issues) != 0 {
		return s14.SuccessfulOutcome{}, aper.OperationError(&s08.BuildError{Issues: issues}, "Build")
	}
	_, err = b.encode(&body, false, budget)
	if err != nil {
		return s14.SuccessfulOutcome{}, aper.OperationError(fmt.Errorf("successfulOutcome.value: %w", err), "Build")
	}
	if err := aper.ChargeValue(aper.NewBudgetBuffer(budget), body); err != nil {
		return s14.SuccessfulOutcome{}, aper.OperationError(err, "Build")
	}
	return s14.SuccessfulOutcome{ProcedureCode: b.info.Code, Criticality: b.info.Criticality, Value: b.inject(body)}, aper.OperationError(nil, "Build")
}
