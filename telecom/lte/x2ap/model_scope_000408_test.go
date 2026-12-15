// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s14 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s14"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
)

// ErrorIndicationSuccessfulBinding is the concrete SuccessfulBinding[ErrorIndication].
type ErrorIndicationSuccessfulBinding struct {
	context  s00.X2apInternalCodecContext
	capture  func(s15.ErrorIndication, aper.DecodeState) (s15.ErrorIndication, aper.Snapshot)
	compare  func(s15.ErrorIndication, aper.Snapshot, aper.DecodeBudget) aper.ReplayPlan
	info     s00.ProcedureInfo
	validate func(*s15.ErrorIndication, *aper.DecodeBudget) (s08.ValidationReport, error)
	encode   func(*s15.ErrorIndication, bool, *aper.DecodeBudget) ([]byte, error)
	decode   func([]byte, aper.DecodeState) (s15.ErrorIndication, error)
	inject   func(s15.ErrorIndication) s14.SuccessfulValue
}
