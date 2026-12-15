// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s07 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s07"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
)

// ERABsToBeSetupItemIEFieldValueCodec is the concrete ValueCodec[ERABsToBeSetupItemIEField].
type ERABsToBeSetupItemIEFieldValueCodec struct {
	context s00.X2apInternalCodecContext
	capture func(s07.ERABsToBeSetupItemIEField, aper.DecodeState) (s07.ERABsToBeSetupItemIEField, aper.Snapshot)
	compare func(s07.ERABsToBeSetupItemIEField, aper.Snapshot, aper.DecodeBudget) aper.ReplayPlan
	path    aper.Path
	decode  func([]byte, aper.DecodeState) (s07.ERABsToBeSetupItemIEField, error)
	encode  func(s07.ERABsToBeSetupItemIEField, bool, *aper.DecodeBudget) ([]byte, error)
}
