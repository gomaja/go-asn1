// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
)

// ErrorIndicationIEFieldValueCodec is the concrete ValueCodec[ErrorIndicationIEField].
type ErrorIndicationIEFieldValueCodec struct {
	context s00.X2apInternalCodecContext
	capture func(s08.ErrorIndicationIEField, aper.DecodeState) (s08.ErrorIndicationIEField, aper.Snapshot)
	compare func(s08.ErrorIndicationIEField, aper.Snapshot, aper.DecodeBudget) aper.ReplayPlan
	path    aper.Path
	decode  func([]byte, aper.DecodeState) (s08.ErrorIndicationIEField, error)
	encode  func(s08.ErrorIndicationIEField, bool, *aper.DecodeBudget) ([]byte, error)
}
