// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
)

// Codec returns the complete APER codec for the bound source value.
func (b ErrorIndicationUnsuccessfulBinding) Codec() s15.ErrorIndicationValueCodec {
	if b.validate == nil || b.encode == nil || b.decode == nil || b.inject == nil {
		return s15.ErrorIndicationValueCodec{}
	}
	return s15.X2apInternalConstructT25ErrorIndicationValueCodecF4pathF6decodeF6encodeF7captureF7compareF7context(aper.Path(b.info.Rule.Assignment.Assignment), b.decode, func(value s15.ErrorIndication, fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
		return b.encode(&value, fresh, budget)
	}, b.capture, b.compare, b.context)

}
