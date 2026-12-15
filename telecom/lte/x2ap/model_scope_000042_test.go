// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s13 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s13"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
	testing "testing"
)

func FuzzAPERProtocolIEField(f *testing.F) {
	f.Add(asn1VectorHexForFuzz("12344001aa"))
	f.Fuzz(func(t *testing.T, input []byte) {
		var field s13.HandoverRequestIEField
		bb := aper.NewBitBufferFromBytes(input)
		if err := s13.X2apInternalHandoverRequestIEFieldUnmarshalAPERFrom(&field, bb); err != nil {
			return
		}
		_, _ = aper.CaptureFinalBits(bb, "ProtocolIEField[HandoverRequestIEValue]")
	})
}
