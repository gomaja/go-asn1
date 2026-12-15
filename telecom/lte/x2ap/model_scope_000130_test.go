// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	bytes "bytes"
	s01 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s01"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s09 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s09"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
	testing "testing"
)

func TestSemanticEqualityIgnoresMandatorySliceStorage(t *testing.T) {
	c := s09.X2APMessageCodec()
	wire := listByteapiMust(c.EncodeAPER(x2APMessageAPERValueapiMust(c.New([]byte{}))))
	v, _, err := c.DecodeAPER(wire)
	if err != nil {
		t.Fatal(err)
	}
	encoder := *s09.X2apInternalX2APMessageValueCodecFieldEncode(&c)
	*s09.X2apInternalX2APMessageValueCodecFieldEncode(&c) = func(s09.X2APMessage, bool, *aper.DecodeBudget) ([]byte, error) {
		t.Fatal("mandatory nil/empty mismatch")
		return nil, nil
	}
	v.Value = nil
	if !bytes.Equal(listByteapiMust(c.EncodeAPER(v)), wire) {
		t.Fatal("mandatory slice storage changed replay")
	}
	*s09.X2apInternalX2APMessageValueCodecFieldEncode(&c) = encoder
	var decoded s04.CriticalityDiagnostics
	wire = listByteapiMust(decoded.MarshalAPER())
	if _, err := decoded.UnmarshalAPER(wire); err != nil {
		t.Fatal(err)
	}
	decoded.IEExtensions = s01.CriticalityDiagnosticsExtIEsExtContainer{}
	if _, err := decoded.MarshalAPER(); err == nil {
		t.Fatal("optional present empty container replayed as absent")
	}
}
