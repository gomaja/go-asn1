// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	bytes "bytes"
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s09 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s09"
	s12 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s12"
	testing "testing"
)

func TestReplayHonorsCompleteCodecContext(t *testing.T) {
	message := s09.X2APMessageCodec()
	wire := listByteapiMust(message.EncodeAPER(x2APMessageAPERValueapiMust(message.New([]byte{1, 2, 3}))))
	decoded, _, err := message.DecodeAPER(wire)
	if err != nil {
		t.Fatal(err)
	}
	// Concrete holders are source-specific. Exercise the same mismatch by
	// retaining the received holder while selecting the PLMN encoder/context.
	plmn := message
	*s09.X2apInternalX2APMessageValueCodecFieldContext(&plmn) = s00.X2apInternalPLMNIdentityValueCodecFieldContextRead(s12.PLMNIdentityCodec())
	*s09.X2apInternalX2APMessageValueCodecFieldEncode(&plmn) = s00.X2apInternalPLMNIdentityValueCodecFieldEncodeRead(s12.PLMNIdentityCodec())
	got := listByteapiMust(plmn.EncodeAPER(decoded))
	want := listByteapiMust(plmn.EncodeAPER(x2APMessageAPERValueapiMust(plmn.New([]byte{1, 2, 3}))))
	if !bytes.Equal(got, want) || bytes.Equal(got, wire) {
		t.Fatal("replayed framing from a different source constraint")
	}
}
