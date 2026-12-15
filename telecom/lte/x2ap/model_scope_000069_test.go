// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s10 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s10"
	s14 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s14"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	testing "testing"
)

func TestUnboundProcedureBindingsRefuse(t *testing.T) {
	var initiating s15.ErrorIndicationInitiatingBinding
	if _, err := initiating.Build(s15.ErrorIndication{}); err == nil {
		t.Fatal("unbound initiating binding built")
	}
	if _, err := initiating.Codec().New(s15.ErrorIndication{}); err == nil {
		t.Fatal("unbound initiating codec accepted value")
	}
	var successful s14.ResetResponseSuccessfulBinding
	if _, err := successful.Build(s14.ResetResponse{}); err == nil {
		t.Fatal("unbound successful binding built")
	}
	if _, err := successful.Codec().New(s14.ResetResponse{}); err == nil {
		t.Fatal("unbound successful codec accepted value")
	}
	var unsuccessful s10.X2SetupFailureUnsuccessfulBinding
	if _, err := unsuccessful.Build(s10.X2SetupFailure{}); err == nil {
		t.Fatal("unbound unsuccessful binding built")
	}
	if _, err := unsuccessful.Codec().New(s10.X2SetupFailure{}); err == nil {
		t.Fatal("unbound unsuccessful codec accepted value")
	}
}
