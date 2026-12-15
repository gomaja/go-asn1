// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	bytes "bytes"
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
	testing "testing"
)

func TestNestedWithoutReplaySequenceBitmap(t *testing.T) {
	cd := s04.CriticalityDiagnostics{}
	if err := cd.SetExtension(0, []byte{0x80}); err != nil {
		t.Fatal(err)
	}
	*s04.X2apInternalCriticalityDiagnosticsFieldExtCount(&cd) = 3
	*s04.X2apInternalCriticalityDiagnosticsFieldExtPresent(&cd) = append(*s04.X2apInternalCriticalityDiagnosticsFieldExtPresent(&cd), false, false, false)
	*s04.X2apInternalCriticalityDiagnosticsFieldExtData(&cd) = append(*s04.X2apInternalCriticalityDiagnosticsFieldExtData(&cd), nil, nil, nil)
	wire := listByteapiMust(cd.MarshalAPER())
	var original s04.CriticalityDiagnostics
	if _, err := original.UnmarshalAPER(wire); err != nil {
		t.Fatal(err)
	}
	field := errorIndicationIEFieldapiMust(s08.ErrorIndicationIEs().CriticalityDiagnostics().New(original))
	body := s15.ErrorIndication{ProtocolIEs: s08.ErrorIndicationIEContainer{field}}
	outer := s15.X2APPDU{Choice: s00.X2APPDUChoiceInitiatingMessage, InitiatingMessage: &s15.InitiatingMessage{ProcedureCode: s00.IdErrorIndication, Criticality: s00.CriticalityIgnore, Value: s15.X2apInternalConstructT15InitiatingValueF4codeF19bodyErrorIndication(s00.IdErrorIndication, &body)}}
	parentWire := listByteapiMust(outer.MarshalAPER())
	var received s15.X2APPDU
	if _, err := received.UnmarshalAPER(parentWire); err != nil {
		t.Fatal(err)
	}
	for _, source := range []s15.X2APPDU{received, outer} {
		copy := source.WithoutReplay()
		if got, want := listByteapiMust(copy.MarshalAPER()), listByteapiMust(source.MarshalAPER(aper.WithoutReplay())); !bytes.Equal(got, want) {
			t.Fatalf("root copy = %x, option = %x", got, want)
		}
	}
	fresh := original.WithoutReplay()
	body.ProtocolIEs[0] = errorIndicationIEFieldapiMust(s08.ErrorIndicationIEs().CriticalityDiagnostics().New(fresh))
	if got, want := listByteapiMust(outer.MarshalAPER()), listByteapiMust(outer.MarshalAPER(aper.WithoutReplay())); !bytes.Equal(got, want) {
		t.Fatalf("nested bitmap = %x, option = %x", got, want)
	}
	if !bytes.Equal(listByteapiMust(original.MarshalAPER()), wire) {
		t.Fatal("fresh copy changed original bitmap")
	}
	if !bytes.Equal(listByteapiMust(received.MarshalAPER()), parentWire) {
		t.Fatal("fresh copy changed received parent")
	}
}
