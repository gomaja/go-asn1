// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s01 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s01"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	testing "testing"
)

func TestGenericFieldReceivedFormKeepsSourcePath(t *testing.T) {
	field := errorIndicationIEFieldapiMust(s08.ErrorIndicationIEs().NewOpaque(65532, s00.CriticalityIgnore, []byte{0}))
	initial := s15.ErrorIndication{ProtocolIEs: s08.ErrorIndicationIEContainer{field}}
	var received s15.ErrorIndication
	if _, err := received.UnmarshalAPER(listByteapiMust(initial.MarshalAPER())); err != nil {
		t.Fatal(err)
	}
	if got := received.ProtocolIEs[0].ReceivedForm().Location().Path; got != "ProtocolIEField" {
		t.Errorf("IE path=%q", got)
	}
	diagnostics := s04.CriticalityDiagnostics{IEExtensions: s01.CriticalityDiagnosticsExtIEsExtContainer{criticalityDiagnosticsExtIEsExtFieldapiMust(s04.CriticalityDiagnosticsExtIEs().NewOpaque(65532, s00.CriticalityIgnore, []byte{0}))}}
	var next s04.CriticalityDiagnostics
	if _, err := next.UnmarshalAPER(listByteapiMust(diagnostics.MarshalAPER())); err != nil {
		t.Fatal(err)
	}
	if got := next.IEExtensions[0].ReceivedForm().Location().Path; got != "ProtocolExtensionField" {
		t.Errorf("extension path=%q", got)
	}
	private := privateMessageapiMust(s15.NewPrivateMessage(s00.PrivateMessageIEsValuePrivateIEContainer{privateMessageIEsValuePrivateIEFieldapiMust(s00.PrivateMessageIEs().NewOpaque(privateIEIDapiMust(s00.NewPrivateIEIDLocal(1)), s00.CriticalityIgnore, []byte{0}))}))
	var message s15.PrivateMessage
	if _, err := message.UnmarshalAPER(listByteapiMust(private.MarshalAPER())); err != nil {
		t.Fatal(err)
	}
	if got := message.PrivateIEs[0].ReceivedForm().Location().Path; got != "PrivateIEField" {
		t.Errorf("private path=%q", got)
	}
}
