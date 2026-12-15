// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s01 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s01"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s11 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s11"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
	runtime "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
	testing "testing"
)

func TestIEExtensionAndPrivateSelectors(t *testing.T) {
	field := errorIndicationIEFieldapiMust(s08.ErrorIndicationIEs().Cause().New(apiCause()))
	field.Id = 17
	bb := aper.NewBitBuffer()
	apiRefused(t, s08.X2apInternalErrorIndicationIEFieldMarshalAPERTo(&field, bb))
	if bb.BitPos() != 0 {
		t.Fatal("emitted IE bits")
	}
	body := s15.ErrorIndication{ProtocolIEs: s08.ErrorIndicationIEContainer{field}}
	r, err := s15.ValidateErrorIndication(&body)
	if err != nil {
		t.Fatal(err)
	}
	apiHas(t, r, s00.ValueIDMismatch)
	extension := traceActivationExtIEsExtFieldapiMust(s11.TraceActivationExtIEs().TraceCollectionEntityURI().New("https://example.invalid/trace"))
	extension.Id++
	bb = aper.NewBitBuffer()
	apiRefused(t, s11.X2apInternalTraceActivationExtIEsExtFieldMarshalAPERTo(&extension, bb))
	if bb.BitPos() != 0 {
		t.Fatal("emitted extension bits")
	}
	trace := s11.TraceActivation{IEExtensions: s11.TraceActivationExtIEsExtContainer{extension}}
	r = s08.ValidationReport{Complete: true}
	s11.X2apInternalWalkValidationTraceActivation(&trace, &r, "TraceActivation", false)
	apiHas(t, r, s00.ValueIDMismatch)
	for _, id := range []s00.PrivateIEID{privateIEIDapiMust(s00.NewPrivateIEIDLocal(1)), privateIEIDapiMust(s00.NewPrivateIEIDGlobal(runtime.MustObjectIdentifier("1.2.3")))} {
		private := privateMessageIEsValuePrivateIEFieldapiMust(s00.PrivateMessageIEs().NewOpaque(id, s00.CriticalityIgnore, []byte{0}))
		original := listByteapiMust(private.Id.MarshalAPER())
		if private.Id.Local != nil {
			*private.Id.Local++
		} else {
			*private.Id.Global = runtime.MustObjectIdentifier("1.2.4")
		}
		bb = aper.NewBitBuffer()
		apiRefused(t, s00.X2apInternalPrivateMessageIEsValuePrivateIEFieldMarshalAPERTo(&private, bb))
		if bb.BitPos() != 0 {
			t.Fatal("emitted private IE bits")
		}
		message := s15.PrivateMessage{PrivateIEs: s00.PrivateMessageIEsValuePrivateIEContainer{private}}
		r, err = s15.ValidatePrivateMessage(&message)
		if err != nil {
			t.Fatal(err)
		}
		apiHas(t, r, s00.ValueIDMismatch)
		if _, err := s15.NewPrivateMessage(message.PrivateIEs); err == nil {
			t.Fatal("private builder accepted mismatch")
		}
		if _, err := private.Id.UnmarshalAPER(original); err != nil {
			t.Fatal(err)
		}
		if _, err := s00.X2apInternalPrivateMessageIEsValueEncode(private.Value); err != nil {
			t.Fatal(err)
		}
	}
	// Empty-table opaque values retain their selector just as typed values do.
	opaque := criticalityDiagnosticsExtIEsExtFieldapiMust(s04.CriticalityDiagnosticsExtIEs().NewOpaque(65532, s00.CriticalityIgnore, []byte{0}))
	opaque.Id--
	bb = aper.NewBitBuffer()
	apiRefused(t, s01.X2apInternalCriticalityDiagnosticsExtIEsExtFieldMarshalAPERTo(&opaque, bb))
	if bb.BitPos() != 0 {
		t.Fatal("emitted opaque extension bits")
	}
}
