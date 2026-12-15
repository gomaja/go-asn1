// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s06 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s06"
	s07 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s07"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s09 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s09"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
	testing "testing"
)

func TestZeroKnownTableValueIsInvalid(t *testing.T) {
	field := s06.ERABsAdmittedItemIEField{Id: 0, Criticality: s00.CriticalityIgnore}
	bb := aper.NewBitBuffer()
	apiRefused(t, s06.X2apInternalERABsAdmittedItemIEFieldMarshalAPERTo(&field, bb))
	if bb.BitPos() != 0 {
		t.Fatal("invalid zero table value emitted field bits")
	}
	list := s07.ERABsAdmittedList{field}
	report := s08.ValidationReport{Complete: true}
	s09.X2apInternalWalkValidationERABsAdmittedList(&list, &report, "ERABsAdmittedList", false)
	apiHas(t, report, s00.ValueIDMismatch)
}
