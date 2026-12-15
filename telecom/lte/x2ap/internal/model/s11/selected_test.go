// Code generated from the locked X2AP source closure. DO NOT EDIT.

package s11

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s01 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s01"
	s02 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s02"
	s03 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s03"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s05 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s05"
	s06 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s06"
	s07 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s07"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s09 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s09"
	s10 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s10"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
	reflect "reflect"
	strings "strings"
	testing "testing"
)

type selectedUnion interface{ Selected() (any, bool) }

var selectedSink any

func selectedAssert(t *testing.T, v selectedUnion) {
	t.Helper()
	var want any
	found := false
	value := reflect.ValueOf(v)
	if !value.IsNil() {
		if opaque := value.MethodByName("Opaque").Call(nil); !opaque[1].Bool() {
			for i := 0; i < value.NumMethod(); i++ {
				m := value.Type().Method(i)
				if !strings.HasPrefix(m.Name, "As") {
					continue
				}
				r := value.Method(i).Call(nil)
				if r[1].Bool() {
					want = r[0].Interface()
					found = true
					break
				}
			}
		}
	}
	got, ok := v.Selected()
	if got != want || ok != found {
		t.Fatalf("%T Selected=(%v,%v), As oracle=(%v,%v)", v, got, ok, want, found)
	}
	if n := testing.AllocsPerRun(10, func() { selectedSink, _ = v.Selected() }); n != 0 {
		t.Fatalf("%T Selected allocations=%v", v, n)
	}
}
func TestSelectedDataForwardingAddressIndicationIEValue(t *testing.T) {
	var absent *DataForwardingAddressIndicationIEValue
	selectedAssert(t, absent)
	v := DataForwardingAddressIndicationIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(9)
		selectedAssert(t, &v)
		v.rowNewENBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(155)
		selectedAssert(t, &v)
		v.rowNewENBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(10)
		selectedAssert(t, &v)
		v.rowOldENBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(156)
		selectedAssert(t, &v)
		v.rowOldENBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(307)
		selectedAssert(t, &v)
		v.rowERABsDataForwardingAddressList = new(s07.ERABsDataForwardingAddressList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(368)
		selectedAssert(t, &v)
		v.rowCHODCIndicator = new(s00.CHODCIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(407)
		selectedAssert(t, &v)
		v.rowCHODCEarlyDataForwarding = new(s00.CHODCEarlyDataForwarding)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := DataForwardingAddressIndicationIEValue{}
		v.id = s00.ProtocolIEID(431)
		selectedAssert(t, &v)
		v.rowCPCinformationNOTIFY = new(s01.CPCinformationNOTIFY)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union DataForwardingAddressIndicationIEValue: 9 synthetic rows")
}
func TestSelectedENBEUTRANRCellResourceCoordinationReqAckIEValue(t *testing.T) {
	var absent *ENBEUTRANRCellResourceCoordinationReqAckIEValue
	selectedAssert(t, absent)
	v := ENBEUTRANRCellResourceCoordinationReqAckIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := ENBEUTRANRCellResourceCoordinationReqAckIEValue{}
		v.id = s00.ProtocolIEID(287)
		selectedAssert(t, &v)
		v.rowDataTrafficResourceIndication = new(s08.DataTrafficResourceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBEUTRANRCellResourceCoordinationReqAckIEValue{}
		v.id = s00.ProtocolIEID(288)
		selectedAssert(t, &v)
		v.rowSpectrumSharingGroupID = new(s05.SpectrumSharingGroupID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBEUTRANRCellResourceCoordinationReqAckIEValue{}
		v.id = s00.ProtocolIEID(290)
		selectedAssert(t, &v)
		v.rowListofEUTRACellsinEUTRACoordinationResp = new(s05.ListofEUTRACellsinEUTRACoordinationResp)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENBEUTRANRCellResourceCoordinationReqAckIEValue: 3 synthetic rows")
}
func TestSelectedENBEUTRANRCellResourceCoordinationReqIEValue(t *testing.T) {
	var absent *ENBEUTRANRCellResourceCoordinationReqIEValue
	selectedAssert(t, absent)
	v := ENBEUTRANRCellResourceCoordinationReqIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := ENBEUTRANRCellResourceCoordinationReqIEValue{}
		v.id = s00.ProtocolIEID(287)
		selectedAssert(t, &v)
		v.rowDataTrafficResourceIndication = new(s08.DataTrafficResourceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBEUTRANRCellResourceCoordinationReqIEValue{}
		v.id = s00.ProtocolIEID(288)
		selectedAssert(t, &v)
		v.rowSpectrumSharingGroupID = new(s05.SpectrumSharingGroupID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBEUTRANRCellResourceCoordinationReqIEValue{}
		v.id = s00.ProtocolIEID(289)
		selectedAssert(t, &v)
		v.rowListofEUTRACellsinEUTRACoordinationReq = new(s05.ListofEUTRACellsinEUTRACoordinationReq)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENBEUTRANRCellResourceCoordinationReqIEValue: 3 synthetic rows")
}
func TestSelectedEUTRANRCellResourceCoordinationRequestIEValue(t *testing.T) {
	var absent *EUTRANRCellResourceCoordinationRequestIEValue
	selectedAssert(t, absent)
	v := EUTRANRCellResourceCoordinationRequestIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := EUTRANRCellResourceCoordinationRequestIEValue{}
		v.id = s00.ProtocolIEID(285)
		selectedAssert(t, &v)
		v.rowInitiatingNodeTypeEutranrCellResourceCoordination = new(InitiatingNodeTypeEutranrCellResourceCoordination)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EUTRANRCellResourceCoordinationRequestIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EUTRANRCellResourceCoordinationRequestIEValue: 2 synthetic rows")
}
func TestSelectedEUTRANRCellResourceCoordinationResponseIEValue(t *testing.T) {
	var absent *EUTRANRCellResourceCoordinationResponseIEValue
	selectedAssert(t, absent)
	v := EUTRANRCellResourceCoordinationResponseIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := EUTRANRCellResourceCoordinationResponseIEValue{}
		v.id = s00.ProtocolIEID(286)
		selectedAssert(t, &v)
		v.rowRespondingNodeTypeEutranrCellResourceCoordination = new(RespondingNodeTypeEutranrCellResourceCoordination)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EUTRANRCellResourceCoordinationResponseIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EUTRANRCellResourceCoordinationResponseIEValue: 2 synthetic rows")
}
func TestSelectedEnGNBEUTRANRCellResourceCoordinationReqAckIEValue(t *testing.T) {
	var absent *EnGNBEUTRANRCellResourceCoordinationReqAckIEValue
	selectedAssert(t, absent)
	v := EnGNBEUTRANRCellResourceCoordinationReqAckIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := EnGNBEUTRANRCellResourceCoordinationReqAckIEValue{}
		v.id = s00.ProtocolIEID(287)
		selectedAssert(t, &v)
		v.rowDataTrafficResourceIndication = new(s08.DataTrafficResourceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBEUTRANRCellResourceCoordinationReqAckIEValue{}
		v.id = s00.ProtocolIEID(288)
		selectedAssert(t, &v)
		v.rowSpectrumSharingGroupID = new(s05.SpectrumSharingGroupID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBEUTRANRCellResourceCoordinationReqAckIEValue{}
		v.id = s00.ProtocolIEID(293)
		selectedAssert(t, &v)
		v.rowListofNRCellsinNRCoordinationResp = new(s05.ListofNRCellsinNRCoordinationResp)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EnGNBEUTRANRCellResourceCoordinationReqAckIEValue: 3 synthetic rows")
}
func TestSelectedEnGNBEUTRANRCellResourceCoordinationReqIEValue(t *testing.T) {
	var absent *EnGNBEUTRANRCellResourceCoordinationReqIEValue
	selectedAssert(t, absent)
	v := EnGNBEUTRANRCellResourceCoordinationReqIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := EnGNBEUTRANRCellResourceCoordinationReqIEValue{}
		v.id = s00.ProtocolIEID(287)
		selectedAssert(t, &v)
		v.rowDataTrafficResourceIndication = new(s08.DataTrafficResourceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBEUTRANRCellResourceCoordinationReqIEValue{}
		v.id = s00.ProtocolIEID(291)
		selectedAssert(t, &v)
		v.rowListofEUTRACellsinNRCoordinationReq = new(s05.ListofEUTRACellsinNRCoordinationReq)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBEUTRANRCellResourceCoordinationReqIEValue{}
		v.id = s00.ProtocolIEID(288)
		selectedAssert(t, &v)
		v.rowSpectrumSharingGroupID = new(s05.SpectrumSharingGroupID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBEUTRANRCellResourceCoordinationReqIEValue{}
		v.id = s00.ProtocolIEID(292)
		selectedAssert(t, &v)
		v.rowListofNRCellsinNRCoordinationReq = new(s05.ListofNRCellsinNRCoordinationReq)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EnGNBEUTRANRCellResourceCoordinationReqIEValue: 4 synthetic rows")
}
func TestSelectedFDDInfoNeighbourServedNRCellInformationExtIEsValue(t *testing.T) {
	var absent *FDDInfoNeighbourServedNRCellInformationExtIEsValue
	selectedAssert(t, absent)
	v := FDDInfoNeighbourServedNRCellInformationExtIEsValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := FDDInfoNeighbourServedNRCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(387)
		selectedAssert(t, &v)
		v.rowULCarrierList = new(s05.NRCarrierList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union FDDInfoNeighbourServedNRCellInformationExtIEsValue: 1 synthetic rows")
}
func TestSelectedFDDInfoServedNRCellInformationExtIEsValue(t *testing.T) {
	var absent *FDDInfoServedNRCellInformationExtIEsValue
	selectedAssert(t, absent)
	v := FDDInfoServedNRCellInformationExtIEsValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := FDDInfoServedNRCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(387)
		selectedAssert(t, &v)
		v.rowULCarrierList = new(s05.NRCarrierList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := FDDInfoServedNRCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(381)
		selectedAssert(t, &v)
		v.rowDLCarrierList = new(s05.NRCarrierList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union FDDInfoServedNRCellInformationExtIEsValue: 2 synthetic rows")
}
func TestSelectedMDTConfigurationExtIEsValue(t *testing.T) {
	var absent *MDTConfigurationExtIEsValue
	selectedAssert(t, absent)
	v := MDTConfigurationExtIEsValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(85)
		selectedAssert(t, &v)
		v.rowM3Configuration = new(s03.M3Configuration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(86)
		selectedAssert(t, &v)
		v.rowM4Configuration = new(s04.M4Configuration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(87)
		selectedAssert(t, &v)
		v.rowM5Configuration = new(s04.M5Configuration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(88)
		selectedAssert(t, &v)
		v.rowMDTLocationInfo = new(s00.MDTLocationInfo)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(90)
		selectedAssert(t, &v)
		v.rowSignallingBasedMDTPLMNList = new(s00.MDTPLMNList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(161)
		selectedAssert(t, &v)
		v.rowM6Configuration = new(s05.M6Configuration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(162)
		selectedAssert(t, &v)
		v.rowM7Configuration = new(s05.M7Configuration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(303)
		selectedAssert(t, &v)
		v.rowBluetoothMeasurementConfiguration = new(s01.BluetoothMeasurementConfiguration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(304)
		selectedAssert(t, &v)
		v.rowWLANMeasurementConfiguration = new(s09.WLANMeasurementConfiguration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := MDTConfigurationExtIEsValue{}
		v.id = s00.ProtocolIEID(440)
		selectedAssert(t, &v)
		v.rowSensorMeasurementConfiguration = new(s05.SensorMeasurementConfiguration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union MDTConfigurationExtIEsValue: 10 synthetic rows")
}
func TestSelectedResourceStatusResponseIEValue(t *testing.T) {
	var absent *ResourceStatusResponseIEValue
	selectedAssert(t, absent)
	v := ResourceStatusResponseIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := ResourceStatusResponseIEValue{}
		v.id = s00.ProtocolIEID(39)
		selectedAssert(t, &v)
		v.rowENB1MeasurementID = new(s00.MeasurementID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ResourceStatusResponseIEValue{}
		v.id = s00.ProtocolIEID(40)
		selectedAssert(t, &v)
		v.rowENB2MeasurementID = new(s00.MeasurementID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ResourceStatusResponseIEValue{}
		v.id = s00.ProtocolIEID(17)
		selectedAssert(t, &v)
		v.rowCriticalityDiagnostics = new(s04.CriticalityDiagnostics)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ResourceStatusResponseIEValue{}
		v.id = s00.ProtocolIEID(65)
		selectedAssert(t, &v)
		v.rowMeasurementInitiationResultList = new(s05.MeasurementInitiationResultList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ResourceStatusResponseIEValue: 4 synthetic rows")
}
func TestSelectedSNStatusTransferIEValue(t *testing.T) {
	var absent *SNStatusTransferIEValue
	selectedAssert(t, absent)
	v := SNStatusTransferIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SNStatusTransferIEValue{}
		v.id = s00.ProtocolIEID(10)
		selectedAssert(t, &v)
		v.rowOldENBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SNStatusTransferIEValue{}
		v.id = s00.ProtocolIEID(9)
		selectedAssert(t, &v)
		v.rowNewENBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SNStatusTransferIEValue{}
		v.id = s00.ProtocolIEID(18)
		selectedAssert(t, &v)
		v.rowERABsSubjectToStatusTransferList = new(s05.ERABsSubjectToStatusTransferList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SNStatusTransferIEValue{}
		v.id = s00.ProtocolIEID(156)
		selectedAssert(t, &v)
		v.rowOldENBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SNStatusTransferIEValue{}
		v.id = s00.ProtocolIEID(155)
		selectedAssert(t, &v)
		v.rowNewENBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SNStatusTransferIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SNStatusTransferIEValue: 6 synthetic rows")
}
func TestSelectedSeNBAdditionRequestIEValue(t *testing.T) {
	var absent *SeNBAdditionRequestIEValue
	selectedAssert(t, absent)
	v := SeNBAdditionRequestIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(113)
		selectedAssert(t, &v)
		v.rowUESecurityCapabilities = new(s03.UESecurityCapabilities)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(114)
		selectedAssert(t, &v)
		v.rowSeNBSecurityKey = new(s05.SeNBSecurityKey)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(115)
		selectedAssert(t, &v)
		v.rowSeNBUEAggregateMaximumBitRate = new(s05.UEAggregateMaximumBitRate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(116)
		selectedAssert(t, &v)
		v.rowServingPLMN = new(s00.PLMNIdentity)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(117)
		selectedAssert(t, &v)
		v.rowERABsToBeAddedList = new(s07.ERABsToBeAddedList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(119)
		selectedAssert(t, &v)
		v.rowMeNBtoSeNBContainer = new(s00.MeNBtoSeNBContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(71)
		selectedAssert(t, &v)
		v.rowCSGMembershipStatus = new(s00.CSGMembershipStatus)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(112)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(158)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(104)
		selectedAssert(t, &v)
		v.rowExpectedUEBehaviour = new(s02.ExpectedUEBehaviour)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SeNBAdditionRequestIEValue: 12 synthetic rows")
}
func TestSelectedSeNBCounterCheckRequestIEValue(t *testing.T) {
	var absent *SeNBCounterCheckRequestIEValue
	selectedAssert(t, absent)
	v := SeNBCounterCheckRequestIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SeNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(112)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(141)
		selectedAssert(t, &v)
		v.rowERABsSubjectToCounterCheckList = new(s05.ERABsSubjectToCounterCheckList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(158)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SeNBCounterCheckRequestIEValue: 5 synthetic rows")
}
func TestSelectedSeNBModificationRequestAcknowledgeIEValue(t *testing.T) {
	var absent *SeNBModificationRequestAcknowledgeIEValue
	selectedAssert(t, absent)
	v := SeNBModificationRequestAcknowledgeIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(112)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(128)
		selectedAssert(t, &v)
		v.rowERABsAdmittedToBeAddedModAckList = new(s07.ERABsAdmittedToBeAddedModAckList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(129)
		selectedAssert(t, &v)
		v.rowERABsAdmittedToBeModifiedModAckList = new(s07.ERABsAdmittedToBeModifiedModAckList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(130)
		selectedAssert(t, &v)
		v.rowERABsAdmittedToBeReleasedModAckList = new(s05.ERABsAdmittedToBeReleasedModAckList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(3)
		selectedAssert(t, &v)
		v.rowERABsNotAdmittedList = new(s05.ERABList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(122)
		selectedAssert(t, &v)
		v.rowSeNBtoMeNBContainer = new(s05.SeNBtoMeNBContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(17)
		selectedAssert(t, &v)
		v.rowCriticalityDiagnostics = new(s04.CriticalityDiagnostics)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequestAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(158)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SeNBModificationRequestAcknowledgeIEValue: 10 synthetic rows")
}
func TestSelectedSeNBModificationRequiredIEValue(t *testing.T) {
	var absent *SeNBModificationRequiredIEValue
	selectedAssert(t, absent)
	v := SeNBModificationRequiredIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SeNBModificationRequiredIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequiredIEValue{}
		v.id = s00.ProtocolIEID(112)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequiredIEValue{}
		v.id = s00.ProtocolIEID(5)
		selectedAssert(t, &v)
		v.rowCause = new(s00.Cause)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequiredIEValue{}
		v.id = s00.ProtocolIEID(136)
		selectedAssert(t, &v)
		v.rowSCGChangeIndication = new(s00.SCGChangeIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequiredIEValue{}
		v.id = s00.ProtocolIEID(134)
		selectedAssert(t, &v)
		v.rowERABsToBeReleasedModReqd = new(s05.ERABsToBeReleasedModReqd)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequiredIEValue{}
		v.id = s00.ProtocolIEID(122)
		selectedAssert(t, &v)
		v.rowSeNBtoMeNBContainer = new(s05.SeNBtoMeNBContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequiredIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBModificationRequiredIEValue{}
		v.id = s00.ProtocolIEID(158)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SeNBModificationRequiredIEValue: 8 synthetic rows")
}
func TestSelectedSeNBReleaseConfirmIEValue(t *testing.T) {
	var absent *SeNBReleaseConfirmIEValue
	selectedAssert(t, absent)
	v := SeNBReleaseConfirmIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SeNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(112)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(139)
		selectedAssert(t, &v)
		v.rowERABsToBeReleasedListRelConf = new(s07.ERABsToBeReleasedListRelConf)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(17)
		selectedAssert(t, &v)
		v.rowCriticalityDiagnostics = new(s04.CriticalityDiagnostics)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(158)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SeNBReleaseConfirmIEValue: 6 synthetic rows")
}
func TestSelectedSeNBReleaseRequestIEValue(t *testing.T) {
	var absent *SeNBReleaseRequestIEValue
	selectedAssert(t, absent)
	v := SeNBReleaseRequestIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SeNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(112)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(5)
		selectedAssert(t, &v)
		v.rowCause = new(s00.Cause)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(137)
		selectedAssert(t, &v)
		v.rowERABsToBeReleasedListRelReq = new(s07.ERABsToBeReleasedListRelReq)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(154)
		selectedAssert(t, &v)
		v.rowUEContextKeptIndicator = new(s00.UEContextKeptIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(158)
		selectedAssert(t, &v)
		v.rowSeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SeNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(181)
		selectedAssert(t, &v)
		v.rowMakeBeforeBreakIndicator = new(s00.MakeBeforeBreakIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SeNBReleaseRequestIEValue: 8 synthetic rows")
}
func TestSelectedServedCellInformationExtIEsValue(t *testing.T) {
	var absent *ServedCellInformationExtIEsValue
	selectedAssert(t, absent)
	v := ServedCellInformationExtIEsValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(41)
		selectedAssert(t, &v)
		v.rowNumberOfAntennaports = new(s00.NumberOfAntennaports)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(55)
		selectedAssert(t, &v)
		v.rowPRACHConfiguration = new(s03.PRACHConfiguration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(56)
		selectedAssert(t, &v)
		v.rowMBSFNSubframeInfo = new(s05.MBSFNSubframeInfolist)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(70)
		selectedAssert(t, &v)
		v.rowCSGId = new(s00.CSGId)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(79)
		selectedAssert(t, &v)
		v.rowMBMSServiceAreaList = new(s00.MBMSServiceAreaIdentityList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(84)
		selectedAssert(t, &v)
		v.rowMultibandInfoList = new(s05.MultibandInfoList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(160)
		selectedAssert(t, &v)
		v.rowFreqBandIndicatorPriority = new(s00.FreqBandIndicatorPriority)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(180)
		selectedAssert(t, &v)
		v.rowBandwidthReducedSI = new(s00.BandwidthReducedSI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(284)
		selectedAssert(t, &v)
		v.rowProtectedEUTRAResourceIndication = new(s05.ProtectedEUTRAResourceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(336)
		selectedAssert(t, &v)
		v.rowBPLMNIDInfoEUTRA = new(s05.BPLMNIDInfoEUTRA)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(373)
		selectedAssert(t, &v)
		v.rowNPRACHConfiguration = new(s05.NPRACHConfiguration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(406)
		selectedAssert(t, &v)
		v.rowSFNOffset = new(s03.SFNOffset)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ServedCellInformationExtIEsValue: 12 synthetic rows")
}
func TestSelectedSgNBChangeConfirmIEValue(t *testing.T) {
	var absent *SgNBChangeConfirmIEValue
	selectedAssert(t, absent)
	v := SgNBChangeConfirmIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SgNBChangeConfirmIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBChangeConfirmIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBChangeConfirmIEValue{}
		v.id = s00.ProtocolIEID(229)
		selectedAssert(t, &v)
		v.rowERABsToBeReleasedSgNBChaConfList = new(s10.ERABsToBeReleasedSgNBChaConfList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBChangeConfirmIEValue{}
		v.id = s00.ProtocolIEID(17)
		selectedAssert(t, &v)
		v.rowCriticalityDiagnostics = new(s04.CriticalityDiagnostics)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBChangeConfirmIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBChangeConfirmIEValue{}
		v.id = s00.ProtocolIEID(430)
		selectedAssert(t, &v)
		v.rowCPCinformationCONF = new(s03.CPCinformationCONF)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBChangeConfirmIEValue{}
		v.id = s00.ProtocolIEID(206)
		selectedAssert(t, &v)
		v.rowMeNBtoSgNBContainer = new(s00.MeNBtoSgNBContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SgNBChangeConfirmIEValue: 7 synthetic rows")
}
func TestSelectedSgNBCounterCheckRequestIEValue(t *testing.T) {
	var absent *SgNBCounterCheckRequestIEValue
	selectedAssert(t, absent)
	v := SgNBCounterCheckRequestIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SgNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(235)
		selectedAssert(t, &v)
		v.rowERABsSubjectToSgNBCounterCheckList = new(s05.ERABsSubjectToSgNBCounterCheckList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBCounterCheckRequestIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SgNBCounterCheckRequestIEValue: 4 synthetic rows")
}
func TestSelectedSgNBReleaseConfirmIEValue(t *testing.T) {
	var absent *SgNBReleaseConfirmIEValue
	selectedAssert(t, absent)
	v := SgNBReleaseConfirmIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SgNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(233)
		selectedAssert(t, &v)
		v.rowERABsToBeReleasedSgNBRelConfList = new(s07.ERABsToBeReleasedSgNBRelConfList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(17)
		selectedAssert(t, &v)
		v.rowCriticalityDiagnostics = new(s04.CriticalityDiagnostics)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseConfirmIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SgNBReleaseConfirmIEValue: 5 synthetic rows")
}
func TestSelectedSgNBReleaseRequestIEValue(t *testing.T) {
	var absent *SgNBReleaseRequestIEValue
	selectedAssert(t, absent)
	v := SgNBReleaseRequestIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := SgNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(5)
		selectedAssert(t, &v)
		v.rowCause = new(s00.Cause)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(231)
		selectedAssert(t, &v)
		v.rowERABsToBeReleasedSgNBRelReqList = new(s07.ERABsToBeReleasedSgNBRelReqList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(154)
		selectedAssert(t, &v)
		v.rowUEContextKeptIndicator = new(s00.UEContextKeptIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(206)
		selectedAssert(t, &v)
		v.rowMeNBtoSgNBContainer = new(s00.MeNBtoSgNBContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBReleaseRequestIEValue{}
		v.id = s00.ProtocolIEID(339)
		selectedAssert(t, &v)
		v.rowERABsTransferredToMeNB = new(s05.ERABList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SgNBReleaseRequestIEValue: 8 synthetic rows")
}
func TestSelectedTraceActivationExtIEsValue(t *testing.T) {
	var absent *TraceActivationExtIEsValue
	selectedAssert(t, absent)
	v := TraceActivationExtIEsValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := TraceActivationExtIEsValue{}
		v.id = s00.ProtocolIEID(72)
		selectedAssert(t, &v)
		v.rowMDTConfiguration = new(MDTConfiguration)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := TraceActivationExtIEsValue{}
		v.id = s00.ProtocolIEID(195)
		selectedAssert(t, &v)
		v.rowUEAppLayerMeasConfig = new(s06.UEAppLayerMeasConfig)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := TraceActivationExtIEsValue{}
		v.id = s00.ProtocolIEID(375)
		selectedAssert(t, &v)
		v.rowMDTConfigurationNR = new(s00.MDTConfigurationNR)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := TraceActivationExtIEsValue{}
		v.id = s00.ProtocolIEID(405)
		selectedAssert(t, &v)
		v.rowTraceCollectionEntityURI = new(s08.URIAddress)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union TraceActivationExtIEsValue: 4 synthetic rows")
}
func TestSelectedTraceStartIEValue(t *testing.T) {
	var absent *TraceStartIEValue
	selectedAssert(t, absent)
	v := TraceStartIEValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := TraceStartIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := TraceStartIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := TraceStartIEValue{}
		v.id = s00.ProtocolIEID(13)
		selectedAssert(t, &v)
		v.rowTraceActivation = new(TraceActivation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := TraceStartIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union TraceStartIEValue: 4 synthetic rows")
}
func TestSelectedUEContextInformationExtIEsValue(t *testing.T) {
	var absent *UEContextInformationExtIEsValue
	selectedAssert(t, absent)
	v := UEContextInformationExtIEsValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.isOpaque = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	{
		v := UEContextInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(74)
		selectedAssert(t, &v)
		v.rowManagementBasedMDTallowed = new(s00.ManagementBasedMDTallowed)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(89)
		selectedAssert(t, &v)
		v.rowManagementBasedMDTPLMNList = new(s00.MDTPLMNList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(184)
		selectedAssert(t, &v)
		v.rowUESidelinkAggregateMaximumBitRate = new(s03.UESidelinkAggregateMaximumBitRate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(360)
		selectedAssert(t, &v)
		v.rowEPCHandoverRestrictionListContainer = new(s00.EPCHandoverRestrictionListContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(340)
		selectedAssert(t, &v)
		v.rowAdditionalRRMPriorityIndex = new(s00.AdditionalRRMPriorityIndex)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(371)
		selectedAssert(t, &v)
		v.rowNRUESidelinkAggregateMaximumBitRate = new(s03.NRUESidelinkAggregateMaximumBitRate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(378)
		selectedAssert(t, &v)
		v.rowUERadioCapabilityID = new(s07.UERadioCapabilityID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationExtIEsValue{}
		v.id = s00.ProtocolIEID(408)
		selectedAssert(t, &v)
		v.rowIMSvoiceEPSfallbackfrom5G = new(s00.IMSvoiceEPSfallbackfrom5G)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union UEContextInformationExtIEsValue: 8 synthetic rows")
}
