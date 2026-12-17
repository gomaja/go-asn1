// Code generated from the locked X2AP source closure. DO NOT EDIT.

package s07

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s02 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s02"
	s03 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s03"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s05 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s05"
	s06 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s06"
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
func TestSelectedCPCCancelIEValue(t *testing.T) {
	var absent *CPCCancelIEValue
	selectedAssert(t, absent)
	v := CPCCancelIEValue{}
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
		v := CPCCancelIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CPCCancelIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CPCCancelIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CPCCancelIEValue{}
		v.id = s00.ProtocolIEID(5)
		selectedAssert(t, &v)
		v.rowCause = new(s00.Cause)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CPCCancelIEValue{}
		v.id = s00.ProtocolIEID(239)
		selectedAssert(t, &v)
		v.rowTargetSgNBID = new(s02.GlobalGNBID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union CPCCancelIEValue: 5 synthetic rows")
}
func TestSelectedCellTrafficTraceIEValue(t *testing.T) {
	var absent *CellTrafficTraceIEValue
	selectedAssert(t, absent)
	v := CellTrafficTraceIEValue{}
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
		v := CellTrafficTraceIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CellTrafficTraceIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CellTrafficTraceIEValue{}
		v.id = s00.ProtocolIEID(333)
		selectedAssert(t, &v)
		v.rowEUTRANTraceID = new(s00.EUTRANTraceID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CellTrafficTraceIEValue{}
		v.id = s00.ProtocolIEID(377)
		selectedAssert(t, &v)
		v.rowTraceCollectionEntityIPAddress = new(s06.TraceCollectionEntityIPAddress)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CellTrafficTraceIEValue{}
		v.id = s00.ProtocolIEID(376)
		selectedAssert(t, &v)
		v.rowPrivacyIndicator = new(s00.PrivacyIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := CellTrafficTraceIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union CellTrafficTraceIEValue: 6 synthetic rows")
}
func TestSelectedERABsAdmittedToBeAddedItemIEValue(t *testing.T) {
	var absent *ERABsAdmittedToBeAddedItemIEValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeAddedItemIEValue{}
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
		v := ERABsAdmittedToBeAddedItemIEValue{}
		v.id = s00.ProtocolIEID(121)
		selectedAssert(t, &v)
		v.rowERABsAdmittedToBeAddedItem = new(ERABsAdmittedToBeAddedItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsAdmittedToBeAddedItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsAdmittedToBeAddedModAckItemIEValue(t *testing.T) {
	var absent *ERABsAdmittedToBeAddedModAckItemIEValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeAddedModAckItemIEValue{}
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
		v := ERABsAdmittedToBeAddedModAckItemIEValue{}
		v.id = s00.ProtocolIEID(131)
		selectedAssert(t, &v)
		v.rowERABsAdmittedToBeAddedModAckItem = new(ERABsAdmittedToBeAddedModAckItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsAdmittedToBeAddedModAckItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsAdmittedToBeAddedSgNBAddReqAckItemIEValue(t *testing.T) {
	var absent *ERABsAdmittedToBeAddedSgNBAddReqAckItemIEValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeAddedSgNBAddReqAckItemIEValue{}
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
		v := ERABsAdmittedToBeAddedSgNBAddReqAckItemIEValue{}
		v.id = s00.ProtocolIEID(213)
		selectedAssert(t, &v)
		v.rowERABsAdmittedToBeAddedSgNBAddReqAckItem = new(ERABsAdmittedToBeAddedSgNBAddReqAckItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsAdmittedToBeAddedSgNBAddReqAckItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsAdmittedToBeAddedSgNBModAckItemIEValue(t *testing.T) {
	var absent *ERABsAdmittedToBeAddedSgNBModAckItemIEValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeAddedSgNBModAckItemIEValue{}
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
		v := ERABsAdmittedToBeAddedSgNBModAckItemIEValue{}
		v.id = s00.ProtocolIEID(222)
		selectedAssert(t, &v)
		v.rowERABsAdmittedToBeAddedSgNBModAckItem = new(ERABsAdmittedToBeAddedSgNBModAckItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsAdmittedToBeAddedSgNBModAckItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsAdmittedToBeModifiedSgNBModAckItemIEValue(t *testing.T) {
	var absent *ERABsAdmittedToBeModifiedSgNBModAckItemIEValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeModifiedSgNBModAckItemIEValue{}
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
		v := ERABsAdmittedToBeModifiedSgNBModAckItemIEValue{}
		v.id = s00.ProtocolIEID(223)
		selectedAssert(t, &v)
		v.rowERABsAdmittedToBeModifiedSgNBModAckItem = new(ERABsAdmittedToBeModifiedSgNBModAckItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsAdmittedToBeModifiedSgNBModAckItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsToBeAddedItemIEValue(t *testing.T) {
	var absent *ERABsToBeAddedItemIEValue
	selectedAssert(t, absent)
	v := ERABsToBeAddedItemIEValue{}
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
		v := ERABsToBeAddedItemIEValue{}
		v.id = s00.ProtocolIEID(118)
		selectedAssert(t, &v)
		v.rowERABsToBeAddedItem = new(ERABsToBeAddedItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsToBeAddedItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsToBeAddedModReqItemIEValue(t *testing.T) {
	var absent *ERABsToBeAddedModReqItemIEValue
	selectedAssert(t, absent)
	v := ERABsToBeAddedModReqItemIEValue{}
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
		v := ERABsToBeAddedModReqItemIEValue{}
		v.id = s00.ProtocolIEID(125)
		selectedAssert(t, &v)
		v.rowERABsToBeAddedModReqItem = new(ERABsToBeAddedModReqItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsToBeAddedModReqItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsToBeAddedSgNBAddReqItemIEValue(t *testing.T) {
	var absent *ERABsToBeAddedSgNBAddReqItemIEValue
	selectedAssert(t, absent)
	v := ERABsToBeAddedSgNBAddReqItemIEValue{}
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
		v := ERABsToBeAddedSgNBAddReqItemIEValue{}
		v.id = s00.ProtocolIEID(209)
		selectedAssert(t, &v)
		v.rowERABsToBeAddedSgNBAddReqItem = new(ERABsToBeAddedSgNBAddReqItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsToBeAddedSgNBAddReqItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsToBeAddedSgNBModReqItemIEValue(t *testing.T) {
	var absent *ERABsToBeAddedSgNBModReqItemIEValue
	selectedAssert(t, absent)
	v := ERABsToBeAddedSgNBModReqItemIEValue{}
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
		v := ERABsToBeAddedSgNBModReqItemIEValue{}
		v.id = s00.ProtocolIEID(216)
		selectedAssert(t, &v)
		v.rowERABsToBeAddedSgNBModReqItem = new(ERABsToBeAddedSgNBModReqItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsToBeAddedSgNBModReqItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsToBeModifiedSgNBModReqItemIEValue(t *testing.T) {
	var absent *ERABsToBeModifiedSgNBModReqItemIEValue
	selectedAssert(t, absent)
	v := ERABsToBeModifiedSgNBModReqItemIEValue{}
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
		v := ERABsToBeModifiedSgNBModReqItemIEValue{}
		v.id = s00.ProtocolIEID(217)
		selectedAssert(t, &v)
		v.rowERABsToBeModifiedSgNBModReqItem = new(ERABsToBeModifiedSgNBModReqItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsToBeModifiedSgNBModReqItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsToBeSetupItemIEValue(t *testing.T) {
	var absent *ERABsToBeSetupItemIEValue
	selectedAssert(t, absent)
	v := ERABsToBeSetupItemIEValue{}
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
		v := ERABsToBeSetupItemIEValue{}
		v.id = s00.ProtocolIEID(4)
		selectedAssert(t, &v)
		v.rowERABsToBeSetupItem = new(ERABsToBeSetupItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsToBeSetupItemIEValue: 1 synthetic rows")
}
func TestSelectedERABsToBeSetupRetrieveItemIEValue(t *testing.T) {
	var absent *ERABsToBeSetupRetrieveItemIEValue
	selectedAssert(t, absent)
	v := ERABsToBeSetupRetrieveItemIEValue{}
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
		v := ERABsToBeSetupRetrieveItemIEValue{}
		v.id = s00.ProtocolIEID(174)
		selectedAssert(t, &v)
		v.rowERABsToBeSetupRetrieveItem = new(ERABsToBeSetupRetrieveItem)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ERABsToBeSetupRetrieveItemIEValue: 1 synthetic rows")
}
func TestSelectedHandoverReportIEValue(t *testing.T) {
	var absent *HandoverReportIEValue
	selectedAssert(t, absent)
	v := HandoverReportIEValue{}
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
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(54)
		selectedAssert(t, &v)
		v.rowHandoverReportType = new(s00.HandoverReportType)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(5)
		selectedAssert(t, &v)
		v.rowCause = new(s00.Cause)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(52)
		selectedAssert(t, &v)
		v.rowSourceCellECGI = new(s02.ECGI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(53)
		selectedAssert(t, &v)
		v.rowFailureCellECGI = new(s02.ECGI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(49)
		selectedAssert(t, &v)
		v.rowReEstablishmentCellECGI = new(s02.ECGI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(81)
		selectedAssert(t, &v)
		v.rowTargetCellInUTRAN = new(s06.TargetCellInUTRAN)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(83)
		selectedAssert(t, &v)
		v.rowSourceCellCRNTI = new(s00.CRNTI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(82)
		selectedAssert(t, &v)
		v.rowMobilityInformation = new(s00.MobilityInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(60)
		selectedAssert(t, &v)
		v.rowUERLFReportContainer = new(UERLFReportContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(107)
		selectedAssert(t, &v)
		v.rowUERLFReportContainerForExtendedBands = new(UERLFReportContainerForExtendedBands)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverReportIEValue{}
		v.id = s00.ProtocolIEID(382)
		selectedAssert(t, &v)
		v.rowTargetCellInNGRAN = new(s06.TargetCellInNGRAN)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union HandoverReportIEValue: 11 synthetic rows")
}
func TestSelectedRLFIndicationIEValue(t *testing.T) {
	var absent *RLFIndicationIEValue
	selectedAssert(t, absent)
	v := RLFIndicationIEValue{}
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
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(48)
		selectedAssert(t, &v)
		v.rowFailureCellPCI = new(s00.PCI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(49)
		selectedAssert(t, &v)
		v.rowReEstablishmentCellECGI = new(s02.ECGI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(50)
		selectedAssert(t, &v)
		v.rowFailureCellCRNTI = new(s00.CRNTI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(51)
		selectedAssert(t, &v)
		v.rowShortMACI = new(s05.ShortMACI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(60)
		selectedAssert(t, &v)
		v.rowUERLFReportContainer = new(UERLFReportContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(75)
		selectedAssert(t, &v)
		v.rowRRCConnSetupIndicator = new(s00.RRCConnSetupIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(78)
		selectedAssert(t, &v)
		v.rowRRCConnReestabIndicator = new(s00.RRCConnReestabIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(107)
		selectedAssert(t, &v)
		v.rowUERLFReportContainerForExtendedBands = new(UERLFReportContainerForExtendedBands)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := RLFIndicationIEValue{}
		v.id = s00.ProtocolIEID(374)
		selectedAssert(t, &v)
		v.rowNBIoTRLFReportContainer = new(s00.NBIoTRLFReportContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union RLFIndicationIEValue: 9 synthetic rows")
}
func TestSelectedRSRPMRListExtIEsValue(t *testing.T) {
	var absent *RSRPMRListExtIEsValue
	selectedAssert(t, absent)
	v := RSRPMRListExtIEsValue{}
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
		v := RSRPMRListExtIEsValue{}
		v.id = s00.ProtocolIEID(147)
		selectedAssert(t, &v)
		v.rowUEID = new(UEID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union RSRPMRListExtIEsValue: 1 synthetic rows")
}
func TestSelectedSCGFailureInformationReportIEValue(t *testing.T) {
	var absent *SCGFailureInformationReportIEValue
	selectedAssert(t, absent)
	v := SCGFailureInformationReportIEValue{}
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
		v := SCGFailureInformationReportIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SCGFailureInformationReportIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SCGFailureInformationReportIEValue{}
		v.id = s00.ProtocolIEID(450)
		selectedAssert(t, &v)
		v.rowSourcePSCellCGI = new(s03.NRCGI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SCGFailureInformationReportIEValue{}
		v.id = s00.ProtocolIEID(451)
		selectedAssert(t, &v)
		v.rowFailedPSCellCGI = new(s03.NRCGI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SCGFailureInformationReportIEValue{}
		v.id = s00.ProtocolIEID(452)
		selectedAssert(t, &v)
		v.rowSCGFailureReportContainer = new(s05.SCGFailureReportContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SCGFailureInformationReportIEValue{}
		v.id = s00.ProtocolIEID(453)
		selectedAssert(t, &v)
		v.rowTimeSCGFailure = new(s06.TimeSCGFailure)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SCGFailureInformationReportIEValue: 6 synthetic rows")
}
func TestSelectedSCGFailureTransferIEValue(t *testing.T) {
	var absent *SCGFailureTransferIEValue
	selectedAssert(t, absent)
	v := SCGFailureTransferIEValue{}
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
		v := SCGFailureTransferIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SCGFailureTransferIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SCGFailureTransferIEValue: 2 synthetic rows")
}
func TestSelectedUEContextInformationRetrieveExtIEsValue(t *testing.T) {
	var absent *UEContextInformationRetrieveExtIEsValue
	selectedAssert(t, absent)
	v := UEContextInformationRetrieveExtIEsValue{}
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
		v := UEContextInformationRetrieveExtIEsValue{}
		v.id = s00.ProtocolIEID(184)
		selectedAssert(t, &v)
		v.rowUESidelinkAggregateMaximumBitRate = new(s03.UESidelinkAggregateMaximumBitRate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationRetrieveExtIEsValue{}
		v.id = s00.ProtocolIEID(340)
		selectedAssert(t, &v)
		v.rowAdditionalRRMPriorityIndex = new(s00.AdditionalRRMPriorityIndex)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationRetrieveExtIEsValue{}
		v.id = s00.ProtocolIEID(360)
		selectedAssert(t, &v)
		v.rowEPCHandoverRestrictionListContainer = new(s00.EPCHandoverRestrictionListContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationRetrieveExtIEsValue{}
		v.id = s00.ProtocolIEID(371)
		selectedAssert(t, &v)
		v.rowNRUESidelinkAggregateMaximumBitRate = new(s03.NRUESidelinkAggregateMaximumBitRate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationRetrieveExtIEsValue{}
		v.id = s00.ProtocolIEID(378)
		selectedAssert(t, &v)
		v.rowUERadioCapabilityID = new(UERadioCapabilityID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UEContextInformationRetrieveExtIEsValue{}
		v.id = s00.ProtocolIEID(408)
		selectedAssert(t, &v)
		v.rowIMSvoiceEPSfallbackfrom5G = new(s00.IMSvoiceEPSfallbackfrom5G)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union UEContextInformationRetrieveExtIEsValue: 6 synthetic rows")
}
func TestSelectedUERadioCapabilityIDMappingRequestIEValue(t *testing.T) {
	var absent *UERadioCapabilityIDMappingRequestIEValue
	selectedAssert(t, absent)
	v := UERadioCapabilityIDMappingRequestIEValue{}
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
		v := UERadioCapabilityIDMappingRequestIEValue{}
		v.id = s00.ProtocolIEID(378)
		selectedAssert(t, &v)
		v.rowUERadioCapabilityID = new(UERadioCapabilityID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union UERadioCapabilityIDMappingRequestIEValue: 1 synthetic rows")
}
func TestSelectedUERadioCapabilityIDMappingResponseIEValue(t *testing.T) {
	var absent *UERadioCapabilityIDMappingResponseIEValue
	selectedAssert(t, absent)
	v := UERadioCapabilityIDMappingResponseIEValue{}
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
		v := UERadioCapabilityIDMappingResponseIEValue{}
		v.id = s00.ProtocolIEID(378)
		selectedAssert(t, &v)
		v.rowUERadioCapabilityID = new(UERadioCapabilityID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UERadioCapabilityIDMappingResponseIEValue{}
		v.id = s00.ProtocolIEID(400)
		selectedAssert(t, &v)
		v.rowUERadioCapability = new(UERadioCapability)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := UERadioCapabilityIDMappingResponseIEValue{}
		v.id = s00.ProtocolIEID(17)
		selectedAssert(t, &v)
		v.rowCriticalityDiagnostics = new(s04.CriticalityDiagnostics)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union UERadioCapabilityIDMappingResponseIEValue: 3 synthetic rows")
}
