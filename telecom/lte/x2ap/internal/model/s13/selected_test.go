// Code generated from the locked X2AP source closure. DO NOT EDIT.

package s13

import (
	s00 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s00"
	s01 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s01"
	s02 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s02"
	s03 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s03"
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s05 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s05"
	s07 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s07"
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	s09 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s09"
	s11 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s11"
	s12 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s12"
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
func TestSelectedCellActivationRequestIEValue(t *testing.T) {
	var absent *CellActivationRequestIEValue
	selectedAssert(t, absent)
	v := CellActivationRequestIEValue{}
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
		v := CellActivationRequestIEValue{}
		v.id = s00.ProtocolIEID(57)
		selectedAssert(t, &v)
		v.rowServedCellsToActivate = new(s05.ServedCellsToActivate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union CellActivationRequestIEValue: 1 synthetic rows")
}
func TestSelectedENBConfigurationUpdateIEValue(t *testing.T) {
	var absent *ENBConfigurationUpdateIEValue
	selectedAssert(t, absent)
	v := ENBConfigurationUpdateIEValue{}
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
		v := ENBConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(25)
		selectedAssert(t, &v)
		v.rowServedCellsToAdd = new(ServedCells)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(26)
		selectedAssert(t, &v)
		v.rowServedCellsToModify = new(s12.ServedCellsToModify)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(27)
		selectedAssert(t, &v)
		v.rowServedCellsToDelete = new(s05.OldECGIs)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(34)
		selectedAssert(t, &v)
		v.rowGUGroupIDToAddList = new(s05.GUGroupIDList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(35)
		selectedAssert(t, &v)
		v.rowGUGroupIDToDeleteList = new(s05.GUGroupIDList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(143)
		selectedAssert(t, &v)
		v.rowCoverageModificationList = new(s05.CoverageModificationList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENBConfigurationUpdateIEValue: 6 synthetic rows")
}
func TestSelectedENBENDCConfigUpdateIEValue(t *testing.T) {
	var absent *ENBENDCConfigUpdateIEValue
	selectedAssert(t, absent)
	v := ENBENDCConfigUpdateIEValue{}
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
		v := ENBENDCConfigUpdateIEValue{}
		v.id = s00.ProtocolIEID(251)
		selectedAssert(t, &v)
		v.rowCellAssistanceInformation = new(s05.CellAssistanceInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCConfigUpdateIEValue{}
		v.id = s00.ProtocolIEID(250)
		selectedAssert(t, &v)
		v.rowServedEUTRAcellsENDCX2ManagementList = new(s12.ServedEUTRAcellsENDCX2ManagementList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCConfigUpdateIEValue{}
		v.id = s00.ProtocolIEID(259)
		selectedAssert(t, &v)
		v.rowServedEUTRAcellsToModifyListENDCConfUpd = new(s12.ServedEUTRAcellsToModifyListENDCConfUpd)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCConfigUpdateIEValue{}
		v.id = s00.ProtocolIEID(260)
		selectedAssert(t, &v)
		v.rowServedEUTRAcellsToDeleteListENDCConfUpd = new(s05.ServedEUTRAcellsToDeleteListENDCConfUpd)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENBENDCConfigUpdateIEValue: 4 synthetic rows")
}
func TestSelectedENBENDCX2SetupReqAckIEValue(t *testing.T) {
	var absent *ENBENDCX2SetupReqAckIEValue
	selectedAssert(t, absent)
	v := ENBENDCX2SetupReqAckIEValue{}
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
		v := ENBENDCX2SetupReqAckIEValue{}
		v.id = s00.ProtocolIEID(21)
		selectedAssert(t, &v)
		v.rowGlobalENBID = new(s02.GlobalENBID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCX2SetupReqAckIEValue{}
		v.id = s00.ProtocolIEID(250)
		selectedAssert(t, &v)
		v.rowServedEUTRAcellsENDCX2ManagementList = new(s12.ServedEUTRAcellsENDCX2ManagementList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCX2SetupReqAckIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCX2SetupReqAckIEValue{}
		v.id = s00.ProtocolIEID(351)
		selectedAssert(t, &v)
		v.rowCellandCapacityAssistInfo = new(s05.CellandCapacityAssistInfo)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENBENDCX2SetupReqAckIEValue: 4 synthetic rows")
}
func TestSelectedENBENDCX2SetupReqIEValue(t *testing.T) {
	var absent *ENBENDCX2SetupReqIEValue
	selectedAssert(t, absent)
	v := ENBENDCX2SetupReqIEValue{}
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
		v := ENBENDCX2SetupReqIEValue{}
		v.id = s00.ProtocolIEID(21)
		selectedAssert(t, &v)
		v.rowGlobalENBID = new(s02.GlobalENBID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCX2SetupReqIEValue{}
		v.id = s00.ProtocolIEID(250)
		selectedAssert(t, &v)
		v.rowServedEUTRAcellsENDCX2ManagementList = new(s12.ServedEUTRAcellsENDCX2ManagementList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCX2SetupReqIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENBENDCX2SetupReqIEValue{}
		v.id = s00.ProtocolIEID(351)
		selectedAssert(t, &v)
		v.rowCellandCapacityAssistInfo = new(s05.CellandCapacityAssistInfo)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENBENDCX2SetupReqIEValue: 4 synthetic rows")
}
func TestSelectedENDCCellActivationRequestIEValue(t *testing.T) {
	var absent *ENDCCellActivationRequestIEValue
	selectedAssert(t, absent)
	v := ENDCCellActivationRequestIEValue{}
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
		v := ENDCCellActivationRequestIEValue{}
		v.id = s00.ProtocolIEID(267)
		selectedAssert(t, &v)
		v.rowServedNRCellsToActivate = new(s05.ServedNRCellsToActivate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCCellActivationRequestIEValue{}
		v.id = s00.ProtocolIEID(256)
		selectedAssert(t, &v)
		v.rowActivationID = new(s00.ActivationID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCCellActivationRequestIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENDCCellActivationRequestIEValue: 3 synthetic rows")
}
func TestSelectedENDCConfigurationUpdateAcknowledgeIEValue(t *testing.T) {
	var absent *ENDCConfigurationUpdateAcknowledgeIEValue
	selectedAssert(t, absent)
	v := ENDCConfigurationUpdateAcknowledgeIEValue{}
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
		v := ENDCConfigurationUpdateAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(247)
		selectedAssert(t, &v)
		v.rowRespondingNodeTypeEndcConfigUpdate = new(RespondingNodeTypeEndcConfigUpdate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(17)
		selectedAssert(t, &v)
		v.rowCriticalityDiagnostics = new(s04.CriticalityDiagnostics)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(352)
		selectedAssert(t, &v)
		v.rowTNLConfigurationInfo = new(s07.TNLConfigurationInfo)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(356)
		selectedAssert(t, &v)
		v.rowTNLASetupList = new(s07.TNLASetupList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateAcknowledgeIEValue{}
		v.id = s00.ProtocolIEID(357)
		selectedAssert(t, &v)
		v.rowTNLAFailedToSetupList = new(s07.TNLAFailedToSetupList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENDCConfigurationUpdateAcknowledgeIEValue: 6 synthetic rows")
}
func TestSelectedENDCConfigurationUpdateIEValue(t *testing.T) {
	var absent *ENDCConfigurationUpdateIEValue
	selectedAssert(t, absent)
	v := ENDCConfigurationUpdateIEValue{}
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
		v := ENDCConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(245)
		selectedAssert(t, &v)
		v.rowInitiatingNodeTypeEndcConfigUpdate = new(InitiatingNodeTypeEndcConfigUpdate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(352)
		selectedAssert(t, &v)
		v.rowTNLConfigurationInfo = new(s07.TNLConfigurationInfo)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(353)
		selectedAssert(t, &v)
		v.rowTNLAToAddList = new(s07.TNLAToAddList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(354)
		selectedAssert(t, &v)
		v.rowTNLAToUpdateList = new(s07.TNLAToUpdateList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCConfigurationUpdateIEValue{}
		v.id = s00.ProtocolIEID(355)
		selectedAssert(t, &v)
		v.rowTNLAToRemoveList = new(s07.TNLAToRemoveList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENDCConfigurationUpdateIEValue: 6 synthetic rows")
}
func TestSelectedENDCPartialResetConfirmIEValue(t *testing.T) {
	var absent *ENDCPartialResetConfirmIEValue
	selectedAssert(t, absent)
	v := ENDCPartialResetConfirmIEValue{}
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
		v := ENDCPartialResetConfirmIEValue{}
		v.id = s00.ProtocolIEID(271)
		selectedAssert(t, &v)
		v.rowUEsAdmittedToBeReset = new(s08.UEsToBeResetList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCPartialResetConfirmIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENDCPartialResetConfirmIEValue: 2 synthetic rows")
}
func TestSelectedENDCPartialResetRequiredIEValue(t *testing.T) {
	var absent *ENDCPartialResetRequiredIEValue
	selectedAssert(t, absent)
	v := ENDCPartialResetRequiredIEValue{}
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
		v := ENDCPartialResetRequiredIEValue{}
		v.id = s00.ProtocolIEID(270)
		selectedAssert(t, &v)
		v.rowUEsToBeReset = new(s08.UEsToBeResetList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCPartialResetRequiredIEValue{}
		v.id = s00.ProtocolIEID(5)
		selectedAssert(t, &v)
		v.rowCause = new(s00.Cause)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCPartialResetRequiredIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENDCPartialResetRequiredIEValue: 3 synthetic rows")
}
func TestSelectedENDCX2SetupRequestIEValue(t *testing.T) {
	var absent *ENDCX2SetupRequestIEValue
	selectedAssert(t, absent)
	v := ENDCX2SetupRequestIEValue{}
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
		v := ENDCX2SetupRequestIEValue{}
		v.id = s00.ProtocolIEID(244)
		selectedAssert(t, &v)
		v.rowInitiatingNodeTypeEndcX2Setup = new(InitiatingNodeTypeEndcX2Setup)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCX2SetupRequestIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCX2SetupRequestIEValue{}
		v.id = s00.ProtocolIEID(352)
		selectedAssert(t, &v)
		v.rowTNLConfigurationInfo = new(s07.TNLConfigurationInfo)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENDCX2SetupRequestIEValue: 3 synthetic rows")
}
func TestSelectedENDCX2SetupResponseIEValue(t *testing.T) {
	var absent *ENDCX2SetupResponseIEValue
	selectedAssert(t, absent)
	v := ENDCX2SetupResponseIEValue{}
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
		v := ENDCX2SetupResponseIEValue{}
		v.id = s00.ProtocolIEID(246)
		selectedAssert(t, &v)
		v.rowRespondingNodeTypeEndcX2Setup = new(RespondingNodeTypeEndcX2Setup)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCX2SetupResponseIEValue{}
		v.id = s00.ProtocolIEID(335)
		selectedAssert(t, &v)
		v.rowInterfaceInstanceIndication = new(s00.InterfaceInstanceIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ENDCX2SetupResponseIEValue{}
		v.id = s00.ProtocolIEID(352)
		selectedAssert(t, &v)
		v.rowTNLConfigurationInfo = new(s07.TNLConfigurationInfo)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ENDCX2SetupResponseIEValue: 3 synthetic rows")
}
func TestSelectedEnGNBENDCConfigUpdateAckIEValue(t *testing.T) {
	var absent *EnGNBENDCConfigUpdateAckIEValue
	selectedAssert(t, absent)
	v := EnGNBENDCConfigUpdateAckIEValue{}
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
		v := EnGNBENDCConfigUpdateAckIEValue{}
		v.id = s00.ProtocolIEID(253)
		selectedAssert(t, &v)
		v.rowServedNRcellsENDCX2ManagementList = new(ServedNRcellsENDCX2ManagementList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EnGNBENDCConfigUpdateAckIEValue: 1 synthetic rows")
}
func TestSelectedEnGNBENDCConfigUpdateIEValue(t *testing.T) {
	var absent *EnGNBENDCConfigUpdateIEValue
	selectedAssert(t, absent)
	v := EnGNBENDCConfigUpdateIEValue{}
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
		v := EnGNBENDCConfigUpdateIEValue{}
		v.id = s00.ProtocolIEID(253)
		selectedAssert(t, &v)
		v.rowServedNRcellsENDCX2ManagementList = new(ServedNRcellsENDCX2ManagementList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBENDCConfigUpdateIEValue{}
		v.id = s00.ProtocolIEID(261)
		selectedAssert(t, &v)
		v.rowServedNRcellsToModifyListENDCConfUpd = new(s12.ServedNRcellsToModifyENDCConfUpdList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBENDCConfigUpdateIEValue{}
		v.id = s00.ProtocolIEID(262)
		selectedAssert(t, &v)
		v.rowServedNRcellsToDeleteListENDCConfUpd = new(s05.ServedNRcellsToDeleteENDCConfUpdList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EnGNBENDCConfigUpdateIEValue: 3 synthetic rows")
}
func TestSelectedEnGNBENDCX2SetupReqAckIEValue(t *testing.T) {
	var absent *EnGNBENDCX2SetupReqAckIEValue
	selectedAssert(t, absent)
	v := EnGNBENDCX2SetupReqAckIEValue{}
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
		v := EnGNBENDCX2SetupReqAckIEValue{}
		v.id = s00.ProtocolIEID(252)
		selectedAssert(t, &v)
		v.rowGlobalenGNBID = new(s03.GlobalGNBID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBENDCX2SetupReqAckIEValue{}
		v.id = s00.ProtocolIEID(253)
		selectedAssert(t, &v)
		v.rowServedNRcellsENDCX2ManagementList = new(ServedNRcellsENDCX2ManagementList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBENDCX2SetupReqAckIEValue{}
		v.id = s00.ProtocolIEID(348)
		selectedAssert(t, &v)
		v.rowPartialListIndicator = new(s00.PartialListIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EnGNBENDCX2SetupReqAckIEValue: 3 synthetic rows")
}
func TestSelectedEnGNBENDCX2SetupReqIEValue(t *testing.T) {
	var absent *EnGNBENDCX2SetupReqIEValue
	selectedAssert(t, absent)
	v := EnGNBENDCX2SetupReqIEValue{}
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
		v := EnGNBENDCX2SetupReqIEValue{}
		v.id = s00.ProtocolIEID(252)
		selectedAssert(t, &v)
		v.rowGlobalenGNBID = new(s03.GlobalGNBID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBENDCX2SetupReqIEValue{}
		v.id = s00.ProtocolIEID(253)
		selectedAssert(t, &v)
		v.rowServedNRcellsENDCX2ManagementList = new(ServedNRcellsENDCX2ManagementList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := EnGNBENDCX2SetupReqIEValue{}
		v.id = s00.ProtocolIEID(348)
		selectedAssert(t, &v)
		v.rowPartialListIndicator = new(s00.PartialListIndicator)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EnGNBENDCX2SetupReqIEValue: 3 synthetic rows")
}
func TestSelectedEnGNBServedCellsExtIEsValue(t *testing.T) {
	var absent *EnGNBServedCellsExtIEsValue
	selectedAssert(t, absent)
	v := EnGNBServedCellsExtIEsValue{}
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
		v := EnGNBServedCellsExtIEsValue{}
		v.id = s00.ProtocolIEID(434)
		selectedAssert(t, &v)
		v.rowServedCellSpecificInfoReqNR = new(s05.ServedCellSpecificInfoReqNR)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union EnGNBServedCellsExtIEsValue: 1 synthetic rows")
}
func TestSelectedHandoverRequestIEValue(t *testing.T) {
	var absent *HandoverRequestIEValue
	selectedAssert(t, absent)
	v := HandoverRequestIEValue{}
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
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(10)
		selectedAssert(t, &v)
		v.rowOldENBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(5)
		selectedAssert(t, &v)
		v.rowCause = new(s00.Cause)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(11)
		selectedAssert(t, &v)
		v.rowTargetCellID = new(s02.ECGI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(23)
		selectedAssert(t, &v)
		v.rowGUMMEIID = new(s02.GUMMEI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(14)
		selectedAssert(t, &v)
		v.rowUEContextInformation = new(s12.UEContextInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(15)
		selectedAssert(t, &v)
		v.rowUEHistoryInformation = new(s12.UEHistoryInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(13)
		selectedAssert(t, &v)
		v.rowTraceActivation = new(s11.TraceActivation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(36)
		selectedAssert(t, &v)
		v.rowSRVCCOperationPossible = new(s00.SRVCCOperationPossible)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(71)
		selectedAssert(t, &v)
		v.rowCSGMembershipStatus = new(s00.CSGMembershipStatus)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(82)
		selectedAssert(t, &v)
		v.rowMobilityInformation = new(s00.MobilityInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(98)
		selectedAssert(t, &v)
		v.rowMaskedIMEISV = new(s00.MaskedIMEISV)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(105)
		selectedAssert(t, &v)
		v.rowUEHistoryInformationFromTheUE = new(s07.UEHistoryInformationFromTheUE)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(104)
		selectedAssert(t, &v)
		v.rowExpectedUEBehaviour = new(s02.ExpectedUEBehaviour)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(103)
		selectedAssert(t, &v)
		v.rowProSeAuthorized = new(s05.ProSeAuthorized)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(153)
		selectedAssert(t, &v)
		v.rowUEContextReferenceAtSeNB = new(s08.UEContextReferenceAtSeNB)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(156)
		selectedAssert(t, &v)
		v.rowOldENBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(176)
		selectedAssert(t, &v)
		v.rowV2XServicesAuthorized = new(s03.V2XServicesAuthorized)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(182)
		selectedAssert(t, &v)
		v.rowUEContextReferenceAtWT = new(s09.UEContextReferenceAtWT)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(248)
		selectedAssert(t, &v)
		v.rowNRUESecurityCapabilities = new(s03.NRUESecurityCapabilities)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(254)
		selectedAssert(t, &v)
		v.rowUEContextReferenceAtSgNB = new(s05.UEContextReferenceAtSgNB)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(277)
		selectedAssert(t, &v)
		v.rowAerialUEsubscriptionInformation = new(s00.AerialUEsubscriptionInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(309)
		selectedAssert(t, &v)
		v.rowSubscriptionBasedUEDifferentiationInfo = new(s03.SubscriptionBasedUEDifferentiationInfo)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(361)
		selectedAssert(t, &v)
		v.rowCHOinformationREQ = new(s07.CHOinformationREQ)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(370)
		selectedAssert(t, &v)
		v.rowNRV2XServicesAuthorized = new(s03.NRV2XServicesAuthorized)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(372)
		selectedAssert(t, &v)
		v.rowPC5QoSParameters = new(s05.PC5QoSParameters)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := HandoverRequestIEValue{}
		v.id = s00.ProtocolIEID(395)
		selectedAssert(t, &v)
		v.rowIABNodeIndication = new(s00.IABNodeIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union HandoverRequestIEValue: 26 synthetic rows")
}
func TestSelectedServedCellExtIEsValue(t *testing.T) {
	var absent *ServedCellExtIEsValue
	selectedAssert(t, absent)
	v := ServedCellExtIEsValue{}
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
		v := ServedCellExtIEsValue{}
		v.id = s00.ProtocolIEID(327)
		selectedAssert(t, &v)
		v.rowNRNeighbourInfoToAdd = new(s12.NRNeighbourInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := ServedCellExtIEsValue{}
		v.id = s00.ProtocolIEID(434)
		selectedAssert(t, &v)
		v.rowServedCellSpecificInfoReqNR = new(s05.ServedCellSpecificInfoReqNR)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union ServedCellExtIEsValue: 2 synthetic rows")
}
func TestSelectedSgNBAdditionRequestIEValue(t *testing.T) {
	var absent *SgNBAdditionRequestIEValue
	selectedAssert(t, absent)
	v := SgNBAdditionRequestIEValue{}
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
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(111)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APID = new(s07.UEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(248)
		selectedAssert(t, &v)
		v.rowNRUESecurityCapabilities = new(s03.NRUESecurityCapabilities)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(203)
		selectedAssert(t, &v)
		v.rowSgNBSecurityKey = new(s05.SgNBSecurityKey)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(204)
		selectedAssert(t, &v)
		v.rowSgNBUEAggregateMaximumBitRate = new(s05.UEAggregateMaximumBitRate)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(269)
		selectedAssert(t, &v)
		v.rowSelectedPLMN = new(s00.PLMNIdentity)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(240)
		selectedAssert(t, &v)
		v.rowHandoverRestrictionList = new(s12.HandoverRestrictionList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(205)
		selectedAssert(t, &v)
		v.rowERABsToBeAddedSgNBAddReqList = new(s07.ERABsToBeAddedSgNBAddReqList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(206)
		selectedAssert(t, &v)
		v.rowMeNBtoSgNBContainer = new(s00.MeNBtoSgNBContainer)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(207)
		selectedAssert(t, &v)
		v.rowSgNBUEX2APID = new(s05.SgNBUEX2APID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(104)
		selectedAssert(t, &v)
		v.rowExpectedUEBehaviour = new(s02.ExpectedUEBehaviour)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(157)
		selectedAssert(t, &v)
		v.rowMeNBUEX2APIDExtension = new(s07.UEX2APIDExtension)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(208)
		selectedAssert(t, &v)
		v.rowRequestedSplitSRBs = new(s00.SplitSRBs)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(257)
		selectedAssert(t, &v)
		v.rowMeNBResourceCoordinationInformation = new(s05.MeNBResourceCoordinationInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(278)
		selectedAssert(t, &v)
		v.rowSGNBAdditionTriggerInd = new(s00.SGNBAdditionTriggerInd)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(275)
		selectedAssert(t, &v)
		v.rowSubscriberProfileIDforRFP = new(s05.SubscriberProfileIDforRFP)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(279)
		selectedAssert(t, &v)
		v.rowMeNBCellID = new(s02.ECGI)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(329)
		selectedAssert(t, &v)
		v.rowDesiredActNotificationLevel = new(s00.DesiredActNotificationLevel)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(13)
		selectedAssert(t, &v)
		v.rowTraceActivation = new(s11.TraceActivation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(330)
		selectedAssert(t, &v)
		v.rowLocationInformationSgNBReporting = new(s00.LocationInformationSgNBReporting)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(98)
		selectedAssert(t, &v)
		v.rowMaskedIMEISV = new(s00.MaskedIMEISV)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(340)
		selectedAssert(t, &v)
		v.rowAdditionalRRMPriorityIndex = new(s00.AdditionalRRMPriorityIndex)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(343)
		selectedAssert(t, &v)
		v.rowRequestedFastMCGRecoveryViaSRB3 = new(s00.RequestedFastMCGRecoveryViaSRB3)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(359)
		selectedAssert(t, &v)
		v.rowUEContextReferenceatSourceNGRAN = new(s05.RANUENGAPID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(74)
		selectedAssert(t, &v)
		v.rowManagementBasedMDTallowed = new(s00.ManagementBasedMDTallowed)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(89)
		selectedAssert(t, &v)
		v.rowManagementBasedMDTPLMNList = new(s00.MDTPLMNList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(378)
		selectedAssert(t, &v)
		v.rowUERadioCapabilityID = new(s07.UERadioCapabilityID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(395)
		selectedAssert(t, &v)
		v.rowIABNodeIndication = new(s00.IABNodeIndication)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(411)
		selectedAssert(t, &v)
		v.rowSourceNGRANNodeId = new(s03.GlobalRANNODEID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(15)
		selectedAssert(t, &v)
		v.rowUEHistoryInformation = new(s12.UEHistoryInformation)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(105)
		selectedAssert(t, &v)
		v.rowUEHistoryInformationFromTheUE = new(s07.UEHistoryInformationFromTheUE)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(419)
		selectedAssert(t, &v)
		v.rowPSCellChangeHistory = new(s00.PSCellChangeHistory)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(420)
		selectedAssert(t, &v)
		v.rowCHOinformationAddReq = new(s07.CHOinformationAddReq)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(423)
		selectedAssert(t, &v)
		v.rowSCGActivationRequest = new(s00.SCGActivationRequest)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(424)
		selectedAssert(t, &v)
		v.rowCPAinformationREQ = new(s01.CPAinformationREQ)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := SgNBAdditionRequestIEValue{}
		v.id = s00.ProtocolIEID(449)
		selectedAssert(t, &v)
		v.rowIABAuthorized = new(s00.IABAuthorized)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union SgNBAdditionRequestIEValue: 35 synthetic rows")
}
func TestSelectedX2SetupRequestIEValue(t *testing.T) {
	var absent *X2SetupRequestIEValue
	selectedAssert(t, absent)
	v := X2SetupRequestIEValue{}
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
		v := X2SetupRequestIEValue{}
		v.id = s00.ProtocolIEID(21)
		selectedAssert(t, &v)
		v.rowGlobalENBID = new(s02.GlobalENBID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := X2SetupRequestIEValue{}
		v.id = s00.ProtocolIEID(20)
		selectedAssert(t, &v)
		v.rowServedCells = new(ServedCells)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := X2SetupRequestIEValue{}
		v.id = s00.ProtocolIEID(24)
		selectedAssert(t, &v)
		v.rowGUGroupIDList = new(s05.GUGroupIDList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := X2SetupRequestIEValue{}
		v.id = s00.ProtocolIEID(159)
		selectedAssert(t, &v)
		v.rowLHNID = new(s00.LHNID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union X2SetupRequestIEValue: 4 synthetic rows")
}
func TestSelectedX2SetupResponseIEValue(t *testing.T) {
	var absent *X2SetupResponseIEValue
	selectedAssert(t, absent)
	v := X2SetupResponseIEValue{}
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
		v := X2SetupResponseIEValue{}
		v.id = s00.ProtocolIEID(21)
		selectedAssert(t, &v)
		v.rowGlobalENBID = new(s02.GlobalENBID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := X2SetupResponseIEValue{}
		v.id = s00.ProtocolIEID(20)
		selectedAssert(t, &v)
		v.rowServedCells = new(ServedCells)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := X2SetupResponseIEValue{}
		v.id = s00.ProtocolIEID(24)
		selectedAssert(t, &v)
		v.rowGUGroupIDList = new(s05.GUGroupIDList)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := X2SetupResponseIEValue{}
		v.id = s00.ProtocolIEID(17)
		selectedAssert(t, &v)
		v.rowCriticalityDiagnostics = new(s04.CriticalityDiagnostics)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	{
		v := X2SetupResponseIEValue{}
		v.id = s00.ProtocolIEID(159)
		selectedAssert(t, &v)
		v.rowLHNID = new(s00.LHNID)
		selectedAssert(t, &v)
		v.isOpaque = true
		v.opaque = opaque
		selectedAssert(t, &v)
	}
	t.Logf("union X2SetupResponseIEValue: 5 synthetic rows")
}
