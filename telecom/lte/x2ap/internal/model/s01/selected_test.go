// Code generated from the locked X2AP source closure. DO NOT EDIT.

package s01

import (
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
func TestSelectedAdditionalSpecialSubframeExtensionInfoExtIEsValue(t *testing.T) {
	var absent *AdditionalSpecialSubframeExtensionInfoExtIEsValue
	selectedAssert(t, absent)
	v := AdditionalSpecialSubframeExtensionInfoExtIEsValue{}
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
	t.Logf("union AdditionalSpecialSubframeExtensionInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedAdditionalSpecialSubframeInfoExtIEsValue(t *testing.T) {
	var absent *AdditionalSpecialSubframeInfoExtIEsValue
	selectedAssert(t, absent)
	v := AdditionalSpecialSubframeInfoExtIEsValue{}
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
	t.Logf("union AdditionalSpecialSubframeInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedAllocationAndRetentionPriorityExtIEsValue(t *testing.T) {
	var absent *AllocationAndRetentionPriorityExtIEsValue
	selectedAssert(t, absent)
	v := AllocationAndRetentionPriorityExtIEsValue{}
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
	t.Logf("union AllocationAndRetentionPriorityExtIEsValue: 0 synthetic rows")
}
func TestSelectedBPLMNIDInfoEUTRAItemExtIEsValue(t *testing.T) {
	var absent *BPLMNIDInfoEUTRAItemExtIEsValue
	selectedAssert(t, absent)
	v := BPLMNIDInfoEUTRAItemExtIEsValue{}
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
	t.Logf("union BPLMNIDInfoEUTRAItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedBPLMNIDInfoNRItemExtIEsValue(t *testing.T) {
	var absent *BPLMNIDInfoNRItemExtIEsValue
	selectedAssert(t, absent)
	v := BPLMNIDInfoNRItemExtIEsValue{}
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
	t.Logf("union BPLMNIDInfoNRItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedBandInfoExtIEsValue(t *testing.T) {
	var absent *BandInfoExtIEsValue
	selectedAssert(t, absent)
	v := BandInfoExtIEsValue{}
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
	t.Logf("union BandInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedBluetoothMeasurementConfigurationExtIEsValue(t *testing.T) {
	var absent *BluetoothMeasurementConfigurationExtIEsValue
	selectedAssert(t, absent)
	v := BluetoothMeasurementConfigurationExtIEsValue{}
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
	t.Logf("union BluetoothMeasurementConfigurationExtIEsValue: 0 synthetic rows")
}
func TestSelectedCHOTimeBasedInformationExtIEsValue(t *testing.T) {
	var absent *CHOTimeBasedInformationExtIEsValue
	selectedAssert(t, absent)
	v := CHOTimeBasedInformationExtIEsValue{}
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
	t.Logf("union CHOTimeBasedInformationExtIEsValue: 0 synthetic rows")
}
func TestSelectedCHOinformationACKExtIEsValue(t *testing.T) {
	var absent *CHOinformationACKExtIEsValue
	selectedAssert(t, absent)
	v := CHOinformationACKExtIEsValue{}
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
	t.Logf("union CHOinformationACKExtIEsValue: 0 synthetic rows")
}
func TestSelectedCHOinformationAddReqExtIEsValue(t *testing.T) {
	var absent *CHOinformationAddReqExtIEsValue
	selectedAssert(t, absent)
	v := CHOinformationAddReqExtIEsValue{}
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
	t.Logf("union CHOinformationAddReqExtIEsValue: 0 synthetic rows")
}
func TestSelectedCHOinformationModReqExtIEsValue(t *testing.T) {
	var absent *CHOinformationModReqExtIEsValue
	selectedAssert(t, absent)
	v := CHOinformationModReqExtIEsValue{}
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
	t.Logf("union CHOinformationModReqExtIEsValue: 0 synthetic rows")
}
func TestSelectedCNTypeRestrictionsItemExtIEsValue(t *testing.T) {
	var absent *CNTypeRestrictionsItemExtIEsValue
	selectedAssert(t, absent)
	v := CNTypeRestrictionsItemExtIEsValue{}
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
	t.Logf("union CNTypeRestrictionsItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCOUNTValueExtendedExtIEsValue(t *testing.T) {
	var absent *COUNTValueExtendedExtIEsValue
	selectedAssert(t, absent)
	v := COUNTValueExtendedExtIEsValue{}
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
	t.Logf("union COUNTValueExtendedExtIEsValue: 0 synthetic rows")
}
func TestSelectedCOUNTvalueExtIEsValue(t *testing.T) {
	var absent *COUNTvalueExtIEsValue
	selectedAssert(t, absent)
	v := COUNTvalueExtIEsValue{}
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
	t.Logf("union COUNTvalueExtIEsValue: 0 synthetic rows")
}
func TestSelectedCOUNTvaluePDCPSNlength18ExtIEsValue(t *testing.T) {
	var absent *COUNTvaluePDCPSNlength18ExtIEsValue
	selectedAssert(t, absent)
	v := COUNTvaluePDCPSNlength18ExtIEsValue{}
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
	t.Logf("union COUNTvaluePDCPSNlength18ExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPACcandidatePSCellsItemExtIEsValue(t *testing.T) {
	var absent *CPACcandidatePSCellsItemExtIEsValue
	selectedAssert(t, absent)
	v := CPACcandidatePSCellsItemExtIEsValue{}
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
	t.Logf("union CPACcandidatePSCellsItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPACinformationREQDExtIEsValue(t *testing.T) {
	var absent *CPACinformationREQDExtIEsValue
	selectedAssert(t, absent)
	v := CPACinformationREQDExtIEsValue{}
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
	t.Logf("union CPACinformationREQDExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPAinformationMODACKExtIEsValue(t *testing.T) {
	var absent *CPAinformationMODACKExtIEsValue
	selectedAssert(t, absent)
	v := CPAinformationMODACKExtIEsValue{}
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
	t.Logf("union CPAinformationMODACKExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPAinformationMODExtIEsValue(t *testing.T) {
	var absent *CPAinformationMODExtIEsValue
	selectedAssert(t, absent)
	v := CPAinformationMODExtIEsValue{}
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
	t.Logf("union CPAinformationMODExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPAinformationREQACKExtIEsValue(t *testing.T) {
	var absent *CPAinformationREQACKExtIEsValue
	selectedAssert(t, absent)
	v := CPAinformationREQACKExtIEsValue{}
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
	t.Logf("union CPAinformationREQACKExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPAinformationREQExtIEsValue(t *testing.T) {
	var absent *CPAinformationREQExtIEsValue
	selectedAssert(t, absent)
	v := CPAinformationREQExtIEsValue{}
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
	t.Logf("union CPAinformationREQExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPCTargetSgNBConfItemExtIEsValue(t *testing.T) {
	var absent *CPCTargetSgNBConfItemExtIEsValue
	selectedAssert(t, absent)
	v := CPCTargetSgNBConfItemExtIEsValue{}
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
	t.Logf("union CPCTargetSgNBConfItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPCTargetSgNBModItemExtIEsValue(t *testing.T) {
	var absent *CPCTargetSgNBModItemExtIEsValue
	selectedAssert(t, absent)
	v := CPCTargetSgNBModItemExtIEsValue{}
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
	t.Logf("union CPCTargetSgNBModItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPCTargetSgNBReqdItemExtIEsValue(t *testing.T) {
	var absent *CPCTargetSgNBReqdItemExtIEsValue
	selectedAssert(t, absent)
	v := CPCTargetSgNBReqdItemExtIEsValue{}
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
	t.Logf("union CPCTargetSgNBReqdItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPCinformationCONFExtIEsValue(t *testing.T) {
	var absent *CPCinformationCONFExtIEsValue
	selectedAssert(t, absent)
	v := CPCinformationCONFExtIEsValue{}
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
	t.Logf("union CPCinformationCONFExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPCinformationNOTIFYExtIEsValue(t *testing.T) {
	var absent *CPCinformationNOTIFYExtIEsValue
	selectedAssert(t, absent)
	v := CPCinformationNOTIFYExtIEsValue{}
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
	t.Logf("union CPCinformationNOTIFYExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPCinformationREQDExtIEsValue(t *testing.T) {
	var absent *CPCinformationREQDExtIEsValue
	selectedAssert(t, absent)
	v := CPCinformationREQDExtIEsValue{}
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
	t.Logf("union CPCinformationREQDExtIEsValue: 0 synthetic rows")
}
func TestSelectedCPCupdateMODExtIEsValue(t *testing.T) {
	var absent *CPCupdateMODExtIEsValue
	selectedAssert(t, absent)
	v := CPCupdateMODExtIEsValue{}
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
	t.Logf("union CPCupdateMODExtIEsValue: 0 synthetic rows")
}
func TestSelectedCSIRSMTCConfigurationItemExtIEsValue(t *testing.T) {
	var absent *CSIRSMTCConfigurationItemExtIEsValue
	selectedAssert(t, absent)
	v := CSIRSMTCConfigurationItemExtIEsValue{}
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
	t.Logf("union CSIRSMTCConfigurationItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCSIRSMTCNeighbourItemExtIEsValue(t *testing.T) {
	var absent *CSIRSMTCNeighbourItemExtIEsValue
	selectedAssert(t, absent)
	v := CSIRSMTCNeighbourItemExtIEsValue{}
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
	t.Logf("union CSIRSMTCNeighbourItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCSIRSNeighbourItemExtIEsValue(t *testing.T) {
	var absent *CSIRSNeighbourItemExtIEsValue
	selectedAssert(t, absent)
	v := CSIRSNeighbourItemExtIEsValue{}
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
	t.Logf("union CSIRSNeighbourItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCSIReportListExtIEsValue(t *testing.T) {
	var absent *CSIReportListExtIEsValue
	selectedAssert(t, absent)
	v := CSIReportListExtIEsValue{}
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
	t.Logf("union CSIReportListExtIEsValue: 0 synthetic rows")
}
func TestSelectedCSIReportPerCSIProcessExtIEsValue(t *testing.T) {
	var absent *CSIReportPerCSIProcessExtIEsValue
	selectedAssert(t, absent)
	v := CSIReportPerCSIProcessExtIEsValue{}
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
	t.Logf("union CSIReportPerCSIProcessExtIEsValue: 0 synthetic rows")
}
func TestSelectedCSIReportPerCSIProcessItemExtIEsValue(t *testing.T) {
	var absent *CSIReportPerCSIProcessItemExtIEsValue
	selectedAssert(t, absent)
	v := CSIReportPerCSIProcessItemExtIEsValue{}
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
	t.Logf("union CSIReportPerCSIProcessItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellBasedMDTExtIEsValue(t *testing.T) {
	var absent *CellBasedMDTExtIEsValue
	selectedAssert(t, absent)
	v := CellBasedMDTExtIEsValue{}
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
	t.Logf("union CellBasedMDTExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellBasedQMCExtIEsValue(t *testing.T) {
	var absent *CellBasedQMCExtIEsValue
	selectedAssert(t, absent)
	v := CellBasedQMCExtIEsValue{}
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
	t.Logf("union CellBasedQMCExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellMeasurementResultEUTRAENDCItemExtIEsValue(t *testing.T) {
	var absent *CellMeasurementResultEUTRAENDCItemExtIEsValue
	selectedAssert(t, absent)
	v := CellMeasurementResultEUTRAENDCItemExtIEsValue{}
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
	t.Logf("union CellMeasurementResultEUTRAENDCItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellMeasurementResultNRENDCItemExtIEsValue(t *testing.T) {
	var absent *CellMeasurementResultNRENDCItemExtIEsValue
	selectedAssert(t, absent)
	v := CellMeasurementResultNRENDCItemExtIEsValue{}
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
	t.Logf("union CellMeasurementResultNRENDCItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellReplacingInfoExtIEsValue(t *testing.T) {
	var absent *CellReplacingInfoExtIEsValue
	selectedAssert(t, absent)
	v := CellReplacingInfoExtIEsValue{}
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
	t.Logf("union CellReplacingInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellToReportEUTRAENDCItemExtIEsValue(t *testing.T) {
	var absent *CellToReportEUTRAENDCItemExtIEsValue
	selectedAssert(t, absent)
	v := CellToReportEUTRAENDCItemExtIEsValue{}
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
	t.Logf("union CellToReportEUTRAENDCItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellToReportItemExtIEsValue(t *testing.T) {
	var absent *CellToReportItemExtIEsValue
	selectedAssert(t, absent)
	v := CellToReportItemExtIEsValue{}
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
	t.Logf("union CellToReportItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellToReportNRENDCItemExtIEsValue(t *testing.T) {
	var absent *CellToReportNRENDCItemExtIEsValue
	selectedAssert(t, absent)
	v := CellToReportNRENDCItemExtIEsValue{}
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
	t.Logf("union CellToReportNRENDCItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellTypeExtIEsValue(t *testing.T) {
	var absent *CellTypeExtIEsValue
	selectedAssert(t, absent)
	v := CellTypeExtIEsValue{}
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
	t.Logf("union CellTypeExtIEsValue: 0 synthetic rows")
}
func TestSelectedCellandCapacityAssistInfoExtIEsValue(t *testing.T) {
	var absent *CellandCapacityAssistInfoExtIEsValue
	selectedAssert(t, absent)
	v := CellandCapacityAssistInfoExtIEsValue{}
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
	t.Logf("union CellandCapacityAssistInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedCoMPHypothesisSetItemExtIEsValue(t *testing.T) {
	var absent *CoMPHypothesisSetItemExtIEsValue
	selectedAssert(t, absent)
	v := CoMPHypothesisSetItemExtIEsValue{}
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
	t.Logf("union CoMPHypothesisSetItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCoMPInformationExtIEsValue(t *testing.T) {
	var absent *CoMPInformationExtIEsValue
	selectedAssert(t, absent)
	v := CoMPInformationExtIEsValue{}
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
	t.Logf("union CoMPInformationExtIEsValue: 0 synthetic rows")
}
func TestSelectedCoMPInformationItemExtIEsValue(t *testing.T) {
	var absent *CoMPInformationItemExtIEsValue
	selectedAssert(t, absent)
	v := CoMPInformationItemExtIEsValue{}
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
	t.Logf("union CoMPInformationItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCoMPInformationStartTimeExtIEsValue(t *testing.T) {
	var absent *CoMPInformationStartTimeExtIEsValue
	selectedAssert(t, absent)
	v := CoMPInformationStartTimeExtIEsValue{}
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
	t.Logf("union CoMPInformationStartTimeExtIEsValue: 0 synthetic rows")
}
func TestSelectedCompleteFailureCauseInformationItemExtIEsValue(t *testing.T) {
	var absent *CompleteFailureCauseInformationItemExtIEsValue
	selectedAssert(t, absent)
	v := CompleteFailureCauseInformationItemExtIEsValue{}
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
	t.Logf("union CompleteFailureCauseInformationItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedCompositeAvailableCapacityExtIEsValue(t *testing.T) {
	var absent *CompositeAvailableCapacityExtIEsValue
	selectedAssert(t, absent)
	v := CompositeAvailableCapacityExtIEsValue{}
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
	t.Logf("union CompositeAvailableCapacityExtIEsValue: 0 synthetic rows")
}
func TestSelectedCompositeAvailableCapacityGroupExtIEsValue(t *testing.T) {
	var absent *CompositeAvailableCapacityGroupExtIEsValue
	selectedAssert(t, absent)
	v := CompositeAvailableCapacityGroupExtIEsValue{}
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
	t.Logf("union CompositeAvailableCapacityGroupExtIEsValue: 0 synthetic rows")
}
func TestSelectedCriticalityDiagnosticsExtIEsValue(t *testing.T) {
	var absent *CriticalityDiagnosticsExtIEsValue
	selectedAssert(t, absent)
	v := CriticalityDiagnosticsExtIEsValue{}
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
	t.Logf("union CriticalityDiagnosticsExtIEsValue: 0 synthetic rows")
}
func TestSelectedCriticalityDiagnosticsIEListExtIEsValue(t *testing.T) {
	var absent *CriticalityDiagnosticsIEListExtIEsValue
	selectedAssert(t, absent)
	v := CriticalityDiagnosticsIEListExtIEsValue{}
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
	t.Logf("union CriticalityDiagnosticsIEListExtIEsValue: 0 synthetic rows")
}
func TestSelectedDAPSRequestInfoExtIEsValue(t *testing.T) {
	var absent *DAPSRequestInfoExtIEsValue
	selectedAssert(t, absent)
	v := DAPSRequestInfoExtIEsValue{}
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
	t.Logf("union DAPSRequestInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedDAPSResponseInfoExtIEsValue(t *testing.T) {
	var absent *DAPSResponseInfoExtIEsValue
	selectedAssert(t, absent)
	v := DAPSResponseInfoExtIEsValue{}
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
	t.Logf("union DAPSResponseInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedDLDiscardingExtIEsValue(t *testing.T) {
	var absent *DLDiscardingExtIEsValue
	selectedAssert(t, absent)
	v := DLDiscardingExtIEsValue{}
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
	t.Logf("union DLDiscardingExtIEsValue: 0 synthetic rows")
}
func TestSelectedDataTrafficResourceIndicationExtIEsValue(t *testing.T) {
	var absent *DataTrafficResourceIndicationExtIEsValue
	selectedAssert(t, absent)
	v := DataTrafficResourceIndicationExtIEsValue{}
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
	t.Logf("union DataTrafficResourceIndicationExtIEsValue: 0 synthetic rows")
}
func TestSelectedDeliveryStatusExtIEsValue(t *testing.T) {
	var absent *DeliveryStatusExtIEsValue
	selectedAssert(t, absent)
	v := DeliveryStatusExtIEsValue{}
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
	t.Logf("union DeliveryStatusExtIEsValue: 0 synthetic rows")
}
func TestSelectedDynamicNAICSInformationExtIEsValue(t *testing.T) {
	var absent *DynamicNAICSInformationExtIEsValue
	selectedAssert(t, absent)
	v := DynamicNAICSInformationExtIEsValue{}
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
	t.Logf("union DynamicNAICSInformationExtIEsValue: 0 synthetic rows")
}
func TestSelectedECGIExtIEsValue(t *testing.T) {
	var absent *ECGIExtIEsValue
	selectedAssert(t, absent)
	v := ECGIExtIEsValue{}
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
	t.Logf("union ECGIExtIEsValue: 0 synthetic rows")
}
func TestSelectedENBENDCConfigUpdateAckIEValue(t *testing.T) {
	var absent *ENBENDCConfigUpdateAckIEValue
	selectedAssert(t, absent)
	v := ENBENDCConfigUpdateAckIEValue{}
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
	t.Logf("union ENBENDCConfigUpdateAckIEValue: 0 synthetic rows")
}
func TestSelectedENDCResourceConfigurationExtIEsValue(t *testing.T) {
	var absent *ENDCResourceConfigurationExtIEsValue
	selectedAssert(t, absent)
	v := ENDCResourceConfigurationExtIEsValue{}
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
	t.Logf("union ENDCResourceConfigurationExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABActivityNotifyItemExtIEsValue(t *testing.T) {
	var absent *ERABActivityNotifyItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABActivityNotifyItemExtIEsValue{}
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
	t.Logf("union ERABActivityNotifyItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABItemExtIEsValue(t *testing.T) {
	var absent *ERABItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABItemExtIEsValue{}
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
	t.Logf("union ERABItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABUsageReportItemExtIEsValue(t *testing.T) {
	var absent *ERABUsageReportItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABUsageReportItemExtIEsValue{}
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
	t.Logf("union ERABUsageReportItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeAddedSgNBModAckItemExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeAddedSgNBModAckItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeAddedSgNBModAckItemExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeAddedSgNBModAckItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeModifiedModAckItemSCGBearerExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeModifiedModAckItemSCGBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeModifiedModAckItemSCGBearerExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeModifiedModAckItemSCGBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeModifiedModAckItemSplitBearerExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeModifiedModAckItemSplitBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeModifiedModAckItemSplitBearerExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeModifiedModAckItemSplitBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeModifiedSgNBModConfItemExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeModifiedSgNBModConfItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeModifiedSgNBModConfItemExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeModifiedSgNBModConfItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeModifiedSgNBModConfItemSgNBPDCPpresentExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeModifiedSgNBModConfItemSgNBPDCPpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeModifiedSgNBModConfItemSgNBPDCPpresentExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeModifiedSgNBModConfItemSgNBPDCPpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeReleasedModAckItemSCGBearerExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeReleasedModAckItemSCGBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeReleasedModAckItemSCGBearerExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeReleasedModAckItemSCGBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeReleasedModAckItemSplitBearerExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeReleasedModAckItemSplitBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeReleasedModAckItemSplitBearerExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeReleasedModAckItemSplitBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeReleasedSgNBModAckItemSgNBPDCPnotpresentExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeReleasedSgNBModAckItemSgNBPDCPnotpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeReleasedSgNBModAckItemSgNBPDCPnotpresentExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeReleasedSgNBModAckItemSgNBPDCPnotpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeReleasedSgNBModAckItemSgNBPDCPpresentExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeReleasedSgNBModAckItemSgNBPDCPpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeReleasedSgNBModAckItemSgNBPDCPpresentExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeReleasedSgNBModAckItemSgNBPDCPpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsAdmittedToBeReleasedSgNBRelReqAckItemExtIEsValue(t *testing.T) {
	var absent *ERABsAdmittedToBeReleasedSgNBRelReqAckItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsAdmittedToBeReleasedSgNBRelReqAckItemExtIEsValue{}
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
	t.Logf("union ERABsAdmittedToBeReleasedSgNBRelReqAckItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsDataForwardingAddressItemExtIEsValue(t *testing.T) {
	var absent *ERABsDataForwardingAddressItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsDataForwardingAddressItemExtIEsValue{}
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
	t.Logf("union ERABsDataForwardingAddressItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsSubjectToCounterCheckItemExtIEsValue(t *testing.T) {
	var absent *ERABsSubjectToCounterCheckItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsSubjectToCounterCheckItemExtIEsValue{}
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
	t.Logf("union ERABsSubjectToCounterCheckItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsSubjectToDLDiscardingItemExtIEsValue(t *testing.T) {
	var absent *ERABsSubjectToDLDiscardingItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsSubjectToDLDiscardingItemExtIEsValue{}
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
	t.Logf("union ERABsSubjectToDLDiscardingItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsSubjectToEarlyStatusTransferItemExtIEsValue(t *testing.T) {
	var absent *ERABsSubjectToEarlyStatusTransferItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsSubjectToEarlyStatusTransferItemExtIEsValue{}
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
	t.Logf("union ERABsSubjectToEarlyStatusTransferItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsSubjectToSgNBCounterCheckItemExtIEsValue(t *testing.T) {
	var absent *ERABsSubjectToSgNBCounterCheckItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsSubjectToSgNBCounterCheckItemExtIEsValue{}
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
	t.Logf("union ERABsSubjectToSgNBCounterCheckItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeAddedSgNBAddReqAckItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeAddedSgNBAddReqAckItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeAddedSgNBAddReqAckItemExtIEsValue{}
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
	t.Logf("union ERABsToBeAddedSgNBAddReqAckItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeAddedSgNBAddReqItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeAddedSgNBAddReqItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeAddedSgNBAddReqItemExtIEsValue{}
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
	t.Logf("union ERABsToBeAddedSgNBAddReqItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeAddedSgNBModAckItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeAddedSgNBModAckItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeAddedSgNBModAckItemExtIEsValue{}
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
	t.Logf("union ERABsToBeAddedSgNBModAckItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeAddedSgNBModReqItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeAddedSgNBModReqItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeAddedSgNBModReqItemExtIEsValue{}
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
	t.Logf("union ERABsToBeAddedSgNBModReqItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeModifiedModReqItemSCGBearerExtIEsValue(t *testing.T) {
	var absent *ERABsToBeModifiedModReqItemSCGBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeModifiedModReqItemSCGBearerExtIEsValue{}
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
	t.Logf("union ERABsToBeModifiedModReqItemSCGBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeModifiedModReqItemSplitBearerExtIEsValue(t *testing.T) {
	var absent *ERABsToBeModifiedModReqItemSplitBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeModifiedModReqItemSplitBearerExtIEsValue{}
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
	t.Logf("union ERABsToBeModifiedModReqItemSplitBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeModifiedSgNBModReqItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeModifiedSgNBModReqItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeModifiedSgNBModReqItemExtIEsValue{}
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
	t.Logf("union ERABsToBeModifiedSgNBModReqItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeModifiedSgNBModReqdItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeModifiedSgNBModReqdItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeModifiedSgNBModReqdItemExtIEsValue{}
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
	t.Logf("union ERABsToBeModifiedSgNBModReqdItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedModReqItemSCGBearerExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedModReqItemSCGBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedModReqItemSCGBearerExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedModReqItemSCGBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedModReqItemSplitBearerExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedModReqItemSplitBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedModReqItemSplitBearerExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedModReqItemSplitBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedModReqdItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedModReqdItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedModReqdItemExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedModReqdItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedRelConfItemSCGBearerExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedRelConfItemSCGBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedRelConfItemSCGBearerExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedRelConfItemSCGBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedRelConfItemSplitBearerExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedRelConfItemSplitBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedRelConfItemSplitBearerExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedRelConfItemSplitBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedRelReqItemSCGBearerExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedRelReqItemSCGBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedRelReqItemSCGBearerExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedRelReqItemSCGBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedRelReqItemSplitBearerExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedRelReqItemSplitBearerExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedRelReqItemSplitBearerExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedRelReqItemSplitBearerExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBChaConfItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBChaConfItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBChaConfItemExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBChaConfItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBChaConfItemSgNBPDCPnotpresentExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBChaConfItemSgNBPDCPnotpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBChaConfItemSgNBPDCPnotpresentExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBChaConfItemSgNBPDCPnotpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBModAckItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBModAckItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBModAckItemExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBModAckItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBModReqItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBModReqItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBModReqItemExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBModReqItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBModReqItemSgNBPDCPnotpresentExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBModReqItemSgNBPDCPnotpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBModReqItemSgNBPDCPnotpresentExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBModReqItemSgNBPDCPnotpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBModReqItemSgNBPDCPpresentExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBModReqItemSgNBPDCPpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBModReqItemSgNBPDCPpresentExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBModReqItemSgNBPDCPpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBRelConfItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBRelConfItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBRelConfItemExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBRelConfItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBRelConfItemSgNBPDCPnotpresentExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBRelConfItemSgNBPDCPnotpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBRelConfItemSgNBPDCPnotpresentExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBRelConfItemSgNBPDCPnotpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBRelConfItemSgNBPDCPpresentExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBRelConfItemSgNBPDCPpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBRelConfItemSgNBPDCPpresentExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBRelConfItemSgNBPDCPpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBRelReqItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBRelReqItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBRelReqItemExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBRelReqItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBRelReqItemSgNBPDCPnotpresentExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBRelReqItemSgNBPDCPnotpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBRelReqItemSgNBPDCPnotpresentExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBRelReqItemSgNBPDCPnotpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBRelReqItemSgNBPDCPpresentExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBRelReqItemSgNBPDCPpresentExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBRelReqItemSgNBPDCPpresentExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBRelReqItemSgNBPDCPpresentExtIEsValue: 0 synthetic rows")
}
func TestSelectedERABsToBeReleasedSgNBRelReqdItemExtIEsValue(t *testing.T) {
	var absent *ERABsToBeReleasedSgNBRelReqdItemExtIEsValue
	selectedAssert(t, absent)
	v := ERABsToBeReleasedSgNBRelReqdItemExtIEsValue{}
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
	t.Logf("union ERABsToBeReleasedSgNBRelReqdItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedEnhancedRNTPExtIEsValue(t *testing.T) {
	var absent *EnhancedRNTPExtIEsValue
	selectedAssert(t, absent)
	v := EnhancedRNTPExtIEsValue{}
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
	t.Logf("union EnhancedRNTPExtIEsValue: 0 synthetic rows")
}
func TestSelectedEnhancedRNTPStartTimeExtIEsValue(t *testing.T) {
	var absent *EnhancedRNTPStartTimeExtIEsValue
	selectedAssert(t, absent)
	v := EnhancedRNTPStartTimeExtIEsValue{}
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
	t.Logf("union EnhancedRNTPStartTimeExtIEsValue: 0 synthetic rows")
}
func TestSelectedExpectedUEActivityBehaviourExtIEsValue(t *testing.T) {
	var absent *ExpectedUEActivityBehaviourExtIEsValue
	selectedAssert(t, absent)
	v := ExpectedUEActivityBehaviourExtIEsValue{}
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
	t.Logf("union ExpectedUEActivityBehaviourExtIEsValue: 0 synthetic rows")
}
func TestSelectedExpectedUEBehaviourExtIEsValue(t *testing.T) {
	var absent *ExpectedUEBehaviourExtIEsValue
	selectedAssert(t, absent)
	v := ExpectedUEBehaviourExtIEsValue{}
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
	t.Logf("union ExpectedUEBehaviourExtIEsValue: 0 synthetic rows")
}
func TestSelectedExtendedULInterferenceOverloadInfoExtIEsValue(t *testing.T) {
	var absent *ExtendedULInterferenceOverloadInfoExtIEsValue
	selectedAssert(t, absent)
	v := ExtendedULInterferenceOverloadInfoExtIEsValue{}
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
	t.Logf("union ExtendedULInterferenceOverloadInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedFastMCGRecoveryExtIEsValue(t *testing.T) {
	var absent *FastMCGRecoveryExtIEsValue
	selectedAssert(t, absent)
	v := FastMCGRecoveryExtIEsValue{}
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
	t.Logf("union FastMCGRecoveryExtIEsValue: 0 synthetic rows")
}
func TestSelectedFirstDLCountExtIEsValue(t *testing.T) {
	var absent *FirstDLCountExtIEsValue
	selectedAssert(t, absent)
	v := FirstDLCountExtIEsValue{}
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
	t.Logf("union FirstDLCountExtIEsValue: 0 synthetic rows")
}
func TestSelectedForbiddenLAsItemExtIEsValue(t *testing.T) {
	var absent *ForbiddenLAsItemExtIEsValue
	selectedAssert(t, absent)
	v := ForbiddenLAsItemExtIEsValue{}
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
	t.Logf("union ForbiddenLAsItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedForbiddenTAsItemExtIEsValue(t *testing.T) {
	var absent *ForbiddenTAsItemExtIEsValue
	selectedAssert(t, absent)
	v := ForbiddenTAsItemExtIEsValue{}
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
	t.Logf("union ForbiddenTAsItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedFreqBandNrItemExtIEsValue(t *testing.T) {
	var absent *FreqBandNrItemExtIEsValue
	selectedAssert(t, absent)
	v := FreqBandNrItemExtIEsValue{}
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
	t.Logf("union FreqBandNrItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedGTPTLAItemExtIEsValue(t *testing.T) {
	var absent *GTPTLAItemExtIEsValue
	selectedAssert(t, absent)
	v := GTPTLAItemExtIEsValue{}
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
	t.Logf("union GTPTLAItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedGUGroupIDExtIEsValue(t *testing.T) {
	var absent *GUGroupIDExtIEsValue
	selectedAssert(t, absent)
	v := GUGroupIDExtIEsValue{}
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
	t.Logf("union GUGroupIDExtIEsValue: 0 synthetic rows")
}
func TestSelectedGUMMEIExtIEsValue(t *testing.T) {
	var absent *GUMMEIExtIEsValue
	selectedAssert(t, absent)
	v := GUMMEIExtIEsValue{}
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
	t.Logf("union GUMMEIExtIEsValue: 0 synthetic rows")
}
func TestSelectedGlobalENBIDExtIEsValue(t *testing.T) {
	var absent *GlobalENBIDExtIEsValue
	selectedAssert(t, absent)
	v := GlobalENBIDExtIEsValue{}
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
	t.Logf("union GlobalENBIDExtIEsValue: 0 synthetic rows")
}
func TestSelectedGlobalGNBIDExtIEsValue(t *testing.T) {
	var absent *GlobalGNBIDExtIEsValue
	selectedAssert(t, absent)
	v := GlobalGNBIDExtIEsValue{}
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
	t.Logf("union GlobalGNBIDExtIEsValue: 0 synthetic rows")
}
func TestSelectedGlobalRANNODEIDExtIEValue(t *testing.T) {
	var absent *GlobalRANNODEIDExtIEValue
	selectedAssert(t, absent)
	v := GlobalRANNODEIDExtIEValue{}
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
	t.Logf("union GlobalRANNODEIDExtIEValue: 0 synthetic rows")
}
func TestSelectedHWLoadIndicatorExtIEsValue(t *testing.T) {
	var absent *HWLoadIndicatorExtIEsValue
	selectedAssert(t, absent)
	v := HWLoadIndicatorExtIEsValue{}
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
	t.Logf("union HWLoadIndicatorExtIEsValue: 0 synthetic rows")
}
func TestSelectedLimitedListExtIEsValue(t *testing.T) {
	var absent *LimitedListExtIEsValue
	selectedAssert(t, absent)
	v := LimitedListExtIEsValue{}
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
	t.Logf("union LimitedListExtIEsValue: 0 synthetic rows")
}
func TestSelectedLocationInformationSgNBExtIEsValue(t *testing.T) {
	var absent *LocationInformationSgNBExtIEsValue
	selectedAssert(t, absent)
	v := LocationInformationSgNBExtIEsValue{}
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
	t.Logf("union LocationInformationSgNBExtIEsValue: 0 synthetic rows")
}
func TestSelectedM1PeriodicReportingExtIEsValue(t *testing.T) {
	var absent *M1PeriodicReportingExtIEsValue
	selectedAssert(t, absent)
	v := M1PeriodicReportingExtIEsValue{}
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
	t.Logf("union M1PeriodicReportingExtIEsValue: 0 synthetic rows")
}
func TestSelectedM1ThresholdEventA2ExtIEsValue(t *testing.T) {
	var absent *M1ThresholdEventA2ExtIEsValue
	selectedAssert(t, absent)
	v := M1ThresholdEventA2ExtIEsValue{}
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
	t.Logf("union M1ThresholdEventA2ExtIEsValue: 0 synthetic rows")
}
func TestSelectedM3ConfigurationExtIEsValue(t *testing.T) {
	var absent *M3ConfigurationExtIEsValue
	selectedAssert(t, absent)
	v := M3ConfigurationExtIEsValue{}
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
	t.Logf("union M3ConfigurationExtIEsValue: 0 synthetic rows")
}
func TestSelectedMBSFNSubframeInfoExtIEsValue(t *testing.T) {
	var absent *MBSFNSubframeInfoExtIEsValue
	selectedAssert(t, absent)
	v := MBSFNSubframeInfoExtIEsValue{}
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
	t.Logf("union MBSFNSubframeInfoExtIEsValue: 0 synthetic rows")
}
func TestSelectedMIMOPRBusageInformationExtIEsValue(t *testing.T) {
	var absent *MIMOPRBusageInformationExtIEsValue
	selectedAssert(t, absent)
	v := MIMOPRBusageInformationExtIEsValue{}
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
	t.Logf("union MIMOPRBusageInformationExtIEsValue: 0 synthetic rows")
}
func TestSelectedMeasurementFailureCauseItemExtIEsValue(t *testing.T) {
	var absent *MeasurementFailureCauseItemExtIEsValue
	selectedAssert(t, absent)
	v := MeasurementFailureCauseItemExtIEsValue{}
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
	t.Logf("union MeasurementFailureCauseItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedMeasurementInitiationResultItemExtIEsValue(t *testing.T) {
	var absent *MeasurementInitiationResultItemExtIEsValue
	selectedAssert(t, absent)
	v := MeasurementInitiationResultItemExtIEsValue{}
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
	t.Logf("union MeasurementInitiationResultItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedMeasurementResultforNRCellsPossiblyAggregatedItemExtIEsValue(t *testing.T) {
	var absent *MeasurementResultforNRCellsPossiblyAggregatedItemExtIEsValue
	selectedAssert(t, absent)
	v := MeasurementResultforNRCellsPossiblyAggregatedItemExtIEsValue{}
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
	t.Logf("union MeasurementResultforNRCellsPossiblyAggregatedItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedMessageOversizeNotificationExtIEsValue(t *testing.T) {
	var absent *MessageOversizeNotificationExtIEsValue
	selectedAssert(t, absent)
	v := MessageOversizeNotificationExtIEsValue{}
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
	t.Logf("union MessageOversizeNotificationExtIEsValue: 0 synthetic rows")
}
func TestSelectedNPRACHConfigurationExtIEsValue(t *testing.T) {
	var absent *NPRACHConfigurationExtIEsValue
	selectedAssert(t, absent)
	v := NPRACHConfigurationExtIEsValue{}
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
	t.Logf("union NPRACHConfigurationExtIEsValue: 0 synthetic rows")
}
func TestSelectedNPRACHConfigurationFDDExtIEsValue(t *testing.T) {
	var absent *NPRACHConfigurationFDDExtIEsValue
	selectedAssert(t, absent)
	v := NPRACHConfigurationFDDExtIEsValue{}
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
	t.Logf("union NPRACHConfigurationFDDExtIEsValue: 0 synthetic rows")
}
func TestSelectedNPRACHConfigurationTDDExtIEsValue(t *testing.T) {
	var absent *NPRACHConfigurationTDDExtIEsValue
	selectedAssert(t, absent)
	v := NPRACHConfigurationTDDExtIEsValue{}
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
	t.Logf("union NPRACHConfigurationTDDExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRCGIExtIEsValue(t *testing.T) {
	var absent *NRCGIExtIEsValue
	selectedAssert(t, absent)
	v := NRCGIExtIEsValue{}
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
	t.Logf("union NRCGIExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRCapacityValueExtIEsValue(t *testing.T) {
	var absent *NRCapacityValueExtIEsValue
	selectedAssert(t, absent)
	v := NRCapacityValueExtIEsValue{}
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
	t.Logf("union NRCapacityValueExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRCarrierItemExtIEsValue(t *testing.T) {
	var absent *NRCarrierItemExtIEsValue
	selectedAssert(t, absent)
	v := NRCarrierItemExtIEsValue{}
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
	t.Logf("union NRCarrierItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRCompositeAvailableCapacityExtIEsValue(t *testing.T) {
	var absent *NRCompositeAvailableCapacityExtIEsValue
	selectedAssert(t, absent)
	v := NRCompositeAvailableCapacityExtIEsValue{}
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
	t.Logf("union NRCompositeAvailableCapacityExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRCompositeAvailableCapacityGroupExtIEsValue(t *testing.T) {
	var absent *NRCompositeAvailableCapacityGroupExtIEsValue
	selectedAssert(t, absent)
	v := NRCompositeAvailableCapacityGroupExtIEsValue{}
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
	t.Logf("union NRCompositeAvailableCapacityGroupExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRTxBWExtIEsValue(t *testing.T) {
	var absent *NRTxBWExtIEsValue
	selectedAssert(t, absent)
	v := NRTxBWExtIEsValue{}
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
	t.Logf("union NRTxBWExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRUESecurityCapabilitiesExtIEsValue(t *testing.T) {
	var absent *NRUESecurityCapabilitiesExtIEsValue
	selectedAssert(t, absent)
	v := NRUESecurityCapabilitiesExtIEsValue{}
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
	t.Logf("union NRUESecurityCapabilitiesExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRUESidelinkAggregateMaximumBitRateExtIEsValue(t *testing.T) {
	var absent *NRUESidelinkAggregateMaximumBitRateExtIEsValue
	selectedAssert(t, absent)
	v := NRUESidelinkAggregateMaximumBitRateExtIEsValue{}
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
	t.Logf("union NRUESidelinkAggregateMaximumBitRateExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRUeReportExtIEsValue(t *testing.T) {
	var absent *NRUeReportExtIEsValue
	selectedAssert(t, absent)
	v := NRUeReportExtIEsValue{}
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
	t.Logf("union NRUeReportExtIEsValue: 0 synthetic rows")
}
func TestSelectedNRV2XServicesAuthorizedExtIEsValue(t *testing.T) {
	var absent *NRV2XServicesAuthorizedExtIEsValue
	selectedAssert(t, absent)
	v := NRV2XServicesAuthorizedExtIEsValue{}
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
	t.Logf("union NRV2XServicesAuthorizedExtIEsValue: 0 synthetic rows")
}
func TestSelectedNonAnchorCarrierFrequencylistExtIEsValue(t *testing.T) {
	var absent *NonAnchorCarrierFrequencylistExtIEsValue
	selectedAssert(t, absent)
	v := NonAnchorCarrierFrequencylistExtIEsValue{}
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
	t.Logf("union NonAnchorCarrierFrequencylistExtIEsValue: 0 synthetic rows")
}
func TestSelectedPC5FlowBitRatesExtIEsValue(t *testing.T) {
	var absent *PC5FlowBitRatesExtIEsValue
	selectedAssert(t, absent)
	v := PC5FlowBitRatesExtIEsValue{}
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
	t.Logf("union PC5FlowBitRatesExtIEsValue: 0 synthetic rows")
}
