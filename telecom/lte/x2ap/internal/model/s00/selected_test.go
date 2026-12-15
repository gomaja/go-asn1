// Code generated from the locked X2AP source closure. DO NOT EDIT.

package s00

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
func TestSelectedABSInformationFDDExtIEsValue(t *testing.T) {
	var absent *ABSInformationFDDExtIEsValue
	selectedAssert(t, absent)
	v := ABSInformationFDDExtIEsValue{}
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
	t.Logf("union ABSInformationFDDExtIEsValue: 0 synthetic rows")
}
func TestSelectedABSInformationTDDExtIEsValue(t *testing.T) {
	var absent *ABSInformationTDDExtIEsValue
	selectedAssert(t, absent)
	v := ABSInformationTDDExtIEsValue{}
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
	t.Logf("union ABSInformationTDDExtIEsValue: 0 synthetic rows")
}
func TestSelectedABSStatusExtIEsValue(t *testing.T) {
	var absent *ABSStatusExtIEsValue
	selectedAssert(t, absent)
	v := ABSStatusExtIEsValue{}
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
	t.Logf("union ABSStatusExtIEsValue: 0 synthetic rows")
}
func TestSelectedASSecurityInformationExtIEsValue(t *testing.T) {
	var absent *ASSecurityInformationExtIEsValue
	selectedAssert(t, absent)
	v := ASSecurityInformationExtIEsValue{}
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
	t.Logf("union ASSecurityInformationExtIEsValue: 0 synthetic rows")
}
func TestSelectedActivatedCellListItemExtIEsValue(t *testing.T) {
	var absent *ActivatedCellListItemExtIEsValue
	selectedAssert(t, absent)
	v := ActivatedCellListItemExtIEsValue{}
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
	t.Logf("union ActivatedCellListItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedActivatedNRCellListItemExtIEsValue(t *testing.T) {
	var absent *ActivatedNRCellListItemExtIEsValue
	selectedAssert(t, absent)
	v := ActivatedNRCellListItemExtIEsValue{}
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
	t.Logf("union ActivatedNRCellListItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedAdditionalListofForwardingGTPTunnelEndpointItemExtIEsValue(t *testing.T) {
	var absent *AdditionalListofForwardingGTPTunnelEndpointItemExtIEsValue
	selectedAssert(t, absent)
	v := AdditionalListofForwardingGTPTunnelEndpointItemExtIEsValue{}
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
	t.Logf("union AdditionalListofForwardingGTPTunnelEndpointItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedAdditionalMeasurementTimingConfigurationItemExtIEsValue(t *testing.T) {
	var absent *AdditionalMeasurementTimingConfigurationItemExtIEsValue
	selectedAssert(t, absent)
	v := AdditionalMeasurementTimingConfigurationItemExtIEsValue{}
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
	t.Logf("union AdditionalMeasurementTimingConfigurationItemExtIEsValue: 0 synthetic rows")
}
func TestSelectedPrivateMessageIEsValue(t *testing.T) {
	var absent *PrivateMessageIEsValue
	selectedAssert(t, absent)
	v := PrivateMessageIEsValue{}
	selectedAssert(t, &v)
	opaqueBudget, err := aper.BuildBudget()
	if err != nil {
		t.Fatal(err)
	}
	opaque, err := aper.BuildOpaqueOpenType([]byte{0xaa}, opaqueBudget)
	if err != nil {
		t.Fatal(err)
	}
	v.valid = true
	v.opaque = opaque
	if _, ok := v.Opaque(); !ok {
		t.Fatal("opaque arm not selected")
	}
	selectedAssert(t, &v)
	t.Logf("union PrivateMessageIEsValue: 0 synthetic rows")
}
