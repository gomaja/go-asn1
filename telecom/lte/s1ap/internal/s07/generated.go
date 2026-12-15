// Code generated from the pinned S1AP source closure. DO NOT EDIT.

// Package s07 implements the github.com/gomaja/go-asn1/telecom/lte/s1ap root package.
package s07

import (
	fmt "fmt"
	s00 "github.com/gomaja/go-asn1/telecom/lte/s1ap/internal/s00"
	s02 "github.com/gomaja/go-asn1/telecom/lte/s1ap/internal/s02"
	s03 "github.com/gomaja/go-asn1/telecom/lte/s1ap/internal/s03"
	aper "github.com/gomaja/go-asn1/telecom/lte/s1ap/runtime/aper"
)

func BridgeCaptureS1APSensorMeasurementConfigurationExtIEsValue(v *SensorMeasurementConfigurationExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SensorMeasurementConfigurationExtIEsValue) captureSemantics(s aper.SemanticCapture) SensorMeasurementConfigurationExtIEsValue {
	BridgeCaptureS1APSensorMeasurementConfigurationExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APSensorMeasurementConfigurationExtIEsValue(v *SensorMeasurementConfigurationExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SensorMeasurementConfigurationExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APSensorMeasurementConfigurationExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APSensorNameConfigExtIEValue(v *SensorNameConfigExtIEValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SensorNameConfigExtIEValue) captureSemantics(s aper.SemanticCapture) SensorNameConfigExtIEValue {
	BridgeCaptureS1APSensorNameConfigExtIEValue(&v, &s)
	return v
}
func BridgeCompareS1APSensorNameConfigExtIEValue(v *SensorNameConfigExtIEValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SensorNameConfigExtIEValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APSensorNameConfigExtIEValue(&v, &s)
	return s
}
func BridgeCaptureS1APServedDCNsItemExtIEsValue(v *ServedDCNsItemExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v ServedDCNsItemExtIEsValue) captureSemantics(s aper.SemanticCapture) ServedDCNsItemExtIEsValue {
	BridgeCaptureS1APServedDCNsItemExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APServedDCNsItemExtIEsValue(v *ServedDCNsItemExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v ServedDCNsItemExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APServedDCNsItemExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APServedGUMMEIsItemExtIEsValue(v *ServedGUMMEIsItemExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	if !(v.isOpaque) {
		switch v.id {
		case s00.ProtocolIEID(170):
			{
				f := s.Begin()
				s.Bool(v.rowGUMMEIType == nil)
				if v.rowGUMMEIType != nil {
					s00.BridgeCaptureS1APGUMMEIType(v.rowGUMMEIType, s)
				}
				s.End(f, nil, false)
			}
		}
	}
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v ServedGUMMEIsItemExtIEsValue) captureSemantics(s aper.SemanticCapture) ServedGUMMEIsItemExtIEsValue {
	BridgeCaptureS1APServedGUMMEIsItemExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APServedGUMMEIsItemExtIEsValue(v *ServedGUMMEIsItemExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	if !(v.isOpaque) {
		switch v.id {
		case s00.ProtocolIEID(170):
			{
				f := s.Begin()
				s.Bool(v.rowGUMMEIType == nil)
				if v.rowGUMMEIType != nil {
					s02.BridgeCompareS1APGUMMEIType(v.rowGUMMEIType, s)
				}
				s.End(f, aper.Snapshot{}, false)
			}
		}
	}
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v ServedGUMMEIsItemExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APServedGUMMEIsItemExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APSourceNgRanNodeIDExtIEsValue(v *SourceNgRanNodeIDExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SourceNgRanNodeIDExtIEsValue) captureSemantics(s aper.SemanticCapture) SourceNgRanNodeIDExtIEsValue {
	BridgeCaptureS1APSourceNgRanNodeIDExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APSourceNgRanNodeIDExtIEsValue(v *SourceNgRanNodeIDExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SourceNgRanNodeIDExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APSourceNgRanNodeIDExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APSourceNodeIDExtensionIEIEValue(v *SourceNodeIDExtensionIEIEValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SourceNodeIDExtensionIEIEValue) captureSemantics(s aper.SemanticCapture) SourceNodeIDExtensionIEIEValue {
	BridgeCaptureS1APSourceNodeIDExtensionIEIEValue(&v, &s)
	return v
}
func BridgeCompareS1APSourceNodeIDExtensionIEIEValue(v *SourceNodeIDExtensionIEIEValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SourceNodeIDExtensionIEIEValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APSourceNodeIDExtensionIEIEValue(&v, &s)
	return s
}
func BridgeCaptureS1APSourceeNBIDExtIEsValue(v *SourceeNBIDExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SourceeNBIDExtIEsValue) captureSemantics(s aper.SemanticCapture) SourceeNBIDExtIEsValue {
	BridgeCaptureS1APSourceeNBIDExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APSourceeNBIDExtIEsValue(v *SourceeNBIDExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SourceeNBIDExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APSourceeNBIDExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APSubscriptionBasedUEDifferentiationInfoExtIEsValue(v *SubscriptionBasedUEDifferentiationInfoExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SubscriptionBasedUEDifferentiationInfoExtIEsValue) captureSemantics(s aper.SemanticCapture) SubscriptionBasedUEDifferentiationInfoExtIEsValue {
	BridgeCaptureS1APSubscriptionBasedUEDifferentiationInfoExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APSubscriptionBasedUEDifferentiationInfoExtIEsValue(v *SubscriptionBasedUEDifferentiationInfoExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SubscriptionBasedUEDifferentiationInfoExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APSubscriptionBasedUEDifferentiationInfoExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APSynchronisationInformationExtIEsValue(v *SynchronisationInformationExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SynchronisationInformationExtIEsValue) captureSemantics(s aper.SemanticCapture) SynchronisationInformationExtIEsValue {
	BridgeCaptureS1APSynchronisationInformationExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APSynchronisationInformationExtIEsValue(v *SynchronisationInformationExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v SynchronisationInformationExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APSynchronisationInformationExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTABasedMDTExtIEsValue(v *TABasedMDTExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TABasedMDTExtIEsValue) captureSemantics(s aper.SemanticCapture) TABasedMDTExtIEsValue {
	BridgeCaptureS1APTABasedMDTExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTABasedMDTExtIEsValue(v *TABasedMDTExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TABasedMDTExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTABasedMDTExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTABasedQMCExtIEsValue(v *TABasedQMCExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TABasedQMCExtIEsValue) captureSemantics(s aper.SemanticCapture) TABasedQMCExtIEsValue {
	BridgeCaptureS1APTABasedQMCExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTABasedQMCExtIEsValue(v *TABasedQMCExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TABasedQMCExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTABasedQMCExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTAIBasedMDTExtIEsValue(v *TAIBasedMDTExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIBasedMDTExtIEsValue) captureSemantics(s aper.SemanticCapture) TAIBasedMDTExtIEsValue {
	BridgeCaptureS1APTAIBasedMDTExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTAIBasedMDTExtIEsValue(v *TAIBasedMDTExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIBasedMDTExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTAIBasedMDTExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTAIBasedQMCExtIEsValue(v *TAIBasedQMCExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIBasedQMCExtIEsValue) captureSemantics(s aper.SemanticCapture) TAIBasedQMCExtIEsValue {
	BridgeCaptureS1APTAIBasedQMCExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTAIBasedQMCExtIEsValue(v *TAIBasedQMCExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIBasedQMCExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTAIBasedQMCExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTAIBroadcastItemExtIEsValue(v *TAIBroadcastItemExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIBroadcastItemExtIEsValue) captureSemantics(s aper.SemanticCapture) TAIBroadcastItemExtIEsValue {
	BridgeCaptureS1APTAIBroadcastItemExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTAIBroadcastItemExtIEsValue(v *TAIBroadcastItemExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIBroadcastItemExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTAIBroadcastItemExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTAICancelledItemExtIEsValue(v *TAICancelledItemExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAICancelledItemExtIEsValue) captureSemantics(s aper.SemanticCapture) TAICancelledItemExtIEsValue {
	BridgeCaptureS1APTAICancelledItemExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTAICancelledItemExtIEsValue(v *TAICancelledItemExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAICancelledItemExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTAICancelledItemExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTAIExtIEsValue(v *TAIExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIExtIEsValue) captureSemantics(s aper.SemanticCapture) TAIExtIEsValue {
	BridgeCaptureS1APTAIExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTAIExtIEsValue(v *TAIExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTAIExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTAIItemExtIEsValue(v *TAIItemExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIItemExtIEsValue) captureSemantics(s aper.SemanticCapture) TAIItemExtIEsValue {
	BridgeCaptureS1APTAIItemExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTAIItemExtIEsValue(v *TAIItemExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TAIItemExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTAIItemExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTargetNgRanNodeIDExtIEsValue(v *TargetNgRanNodeIDExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TargetNgRanNodeIDExtIEsValue) captureSemantics(s aper.SemanticCapture) TargetNgRanNodeIDExtIEsValue {
	BridgeCaptureS1APTargetNgRanNodeIDExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTargetNgRanNodeIDExtIEsValue(v *TargetNgRanNodeIDExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TargetNgRanNodeIDExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTargetNgRanNodeIDExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTargetRNCIDExtIEsValue(v *TargetRNCIDExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TargetRNCIDExtIEsValue) captureSemantics(s aper.SemanticCapture) TargetRNCIDExtIEsValue {
	BridgeCaptureS1APTargetRNCIDExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTargetRNCIDExtIEsValue(v *TargetRNCIDExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TargetRNCIDExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTargetRNCIDExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTargeteNBIDExtIEsValue(v *TargeteNBIDExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TargeteNBIDExtIEsValue) captureSemantics(s aper.SemanticCapture) TargeteNBIDExtIEsValue {
	BridgeCaptureS1APTargeteNBIDExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTargeteNBIDExtIEsValue(v *TargeteNBIDExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TargeteNBIDExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTargeteNBIDExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTimeBasedHandoverInformationExtIEsValue(v *TimeBasedHandoverInformationExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TimeBasedHandoverInformationExtIEsValue) captureSemantics(s aper.SemanticCapture) TimeBasedHandoverInformationExtIEsValue {
	BridgeCaptureS1APTimeBasedHandoverInformationExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTimeBasedHandoverInformationExtIEsValue(v *TimeBasedHandoverInformationExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TimeBasedHandoverInformationExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTimeBasedHandoverInformationExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTimeSynchronisationInfoExtIEsValue(v *TimeSynchronisationInfoExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	if !(v.isOpaque) {
		switch v.id {
		case s00.ProtocolIEID(207):
			{
				f := s.Begin()
				s.Bool(v.rowMutingAvailabilityIndication == nil)
				if v.rowMutingAvailabilityIndication != nil {
					s00.BridgeCaptureS1APMutingAvailabilityIndication(v.rowMutingAvailabilityIndication, s)
				}
				s.End(f, nil, false)
			}
		}
	}
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TimeSynchronisationInfoExtIEsValue) captureSemantics(s aper.SemanticCapture) TimeSynchronisationInfoExtIEsValue {
	BridgeCaptureS1APTimeSynchronisationInfoExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTimeSynchronisationInfoExtIEsValue(v *TimeSynchronisationInfoExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	if !(v.isOpaque) {
		switch v.id {
		case s00.ProtocolIEID(207):
			{
				f := s.Begin()
				s.Bool(v.rowMutingAvailabilityIndication == nil)
				if v.rowMutingAvailabilityIndication != nil {
					s02.BridgeCompareS1APMutingAvailabilityIndication(v.rowMutingAvailabilityIndication, s)
				}
				s.End(f, aper.Snapshot{}, false)
			}
		}
	}
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TimeSynchronisationInfoExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTimeSynchronisationInfoExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APTunnelInformationExtIEsValue(v *TunnelInformationExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TunnelInformationExtIEsValue) captureSemantics(s aper.SemanticCapture) TunnelInformationExtIEsValue {
	BridgeCaptureS1APTunnelInformationExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APTunnelInformationExtIEsValue(v *TunnelInformationExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v TunnelInformationExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APTunnelInformationExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APUEAggregateMaximumBitratesExtIEsValue(v *UEAggregateMaximumBitratesExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	if !(v.isOpaque) {
		switch v.id {
		case s00.ProtocolIEID(259):
			{
				f := s.Begin()
				s.Bool(v.rowExtendedUEaggregateMaximumBitRateDL == nil)
				if v.rowExtendedUEaggregateMaximumBitRateDL != nil {
					s00.BridgeCaptureS1APExtendedBitRate(v.rowExtendedUEaggregateMaximumBitRateDL, s)
				}
				s.End(f, nil, false)
			}
		case s00.ProtocolIEID(260):
			{
				f := s.Begin()
				s.Bool(v.rowExtendedUEaggregateMaximumBitRateUL == nil)
				if v.rowExtendedUEaggregateMaximumBitRateUL != nil {
					s00.BridgeCaptureS1APExtendedBitRate(v.rowExtendedUEaggregateMaximumBitRateUL, s)
				}
				s.End(f, nil, false)
			}
		}
	}
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UEAggregateMaximumBitratesExtIEsValue) captureSemantics(s aper.SemanticCapture) UEAggregateMaximumBitratesExtIEsValue {
	BridgeCaptureS1APUEAggregateMaximumBitratesExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APUEAggregateMaximumBitratesExtIEsValue(v *UEAggregateMaximumBitratesExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	if !(v.isOpaque) {
		switch v.id {
		case s00.ProtocolIEID(259):
			{
				f := s.Begin()
				s.Bool(v.rowExtendedUEaggregateMaximumBitRateDL == nil)
				if v.rowExtendedUEaggregateMaximumBitRateDL != nil {
					s02.BridgeCompareS1APExtendedBitRate(v.rowExtendedUEaggregateMaximumBitRateDL, s)
				}
				s.End(f, aper.Snapshot{}, false)
			}
		case s00.ProtocolIEID(260):
			{
				f := s.Begin()
				s.Bool(v.rowExtendedUEaggregateMaximumBitRateUL == nil)
				if v.rowExtendedUEaggregateMaximumBitRateUL != nil {
					s02.BridgeCompareS1APExtendedBitRate(v.rowExtendedUEaggregateMaximumBitRateUL, s)
				}
				s.End(f, aper.Snapshot{}, false)
			}
		}
	}
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UEAggregateMaximumBitratesExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APUEAggregateMaximumBitratesExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APUEAssociatedLogicalS1ConnectionItemExtIEsValue(v *UEAssociatedLogicalS1ConnectionItemExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UEAssociatedLogicalS1ConnectionItemExtIEsValue) captureSemantics(s aper.SemanticCapture) UEAssociatedLogicalS1ConnectionItemExtIEsValue {
	BridgeCaptureS1APUEAssociatedLogicalS1ConnectionItemExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APUEAssociatedLogicalS1ConnectionItemExtIEsValue(v *UEAssociatedLogicalS1ConnectionItemExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UEAssociatedLogicalS1ConnectionItemExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APUEAssociatedLogicalS1ConnectionItemExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APUES1APIDPairExtIEsValue(v *UES1APIDPairExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UES1APIDPairExtIEsValue) captureSemantics(s aper.SemanticCapture) UES1APIDPairExtIEsValue {
	BridgeCaptureS1APUES1APIDPairExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APUES1APIDPairExtIEsValue(v *UES1APIDPairExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UES1APIDPairExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APUES1APIDPairExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APUESecurityCapabilitiesExtIEsValue(v *UESecurityCapabilitiesExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UESecurityCapabilitiesExtIEsValue) captureSemantics(s aper.SemanticCapture) UESecurityCapabilitiesExtIEsValue {
	BridgeCaptureS1APUESecurityCapabilitiesExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APUESecurityCapabilitiesExtIEsValue(v *UESecurityCapabilitiesExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UESecurityCapabilitiesExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APUESecurityCapabilitiesExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APUESidelinkAggregateMaximumBitratesExtIEsValue(v *UESidelinkAggregateMaximumBitratesExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UESidelinkAggregateMaximumBitratesExtIEsValue) captureSemantics(s aper.SemanticCapture) UESidelinkAggregateMaximumBitratesExtIEsValue {
	BridgeCaptureS1APUESidelinkAggregateMaximumBitratesExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APUESidelinkAggregateMaximumBitratesExtIEsValue(v *UESidelinkAggregateMaximumBitratesExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v UESidelinkAggregateMaximumBitratesExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APUESidelinkAggregateMaximumBitratesExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APULCPSecurityInformationExtIEsValue(v *ULCPSecurityInformationExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v ULCPSecurityInformationExtIEsValue) captureSemantics(s aper.SemanticCapture) ULCPSecurityInformationExtIEsValue {
	BridgeCaptureS1APULCPSecurityInformationExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APULCPSecurityInformationExtIEsValue(v *ULCPSecurityInformationExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v ULCPSecurityInformationExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APULCPSecurityInformationExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APV2XServicesAuthorizedExtIEsValue(v *V2XServicesAuthorizedExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v V2XServicesAuthorizedExtIEsValue) captureSemantics(s aper.SemanticCapture) V2XServicesAuthorizedExtIEsValue {
	BridgeCaptureS1APV2XServicesAuthorizedExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APV2XServicesAuthorizedExtIEsValue(v *V2XServicesAuthorizedExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v V2XServicesAuthorizedExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APV2XServicesAuthorizedExtIEsValue(&v, &s)
	return s
}
func BridgeCaptureS1APWLANMeasurementConfigurationExtIEsValue(v *WLANMeasurementConfigurationExtIEsValue, s *aper.SemanticCapture) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s00.BridgeCaptureS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, &v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v WLANMeasurementConfigurationExtIEsValue) captureSemantics(s aper.SemanticCapture) WLANMeasurementConfigurationExtIEsValue {
	BridgeCaptureS1APWLANMeasurementConfigurationExtIEsValue(&v, &s)
	return v
}
func BridgeCompareS1APWLANMeasurementConfigurationExtIEsValue(v *WLANMeasurementConfigurationExtIEsValue, s *aper.SemanticComparison) {
	if s.Err() != nil {
		return
	}
	f := s.Begin()
	s03.BridgeCompareS1APProtocolIEID(&v.id, s)
	if v.isOpaque {
		s.Opaque(v.opaque)
	}
	s.Bool(v.isOpaque)
	s.End(f, v.replay, false)
	s.CheckReceived(v.replay, v.received)
}
func (v WLANMeasurementConfigurationExtIEsValue) compareSemantics(s aper.SemanticComparison) aper.SemanticComparison {
	BridgeCompareS1APWLANMeasurementConfigurationExtIEsValue(&v, &s)
	return s
}

type SensorMeasurementConfigurationExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v SensorMeasurementConfigurationExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of SensorMeasurementConfigurationExtIEsValue and reports whether the opaque alternative is selected.
func (v *SensorMeasurementConfigurationExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (SensorMeasurementConfigurationExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "SensorMeasurementConfiguration-ExtIEs"}}
}
func (SensorMeasurementConfigurationExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v SensorMeasurementConfigurationExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (SensorMeasurementConfigurationExtIEsValue, error) {
	out := SensorMeasurementConfigurationExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v SensorMeasurementConfigurationExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v SensorMeasurementConfigurationExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "SensorMeasurementConfigurationExtIEsValue:", v.id)
	}
}

type SensorNameConfigExtIEValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v SensorNameConfigExtIEValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of SensorNameConfigExtIEValue and reports whether the opaque alternative is selected.
func (v *SensorNameConfigExtIEValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (SensorNameConfigExtIEValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "SensorNameConfig-ExtIEs"}}
}
func (SensorNameConfigExtIEValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v SensorNameConfigExtIEValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (SensorNameConfigExtIEValue, error) {
	out := SensorNameConfigExtIEValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v SensorNameConfigExtIEValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v SensorNameConfigExtIEValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "SensorNameConfigExtIEValue:", v.id)
	}
}

type ServedDCNsItemExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v ServedDCNsItemExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of ServedDCNsItemExtIEsValue and reports whether the opaque alternative is selected.
func (v *ServedDCNsItemExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (ServedDCNsItemExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "ServedDCNsItem-ExtIEs"}}
}
func (ServedDCNsItemExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v ServedDCNsItemExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (ServedDCNsItemExtIEsValue, error) {
	out := ServedDCNsItemExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v ServedDCNsItemExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v ServedDCNsItemExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "ServedDCNsItemExtIEsValue:", v.id)
	}
}

type ServedGUMMEIsItemExtIEsValue struct {
	id            s00.ProtocolIEID
	received      aper.WireSpan
	replay        aper.Snapshot
	opaque        aper.OpaqueOpenType
	isOpaque      bool
	rowGUMMEIType *s00.GUMMEIType
}

func (v ServedGUMMEIsItemExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	case s00.ProtocolIEID(170):
		return v.rowGUMMEIType != nil
	}
	return false
}

// Opaque returns the retained opaque open value of ServedGUMMEIsItemExtIEsValue and reports whether the opaque alternative is selected.
func (v *ServedGUMMEIsItemExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (ServedGUMMEIsItemExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "ServedGUMMEIsItem-ExtIEs"}}
}
func (ServedGUMMEIsItemExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	case s00.ProtocolIEID(170):
		return aper.UnknownSelector
	default:
		return s03.BridgeNonMemberReason(id)
	}
}

// AsGUMMEIType returns the selected GUMMEIType value of ServedGUMMEIsItemExtIEsValue and reports whether that alternative is active.
func (v *ServedGUMMEIsItemExtIEsValue) AsGUMMEIType() (*s00.GUMMEIType, bool) {
	if v == nil || v.id != s00.ProtocolIEID(170) || v.rowGUMMEIType == nil {
		return nil, false
	}
	return v.rowGUMMEIType, true
}
func (v ServedGUMMEIsItemExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (ServedGUMMEIsItemExtIEsValue, error) {
	out := ServedGUMMEIsItemExtIEsValue{id: id}
	switch id {
	case s00.ProtocolIEID(170):
		scope := raw.ChildDecodeBuffer()
		if err := scope.EnterOpenType(); err != nil {
			return out, err
		}
		defer scope.LeaveOpenType()
		bb := scope
		decoded, err := aper.DecodeEnumeratedAligned(bb, 2, true, aper.EnumerationSource{KnownExtensions: 1, Path: "GUMMEIType"})
		value := s00.GUMMEIType(decoded)
		if err != nil {
			return out, fmt.Errorf("%s %w", "GUMMEIType:", err)
		}
		if _, err := aper.CompleteOpenTypeValue(bb, value); err != nil {
			return out, err
		}
		out.rowGUMMEIType = &value
		raw.RetainContents(&out.received)
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v ServedGUMMEIsItemExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v ServedGUMMEIsItemExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if budget == nil {
		var err error
		budget, err = aper.EncodeBudget()
		if err != nil {
			return nil, err
		}
	}
	plan := aper.NewBudgetBuffer(budget).ReplayPlan()
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	case s00.ProtocolIEID(170):
		if v.rowGUMMEIType == nil {
			return nil, fmt.Errorf("%s missing value", "ServedGUMMEIsItem-ExtIEs.id-GUMMEIType:")
		}
		if !fresh && plan != nil && plan.Unchanged(v.replay) {
			return aper.CopyReplay(v.received, budget)
		}
		encodeBB := aper.NewBudgetBuffer(budget)
		if err := aper.EncodeEnumeratedAligned(encodeBB, int64(*v.rowGUMMEIType), 2, true); err != nil {
			return nil, err
		}
		candidate := encodeBB.CompleteBytes()
		return candidate, nil
	default:
		return nil, fmt.Errorf("%s id %d has no value", "ServedGUMMEIsItemExtIEsValue:", v.id)
	}
}

type SourceNgRanNodeIDExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v SourceNgRanNodeIDExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of SourceNgRanNodeIDExtIEsValue and reports whether the opaque alternative is selected.
func (v *SourceNgRanNodeIDExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (SourceNgRanNodeIDExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "SourceNgRanNode-ID-ExtIEs"}}
}
func (SourceNgRanNodeIDExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v SourceNgRanNodeIDExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (SourceNgRanNodeIDExtIEsValue, error) {
	out := SourceNgRanNodeIDExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v SourceNgRanNodeIDExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v SourceNgRanNodeIDExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "SourceNgRanNodeIDExtIEsValue:", v.id)
	}
}

type SourceNodeIDExtensionIEIEValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v SourceNodeIDExtensionIEIEValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of SourceNodeIDExtensionIEIEValue and reports whether the opaque alternative is selected.
func (v *SourceNodeIDExtensionIEIEValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (SourceNodeIDExtensionIEIEValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "SourceNodeID-ExtensionIE"}}
}
func (SourceNodeIDExtensionIEIEValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v SourceNodeIDExtensionIEIEValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (SourceNodeIDExtensionIEIEValue, error) {
	out := SourceNodeIDExtensionIEIEValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v SourceNodeIDExtensionIEIEValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v SourceNodeIDExtensionIEIEValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "SourceNodeIDExtensionIEIEValue:", v.id)
	}
}

type SourceeNBIDExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v SourceeNBIDExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of SourceeNBIDExtIEsValue and reports whether the opaque alternative is selected.
func (v *SourceeNBIDExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (SourceeNBIDExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "SourceeNB-ID-ExtIEs"}}
}
func (SourceeNBIDExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v SourceeNBIDExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (SourceeNBIDExtIEsValue, error) {
	out := SourceeNBIDExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v SourceeNBIDExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v SourceeNBIDExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "SourceeNBIDExtIEsValue:", v.id)
	}
}

type SubscriptionBasedUEDifferentiationInfoExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v SubscriptionBasedUEDifferentiationInfoExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of SubscriptionBasedUEDifferentiationInfoExtIEsValue and reports whether the opaque alternative is selected.
func (v *SubscriptionBasedUEDifferentiationInfoExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (SubscriptionBasedUEDifferentiationInfoExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "Subscription-Based-UE-DifferentiationInfo-ExtIEs"}}
}
func (SubscriptionBasedUEDifferentiationInfoExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v SubscriptionBasedUEDifferentiationInfoExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (SubscriptionBasedUEDifferentiationInfoExtIEsValue, error) {
	out := SubscriptionBasedUEDifferentiationInfoExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v SubscriptionBasedUEDifferentiationInfoExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v SubscriptionBasedUEDifferentiationInfoExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "SubscriptionBasedUEDifferentiationInfoExtIEsValue:", v.id)
	}
}

type SynchronisationInformationExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v SynchronisationInformationExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of SynchronisationInformationExtIEsValue and reports whether the opaque alternative is selected.
func (v *SynchronisationInformationExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (SynchronisationInformationExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "SynchronisationInformation-ExtIEs"}}
}
func (SynchronisationInformationExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v SynchronisationInformationExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (SynchronisationInformationExtIEsValue, error) {
	out := SynchronisationInformationExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v SynchronisationInformationExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v SynchronisationInformationExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "SynchronisationInformationExtIEsValue:", v.id)
	}
}

type TABasedMDTExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TABasedMDTExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TABasedMDTExtIEsValue and reports whether the opaque alternative is selected.
func (v *TABasedMDTExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TABasedMDTExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TABasedMDT-ExtIEs"}}
}
func (TABasedMDTExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TABasedMDTExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TABasedMDTExtIEsValue, error) {
	out := TABasedMDTExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TABasedMDTExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TABasedMDTExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TABasedMDTExtIEsValue:", v.id)
	}
}

type TABasedQMCExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TABasedQMCExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TABasedQMCExtIEsValue and reports whether the opaque alternative is selected.
func (v *TABasedQMCExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TABasedQMCExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TABasedQMC-ExtIEs"}}
}
func (TABasedQMCExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TABasedQMCExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TABasedQMCExtIEsValue, error) {
	out := TABasedQMCExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TABasedQMCExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TABasedQMCExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TABasedQMCExtIEsValue:", v.id)
	}
}

type TAIBroadcastItemExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TAIBroadcastItemExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TAIBroadcastItemExtIEsValue and reports whether the opaque alternative is selected.
func (v *TAIBroadcastItemExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TAIBroadcastItemExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TAI-Broadcast-Item-ExtIEs"}}
}
func (TAIBroadcastItemExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TAIBroadcastItemExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TAIBroadcastItemExtIEsValue, error) {
	out := TAIBroadcastItemExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TAIBroadcastItemExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TAIBroadcastItemExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TAIBroadcastItemExtIEsValue:", v.id)
	}
}

type TAICancelledItemExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TAICancelledItemExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TAICancelledItemExtIEsValue and reports whether the opaque alternative is selected.
func (v *TAICancelledItemExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TAICancelledItemExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TAI-Cancelled-Item-ExtIEs"}}
}
func (TAICancelledItemExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TAICancelledItemExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TAICancelledItemExtIEsValue, error) {
	out := TAICancelledItemExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TAICancelledItemExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TAICancelledItemExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TAICancelledItemExtIEsValue:", v.id)
	}
}

type TAIExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TAIExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TAIExtIEsValue and reports whether the opaque alternative is selected.
func (v *TAIExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TAIExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TAI-ExtIEs"}}
}
func (TAIExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TAIExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TAIExtIEsValue, error) {
	out := TAIExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TAIExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TAIExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TAIExtIEsValue:", v.id)
	}
}

type TAIBasedMDTExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TAIBasedMDTExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TAIBasedMDTExtIEsValue and reports whether the opaque alternative is selected.
func (v *TAIBasedMDTExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TAIBasedMDTExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TAIBasedMDT-ExtIEs"}}
}
func (TAIBasedMDTExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TAIBasedMDTExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TAIBasedMDTExtIEsValue, error) {
	out := TAIBasedMDTExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TAIBasedMDTExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TAIBasedMDTExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TAIBasedMDTExtIEsValue:", v.id)
	}
}

type TAIBasedQMCExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TAIBasedQMCExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TAIBasedQMCExtIEsValue and reports whether the opaque alternative is selected.
func (v *TAIBasedQMCExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TAIBasedQMCExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TAIBasedQMC-ExtIEs"}}
}
func (TAIBasedQMCExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TAIBasedQMCExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TAIBasedQMCExtIEsValue, error) {
	out := TAIBasedQMCExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TAIBasedQMCExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TAIBasedQMCExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TAIBasedQMCExtIEsValue:", v.id)
	}
}

type TargetNgRanNodeIDExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TargetNgRanNodeIDExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TargetNgRanNodeIDExtIEsValue and reports whether the opaque alternative is selected.
func (v *TargetNgRanNodeIDExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TargetNgRanNodeIDExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TargetNgRanNode-ID-ExtIEs"}}
}
func (TargetNgRanNodeIDExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TargetNgRanNodeIDExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TargetNgRanNodeIDExtIEsValue, error) {
	out := TargetNgRanNodeIDExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TargetNgRanNodeIDExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TargetNgRanNodeIDExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TargetNgRanNodeIDExtIEsValue:", v.id)
	}
}

type TargetRNCIDExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TargetRNCIDExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TargetRNCIDExtIEsValue and reports whether the opaque alternative is selected.
func (v *TargetRNCIDExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TargetRNCIDExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TargetRNC-ID-ExtIEs"}}
}
func (TargetRNCIDExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TargetRNCIDExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TargetRNCIDExtIEsValue, error) {
	out := TargetRNCIDExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TargetRNCIDExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TargetRNCIDExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TargetRNCIDExtIEsValue:", v.id)
	}
}

type TargeteNBIDExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TargeteNBIDExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TargeteNBIDExtIEsValue and reports whether the opaque alternative is selected.
func (v *TargeteNBIDExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TargeteNBIDExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TargeteNB-ID-ExtIEs"}}
}
func (TargeteNBIDExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TargeteNBIDExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TargeteNBIDExtIEsValue, error) {
	out := TargeteNBIDExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TargeteNBIDExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TargeteNBIDExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TargeteNBIDExtIEsValue:", v.id)
	}
}

type TimeBasedHandoverInformationExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TimeBasedHandoverInformationExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TimeBasedHandoverInformationExtIEsValue and reports whether the opaque alternative is selected.
func (v *TimeBasedHandoverInformationExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TimeBasedHandoverInformationExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TimeBasedHandoverInformation-ExtIEs"}}
}
func (TimeBasedHandoverInformationExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TimeBasedHandoverInformationExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TimeBasedHandoverInformationExtIEsValue, error) {
	out := TimeBasedHandoverInformationExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TimeBasedHandoverInformationExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v TimeBasedHandoverInformationExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TimeBasedHandoverInformationExtIEsValue:", v.id)
	}
}

type TimeSynchronisationInfoExtIEsValue struct {
	id                              s00.ProtocolIEID
	received                        aper.WireSpan
	replay                          aper.Snapshot
	opaque                          aper.OpaqueOpenType
	isOpaque                        bool
	rowMutingAvailabilityIndication *s00.MutingAvailabilityIndication
}

func (v TimeSynchronisationInfoExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	case s00.ProtocolIEID(207):
		return v.rowMutingAvailabilityIndication != nil
	}
	return false
}

// Opaque returns the retained opaque open value of TimeSynchronisationInfoExtIEsValue and reports whether the opaque alternative is selected.
func (v *TimeSynchronisationInfoExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TimeSynchronisationInfoExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "TimeSynchronisationInfo-ExtIEs"}}
}
func (TimeSynchronisationInfoExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	case s00.ProtocolIEID(207):
		return aper.UnknownSelector
	default:
		return s03.BridgeNonMemberReason(id)
	}
}

// AsMutingAvailabilityIndication returns the selected MutingAvailabilityIndication value of TimeSynchronisationInfoExtIEsValue and reports whether that alternative is active.
func (v *TimeSynchronisationInfoExtIEsValue) AsMutingAvailabilityIndication() (*s00.MutingAvailabilityIndication, bool) {
	if v == nil || v.id != s00.ProtocolIEID(207) || v.rowMutingAvailabilityIndication == nil {
		return nil, false
	}
	return v.rowMutingAvailabilityIndication, true
}
func (v TimeSynchronisationInfoExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TimeSynchronisationInfoExtIEsValue, error) {
	out := TimeSynchronisationInfoExtIEsValue{id: id}
	switch id {
	case s00.ProtocolIEID(207):
		scope := raw.ChildDecodeBuffer()
		if err := scope.EnterOpenType(); err != nil {
			return out, err
		}
		defer scope.LeaveOpenType()
		bb := scope
		decoded, err := aper.DecodeEnumeratedAligned(bb, 2, true, aper.EnumerationSource{KnownExtensions: 0, Path: "MutingAvailabilityIndication"})
		value := s00.MutingAvailabilityIndication(decoded)
		if err != nil {
			return out, fmt.Errorf("%s %w", "MutingAvailabilityIndication:", err)
		}
		if _, err := aper.CompleteOpenTypeValue(bb, value); err != nil {
			return out, err
		}
		out.rowMutingAvailabilityIndication = &value
		raw.RetainContents(&out.received)
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TimeSynchronisationInfoExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v TimeSynchronisationInfoExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if budget == nil {
		var err error
		budget, err = aper.EncodeBudget()
		if err != nil {
			return nil, err
		}
	}
	plan := aper.NewBudgetBuffer(budget).ReplayPlan()
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	case s00.ProtocolIEID(207):
		if v.rowMutingAvailabilityIndication == nil {
			return nil, fmt.Errorf("%s missing value", "TimeSynchronisationInfo-ExtIEs.id-Muting-Availability-Indication:")
		}
		if !fresh && plan != nil && plan.Unchanged(v.replay) {
			return aper.CopyReplay(v.received, budget)
		}
		encodeBB := aper.NewBudgetBuffer(budget)
		if err := aper.EncodeEnumeratedAligned(encodeBB, int64(*v.rowMutingAvailabilityIndication), 2, true); err != nil {
			return nil, err
		}
		candidate := encodeBB.CompleteBytes()
		return candidate, nil
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TimeSynchronisationInfoExtIEsValue:", v.id)
	}
}

type TunnelInformationExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TunnelInformationExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TunnelInformationExtIEsValue and reports whether the opaque alternative is selected.
func (v *TunnelInformationExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TunnelInformationExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "Tunnel-Information-ExtIEs"}}
}
func (TunnelInformationExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TunnelInformationExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TunnelInformationExtIEsValue, error) {
	out := TunnelInformationExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TunnelInformationExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TunnelInformationExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TunnelInformationExtIEsValue:", v.id)
	}
}

type UES1APIDPairExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v UES1APIDPairExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of UES1APIDPairExtIEsValue and reports whether the opaque alternative is selected.
func (v *UES1APIDPairExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (UES1APIDPairExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "UE-S1AP-ID-pair-ExtIEs"}}
}
func (UES1APIDPairExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v UES1APIDPairExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (UES1APIDPairExtIEsValue, error) {
	out := UES1APIDPairExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v UES1APIDPairExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v UES1APIDPairExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "UES1APIDPairExtIEsValue:", v.id)
	}
}

type UESidelinkAggregateMaximumBitratesExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v UESidelinkAggregateMaximumBitratesExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of UESidelinkAggregateMaximumBitratesExtIEsValue and reports whether the opaque alternative is selected.
func (v *UESidelinkAggregateMaximumBitratesExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (UESidelinkAggregateMaximumBitratesExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "UE-Sidelink-Aggregate-MaximumBitrates-ExtIEs"}}
}
func (UESidelinkAggregateMaximumBitratesExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v UESidelinkAggregateMaximumBitratesExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (UESidelinkAggregateMaximumBitratesExtIEsValue, error) {
	out := UESidelinkAggregateMaximumBitratesExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v UESidelinkAggregateMaximumBitratesExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v UESidelinkAggregateMaximumBitratesExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "UESidelinkAggregateMaximumBitratesExtIEsValue:", v.id)
	}
}

type UEAssociatedLogicalS1ConnectionItemExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v UEAssociatedLogicalS1ConnectionItemExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of UEAssociatedLogicalS1ConnectionItemExtIEsValue and reports whether the opaque alternative is selected.
func (v *UEAssociatedLogicalS1ConnectionItemExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (UEAssociatedLogicalS1ConnectionItemExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "UE-associatedLogicalS1-ConnectionItemExtIEs"}}
}
func (UEAssociatedLogicalS1ConnectionItemExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v UEAssociatedLogicalS1ConnectionItemExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (UEAssociatedLogicalS1ConnectionItemExtIEsValue, error) {
	out := UEAssociatedLogicalS1ConnectionItemExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v UEAssociatedLogicalS1ConnectionItemExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v UEAssociatedLogicalS1ConnectionItemExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "UEAssociatedLogicalS1ConnectionItemExtIEsValue:", v.id)
	}
}

type UEAggregateMaximumBitratesExtIEsValue struct {
	id                                     s00.ProtocolIEID
	received                               aper.WireSpan
	replay                                 aper.Snapshot
	opaque                                 aper.OpaqueOpenType
	isOpaque                               bool
	rowExtendedUEaggregateMaximumBitRateDL *s00.ExtendedBitRate
	rowExtendedUEaggregateMaximumBitRateUL *s00.ExtendedBitRate
}

func (v UEAggregateMaximumBitratesExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	case s00.ProtocolIEID(259):
		return v.rowExtendedUEaggregateMaximumBitRateDL != nil
	case s00.ProtocolIEID(260):
		return v.rowExtendedUEaggregateMaximumBitRateUL != nil
	}
	return false
}

// Opaque returns the retained opaque open value of UEAggregateMaximumBitratesExtIEsValue and reports whether the opaque alternative is selected.
func (v *UEAggregateMaximumBitratesExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (UEAggregateMaximumBitratesExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "UEAggregate-MaximumBitrates-ExtIEs"}}
}
func (UEAggregateMaximumBitratesExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	case s00.ProtocolIEID(259):
		return aper.UnknownSelector
	case s00.ProtocolIEID(260):
		return aper.UnknownSelector
	default:
		return s03.BridgeNonMemberReason(id)
	}
}

// AsExtendedUEaggregateMaximumBitRateDL returns the selected ExtendedUEaggregateMaximumBitRateDL value of UEAggregateMaximumBitratesExtIEsValue and reports whether that alternative is active.
func (v *UEAggregateMaximumBitratesExtIEsValue) AsExtendedUEaggregateMaximumBitRateDL() (*s00.ExtendedBitRate, bool) {
	if v == nil || v.id != s00.ProtocolIEID(259) || v.rowExtendedUEaggregateMaximumBitRateDL == nil {
		return nil, false
	}
	return v.rowExtendedUEaggregateMaximumBitRateDL, true
}

// AsExtendedUEaggregateMaximumBitRateUL returns the selected ExtendedUEaggregateMaximumBitRateUL value of UEAggregateMaximumBitratesExtIEsValue and reports whether that alternative is active.
func (v *UEAggregateMaximumBitratesExtIEsValue) AsExtendedUEaggregateMaximumBitRateUL() (*s00.ExtendedBitRate, bool) {
	if v == nil || v.id != s00.ProtocolIEID(260) || v.rowExtendedUEaggregateMaximumBitRateUL == nil {
		return nil, false
	}
	return v.rowExtendedUEaggregateMaximumBitRateUL, true
}
func (v UEAggregateMaximumBitratesExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (UEAggregateMaximumBitratesExtIEsValue, error) {
	out := UEAggregateMaximumBitratesExtIEsValue{id: id}
	switch id {
	case s00.ProtocolIEID(259):
		scope := raw.ChildDecodeBuffer()
		if err := scope.EnterOpenType(); err != nil {
			return out, err
		}
		defer scope.LeaveOpenType()
		bb := scope
		decoded, err := aper.DecodeIntegerBigBoundsAligned(bb, s00.BridgeAsn1IntegerBound3, s00.BridgeAsn1IntegerBound11, true)
		value := s00.ExtendedBitRate(decoded)
		if err != nil {
			return out, fmt.Errorf("%s %w", "ExtendedUEaggregateMaximumBitRateDL:", err)
		}
		if _, err := aper.CompleteOpenTypeValue(bb, value); err != nil {
			return out, err
		}
		out.rowExtendedUEaggregateMaximumBitRateDL = &value
		raw.RetainContents(&out.received)
	case s00.ProtocolIEID(260):
		scope := raw.ChildDecodeBuffer()
		if err := scope.EnterOpenType(); err != nil {
			return out, err
		}
		defer scope.LeaveOpenType()
		bb := scope
		decoded, err := aper.DecodeIntegerBigBoundsAligned(bb, s00.BridgeAsn1IntegerBound3, s00.BridgeAsn1IntegerBound11, true)
		value := s00.ExtendedBitRate(decoded)
		if err != nil {
			return out, fmt.Errorf("%s %w", "ExtendedUEaggregateMaximumBitRateUL:", err)
		}
		if _, err := aper.CompleteOpenTypeValue(bb, value); err != nil {
			return out, err
		}
		out.rowExtendedUEaggregateMaximumBitRateUL = &value
		raw.RetainContents(&out.received)
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v UEAggregateMaximumBitratesExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v UEAggregateMaximumBitratesExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if budget == nil {
		var err error
		budget, err = aper.EncodeBudget()
		if err != nil {
			return nil, err
		}
	}
	plan := aper.NewBudgetBuffer(budget).ReplayPlan()
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	case s00.ProtocolIEID(259):
		if v.rowExtendedUEaggregateMaximumBitRateDL == nil {
			return nil, fmt.Errorf("%s missing value", "UEAggregate-MaximumBitrates-ExtIEs.id-extended-uEaggregateMaximumBitRateDL:")
		}
		if !fresh && plan != nil && plan.Unchanged(v.replay) {
			return aper.CopyReplay(v.received, budget)
		}
		encodeBB := aper.NewBudgetBuffer(budget)
		if err := aper.EncodeIntegerBigBoundsAligned(encodeBB, *v.rowExtendedUEaggregateMaximumBitRateDL, s00.BridgeAsn1IntegerBound3, s00.BridgeAsn1IntegerBound11, true); err != nil {
			return nil, err
		}
		candidate := encodeBB.CompleteBytes()
		return candidate, nil
	case s00.ProtocolIEID(260):
		if v.rowExtendedUEaggregateMaximumBitRateUL == nil {
			return nil, fmt.Errorf("%s missing value", "UEAggregate-MaximumBitrates-ExtIEs.id-extended-uEaggregateMaximumBitRateUL:")
		}
		if !fresh && plan != nil && plan.Unchanged(v.replay) {
			return aper.CopyReplay(v.received, budget)
		}
		encodeBB := aper.NewBudgetBuffer(budget)
		if err := aper.EncodeIntegerBigBoundsAligned(encodeBB, *v.rowExtendedUEaggregateMaximumBitRateUL, s00.BridgeAsn1IntegerBound3, s00.BridgeAsn1IntegerBound11, true); err != nil {
			return nil, err
		}
		candidate := encodeBB.CompleteBytes()
		return candidate, nil
	default:
		return nil, fmt.Errorf("%s id %d has no value", "UEAggregateMaximumBitratesExtIEsValue:", v.id)
	}
}

type UESecurityCapabilitiesExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v UESecurityCapabilitiesExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of UESecurityCapabilitiesExtIEsValue and reports whether the opaque alternative is selected.
func (v *UESecurityCapabilitiesExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (UESecurityCapabilitiesExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "UESecurityCapabilities-ExtIEs"}}
}
func (UESecurityCapabilitiesExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v UESecurityCapabilitiesExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (UESecurityCapabilitiesExtIEsValue, error) {
	out := UESecurityCapabilitiesExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v UESecurityCapabilitiesExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v UESecurityCapabilitiesExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "UESecurityCapabilitiesExtIEsValue:", v.id)
	}
}

type ULCPSecurityInformationExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v ULCPSecurityInformationExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of ULCPSecurityInformationExtIEsValue and reports whether the opaque alternative is selected.
func (v *ULCPSecurityInformationExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (ULCPSecurityInformationExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "UL-CP-SecurityInformation-ExtIEs"}}
}
func (ULCPSecurityInformationExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v ULCPSecurityInformationExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (ULCPSecurityInformationExtIEsValue, error) {
	out := ULCPSecurityInformationExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v ULCPSecurityInformationExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v ULCPSecurityInformationExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "ULCPSecurityInformationExtIEsValue:", v.id)
	}
}

type V2XServicesAuthorizedExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v V2XServicesAuthorizedExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of V2XServicesAuthorizedExtIEsValue and reports whether the opaque alternative is selected.
func (v *V2XServicesAuthorizedExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (V2XServicesAuthorizedExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "V2XServicesAuthorized-ExtIEs"}}
}
func (V2XServicesAuthorizedExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v V2XServicesAuthorizedExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (V2XServicesAuthorizedExtIEsValue, error) {
	out := V2XServicesAuthorizedExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v V2XServicesAuthorizedExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v V2XServicesAuthorizedExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "V2XServicesAuthorizedExtIEsValue:", v.id)
	}
}

type WLANMeasurementConfigurationExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v WLANMeasurementConfigurationExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of WLANMeasurementConfigurationExtIEsValue and reports whether the opaque alternative is selected.
func (v *WLANMeasurementConfigurationExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (WLANMeasurementConfigurationExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.4", Assignment: aper.SourceAssignment{Module: "S1AP-IEs", Assignment: "WLANMeasurementConfiguration-ExtIEs"}}
}
func (WLANMeasurementConfigurationExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v WLANMeasurementConfigurationExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (WLANMeasurementConfigurationExtIEsValue, error) {
	out := WLANMeasurementConfigurationExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v WLANMeasurementConfigurationExtIEsValue) encode() ([]byte, error) {
	return v.encodeFresh(false, nil)
}
func (v WLANMeasurementConfigurationExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "WLANMeasurementConfigurationExtIEsValue:", v.id)
	}
}

type TAIItemExtIEsValue struct {
	id       s00.ProtocolIEID
	received aper.WireSpan
	replay   aper.Snapshot
	opaque   aper.OpaqueOpenType
	isOpaque bool
}

func (v TAIItemExtIEsValue) matchesID(id s00.ProtocolIEID, _ ...*aper.DecodeBudget) bool {
	if v.id != id {
		return false
	}
	if v.isOpaque {
		return true
	}
	switch id {
	}
	return false
}

// Opaque returns the retained opaque open value of TAIItemExtIEsValue and reports whether the opaque alternative is selected.
func (v *TAIItemExtIEsValue) Opaque() (aper.OpaqueOpenType, bool) {
	if v == nil || !v.isOpaque {
		return aper.OpaqueOpenType{}, false
	}
	return v.opaque, true
}
func (TAIItemExtIEsValue) rule() aper.SourceRule {
	return aper.SourceRule{Document: "3GPP TS 36.413", Edition: "V19.2.0", Clause: "§9.3.3", Assignment: aper.SourceAssignment{Module: "S1AP-PDU-Contents", Assignment: "TAIItemExtIEs"}}
}
func (TAIItemExtIEsValue) reason(id s00.ProtocolIEID) aper.OpaqueReason {
	switch id {
	default:
		return s03.BridgeNonMemberReason(id)
	}
}
func (v TAIItemExtIEsValue) decode(id s00.ProtocolIEID, raw aper.OpaqueOpenType) (TAIItemExtIEsValue, error) {
	out := TAIItemExtIEsValue{id: id}
	switch id {
	default:
		if err := raw.Observe(aper.UnknownIE); err != nil {
			return out, err
		}
		out.opaque = raw.Detached()
		out.isOpaque = true
	}
	return out, nil
}
func (v TAIItemExtIEsValue) encode() ([]byte, error) { return v.encodeFresh(false, nil) }
func (v TAIItemExtIEsValue) encodeFresh(fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
	if v.isOpaque {
		return aper.CopyOpaque(v.opaque, budget)
	}
	switch v.id {
	default:
		return nil, fmt.Errorf("%s id %d has no value", "TAIItemExtIEsValue:", v.id)
	}
}
func BridgeSensorMeasurementConfigurationExtIEsValueFieldId(v *SensorMeasurementConfigurationExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeSensorMeasurementConfigurationExtIEsValueFieldIsOpaque(v *SensorMeasurementConfigurationExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeSensorMeasurementConfigurationExtIEsValueFieldOpaque(v *SensorMeasurementConfigurationExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeSensorMeasurementConfigurationExtIEsValueMethodCaptureSemantics(v SensorMeasurementConfigurationExtIEsValue, a0 aper.SemanticCapture) SensorMeasurementConfigurationExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeSensorMeasurementConfigurationExtIEsValueMethodCompareSemantics(v SensorMeasurementConfigurationExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeSensorMeasurementConfigurationExtIEsValueMethodDecode(v SensorMeasurementConfigurationExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (SensorMeasurementConfigurationExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeSensorMeasurementConfigurationExtIEsValueMethodEncodeFresh(v SensorMeasurementConfigurationExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeSensorMeasurementConfigurationExtIEsValueMethodMatchesID(v SensorMeasurementConfigurationExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeSensorMeasurementConfigurationExtIEsValueMethodReason(v SensorMeasurementConfigurationExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeSensorMeasurementConfigurationExtIEsValueMethodRule(v SensorMeasurementConfigurationExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeSensorNameConfigExtIEValueFieldId(v *SensorNameConfigExtIEValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeSensorNameConfigExtIEValueFieldIsOpaque(v *SensorNameConfigExtIEValue) *bool {
	return &v.isOpaque
}
func BridgeSensorNameConfigExtIEValueFieldOpaque(v *SensorNameConfigExtIEValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeSensorNameConfigExtIEValueMethodCaptureSemantics(v SensorNameConfigExtIEValue, a0 aper.SemanticCapture) SensorNameConfigExtIEValue {
	return v.captureSemantics(a0)
}
func BridgeSensorNameConfigExtIEValueMethodCompareSemantics(v SensorNameConfigExtIEValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeSensorNameConfigExtIEValueMethodDecode(v SensorNameConfigExtIEValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (SensorNameConfigExtIEValue, error) {
	return v.decode(a0, a1)
}
func BridgeSensorNameConfigExtIEValueMethodEncodeFresh(v SensorNameConfigExtIEValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeSensorNameConfigExtIEValueMethodMatchesID(v SensorNameConfigExtIEValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeSensorNameConfigExtIEValueMethodReason(v SensorNameConfigExtIEValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeSensorNameConfigExtIEValueMethodRule(v SensorNameConfigExtIEValue) aper.SourceRule {
	return v.rule()
}
func BridgeServedDCNsItemExtIEsValueFieldId(v *ServedDCNsItemExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeServedDCNsItemExtIEsValueFieldIsOpaque(v *ServedDCNsItemExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeServedDCNsItemExtIEsValueFieldOpaque(v *ServedDCNsItemExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeServedDCNsItemExtIEsValueMethodCaptureSemantics(v ServedDCNsItemExtIEsValue, a0 aper.SemanticCapture) ServedDCNsItemExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeServedDCNsItemExtIEsValueMethodCompareSemantics(v ServedDCNsItemExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeServedDCNsItemExtIEsValueMethodDecode(v ServedDCNsItemExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (ServedDCNsItemExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeServedDCNsItemExtIEsValueMethodEncodeFresh(v ServedDCNsItemExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeServedDCNsItemExtIEsValueMethodMatchesID(v ServedDCNsItemExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeServedDCNsItemExtIEsValueMethodReason(v ServedDCNsItemExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeServedDCNsItemExtIEsValueMethodRule(v ServedDCNsItemExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeServedGUMMEIsItemExtIEsValueFieldId(v *ServedGUMMEIsItemExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeServedGUMMEIsItemExtIEsValueFieldIsOpaque(v *ServedGUMMEIsItemExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeServedGUMMEIsItemExtIEsValueFieldOpaque(v *ServedGUMMEIsItemExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeServedGUMMEIsItemExtIEsValueFieldRowGUMMEIType(v *ServedGUMMEIsItemExtIEsValue) **s00.GUMMEIType {
	return &v.rowGUMMEIType
}
func BridgeServedGUMMEIsItemExtIEsValueMethodCaptureSemantics(v ServedGUMMEIsItemExtIEsValue, a0 aper.SemanticCapture) ServedGUMMEIsItemExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeServedGUMMEIsItemExtIEsValueMethodCompareSemantics(v ServedGUMMEIsItemExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeServedGUMMEIsItemExtIEsValueMethodDecode(v ServedGUMMEIsItemExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (ServedGUMMEIsItemExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeServedGUMMEIsItemExtIEsValueMethodEncodeFresh(v ServedGUMMEIsItemExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeServedGUMMEIsItemExtIEsValueMethodMatchesID(v ServedGUMMEIsItemExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeServedGUMMEIsItemExtIEsValueMethodReason(v ServedGUMMEIsItemExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeServedGUMMEIsItemExtIEsValueMethodRule(v ServedGUMMEIsItemExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeSourceNgRanNodeIDExtIEsValueFieldId(v *SourceNgRanNodeIDExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeSourceNgRanNodeIDExtIEsValueFieldIsOpaque(v *SourceNgRanNodeIDExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeSourceNgRanNodeIDExtIEsValueFieldOpaque(v *SourceNgRanNodeIDExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeSourceNgRanNodeIDExtIEsValueMethodCaptureSemantics(v SourceNgRanNodeIDExtIEsValue, a0 aper.SemanticCapture) SourceNgRanNodeIDExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeSourceNgRanNodeIDExtIEsValueMethodCompareSemantics(v SourceNgRanNodeIDExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeSourceNgRanNodeIDExtIEsValueMethodDecode(v SourceNgRanNodeIDExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (SourceNgRanNodeIDExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeSourceNgRanNodeIDExtIEsValueMethodEncodeFresh(v SourceNgRanNodeIDExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeSourceNgRanNodeIDExtIEsValueMethodMatchesID(v SourceNgRanNodeIDExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeSourceNgRanNodeIDExtIEsValueMethodReason(v SourceNgRanNodeIDExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeSourceNgRanNodeIDExtIEsValueMethodRule(v SourceNgRanNodeIDExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeSourceNodeIDExtensionIEIEValueFieldId(v *SourceNodeIDExtensionIEIEValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeSourceNodeIDExtensionIEIEValueFieldIsOpaque(v *SourceNodeIDExtensionIEIEValue) *bool {
	return &v.isOpaque
}
func BridgeSourceNodeIDExtensionIEIEValueFieldOpaque(v *SourceNodeIDExtensionIEIEValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeSourceNodeIDExtensionIEIEValueMethodCaptureSemantics(v SourceNodeIDExtensionIEIEValue, a0 aper.SemanticCapture) SourceNodeIDExtensionIEIEValue {
	return v.captureSemantics(a0)
}
func BridgeSourceNodeIDExtensionIEIEValueMethodCompareSemantics(v SourceNodeIDExtensionIEIEValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeSourceNodeIDExtensionIEIEValueMethodDecode(v SourceNodeIDExtensionIEIEValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (SourceNodeIDExtensionIEIEValue, error) {
	return v.decode(a0, a1)
}
func BridgeSourceNodeIDExtensionIEIEValueMethodEncodeFresh(v SourceNodeIDExtensionIEIEValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeSourceNodeIDExtensionIEIEValueMethodMatchesID(v SourceNodeIDExtensionIEIEValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeSourceNodeIDExtensionIEIEValueMethodReason(v SourceNodeIDExtensionIEIEValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeSourceNodeIDExtensionIEIEValueMethodRule(v SourceNodeIDExtensionIEIEValue) aper.SourceRule {
	return v.rule()
}
func BridgeSourceeNBIDExtIEsValueFieldId(v *SourceeNBIDExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeSourceeNBIDExtIEsValueFieldIsOpaque(v *SourceeNBIDExtIEsValue) *bool       { return &v.isOpaque }
func BridgeSourceeNBIDExtIEsValueFieldOpaque(v *SourceeNBIDExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeSourceeNBIDExtIEsValueMethodCaptureSemantics(v SourceeNBIDExtIEsValue, a0 aper.SemanticCapture) SourceeNBIDExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeSourceeNBIDExtIEsValueMethodCompareSemantics(v SourceeNBIDExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeSourceeNBIDExtIEsValueMethodDecode(v SourceeNBIDExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (SourceeNBIDExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeSourceeNBIDExtIEsValueMethodEncodeFresh(v SourceeNBIDExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeSourceeNBIDExtIEsValueMethodMatchesID(v SourceeNBIDExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeSourceeNBIDExtIEsValueMethodReason(v SourceeNBIDExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeSourceeNBIDExtIEsValueMethodRule(v SourceeNBIDExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueFieldId(v *SubscriptionBasedUEDifferentiationInfoExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueFieldIsOpaque(v *SubscriptionBasedUEDifferentiationInfoExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueFieldOpaque(v *SubscriptionBasedUEDifferentiationInfoExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueMethodCaptureSemantics(v SubscriptionBasedUEDifferentiationInfoExtIEsValue, a0 aper.SemanticCapture) SubscriptionBasedUEDifferentiationInfoExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueMethodCompareSemantics(v SubscriptionBasedUEDifferentiationInfoExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueMethodDecode(v SubscriptionBasedUEDifferentiationInfoExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (SubscriptionBasedUEDifferentiationInfoExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueMethodEncodeFresh(v SubscriptionBasedUEDifferentiationInfoExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueMethodMatchesID(v SubscriptionBasedUEDifferentiationInfoExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueMethodReason(v SubscriptionBasedUEDifferentiationInfoExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeSubscriptionBasedUEDifferentiationInfoExtIEsValueMethodRule(v SubscriptionBasedUEDifferentiationInfoExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeSynchronisationInformationExtIEsValueFieldId(v *SynchronisationInformationExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeSynchronisationInformationExtIEsValueFieldIsOpaque(v *SynchronisationInformationExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeSynchronisationInformationExtIEsValueFieldOpaque(v *SynchronisationInformationExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeSynchronisationInformationExtIEsValueMethodCaptureSemantics(v SynchronisationInformationExtIEsValue, a0 aper.SemanticCapture) SynchronisationInformationExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeSynchronisationInformationExtIEsValueMethodCompareSemantics(v SynchronisationInformationExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeSynchronisationInformationExtIEsValueMethodDecode(v SynchronisationInformationExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (SynchronisationInformationExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeSynchronisationInformationExtIEsValueMethodEncodeFresh(v SynchronisationInformationExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeSynchronisationInformationExtIEsValueMethodMatchesID(v SynchronisationInformationExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeSynchronisationInformationExtIEsValueMethodReason(v SynchronisationInformationExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeSynchronisationInformationExtIEsValueMethodRule(v SynchronisationInformationExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTABasedMDTExtIEsValueFieldId(v *TABasedMDTExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeTABasedMDTExtIEsValueFieldIsOpaque(v *TABasedMDTExtIEsValue) *bool       { return &v.isOpaque }
func BridgeTABasedMDTExtIEsValueFieldOpaque(v *TABasedMDTExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTABasedMDTExtIEsValueMethodCaptureSemantics(v TABasedMDTExtIEsValue, a0 aper.SemanticCapture) TABasedMDTExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTABasedMDTExtIEsValueMethodCompareSemantics(v TABasedMDTExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTABasedMDTExtIEsValueMethodDecode(v TABasedMDTExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TABasedMDTExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTABasedMDTExtIEsValueMethodEncodeFresh(v TABasedMDTExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTABasedMDTExtIEsValueMethodMatchesID(v TABasedMDTExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTABasedMDTExtIEsValueMethodReason(v TABasedMDTExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTABasedMDTExtIEsValueMethodRule(v TABasedMDTExtIEsValue) aper.SourceRule { return v.rule() }
func BridgeTABasedQMCExtIEsValueFieldId(v *TABasedQMCExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeTABasedQMCExtIEsValueFieldIsOpaque(v *TABasedQMCExtIEsValue) *bool       { return &v.isOpaque }
func BridgeTABasedQMCExtIEsValueFieldOpaque(v *TABasedQMCExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTABasedQMCExtIEsValueMethodCaptureSemantics(v TABasedQMCExtIEsValue, a0 aper.SemanticCapture) TABasedQMCExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTABasedQMCExtIEsValueMethodCompareSemantics(v TABasedQMCExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTABasedQMCExtIEsValueMethodDecode(v TABasedQMCExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TABasedQMCExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTABasedQMCExtIEsValueMethodEncodeFresh(v TABasedQMCExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTABasedQMCExtIEsValueMethodMatchesID(v TABasedQMCExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTABasedQMCExtIEsValueMethodReason(v TABasedQMCExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTABasedQMCExtIEsValueMethodRule(v TABasedQMCExtIEsValue) aper.SourceRule   { return v.rule() }
func BridgeTAIBasedMDTExtIEsValueFieldId(v *TAIBasedMDTExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeTAIBasedMDTExtIEsValueFieldIsOpaque(v *TAIBasedMDTExtIEsValue) *bool       { return &v.isOpaque }
func BridgeTAIBasedMDTExtIEsValueFieldOpaque(v *TAIBasedMDTExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTAIBasedMDTExtIEsValueMethodCaptureSemantics(v TAIBasedMDTExtIEsValue, a0 aper.SemanticCapture) TAIBasedMDTExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTAIBasedMDTExtIEsValueMethodCompareSemantics(v TAIBasedMDTExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTAIBasedMDTExtIEsValueMethodDecode(v TAIBasedMDTExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TAIBasedMDTExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTAIBasedMDTExtIEsValueMethodEncodeFresh(v TAIBasedMDTExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTAIBasedMDTExtIEsValueMethodMatchesID(v TAIBasedMDTExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTAIBasedMDTExtIEsValueMethodReason(v TAIBasedMDTExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTAIBasedMDTExtIEsValueMethodRule(v TAIBasedMDTExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTAIBasedQMCExtIEsValueFieldId(v *TAIBasedQMCExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeTAIBasedQMCExtIEsValueFieldIsOpaque(v *TAIBasedQMCExtIEsValue) *bool       { return &v.isOpaque }
func BridgeTAIBasedQMCExtIEsValueFieldOpaque(v *TAIBasedQMCExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTAIBasedQMCExtIEsValueMethodCaptureSemantics(v TAIBasedQMCExtIEsValue, a0 aper.SemanticCapture) TAIBasedQMCExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTAIBasedQMCExtIEsValueMethodCompareSemantics(v TAIBasedQMCExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTAIBasedQMCExtIEsValueMethodDecode(v TAIBasedQMCExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TAIBasedQMCExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTAIBasedQMCExtIEsValueMethodEncodeFresh(v TAIBasedQMCExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTAIBasedQMCExtIEsValueMethodMatchesID(v TAIBasedQMCExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTAIBasedQMCExtIEsValueMethodReason(v TAIBasedQMCExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTAIBasedQMCExtIEsValueMethodRule(v TAIBasedQMCExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTAIBroadcastItemExtIEsValueFieldId(v *TAIBroadcastItemExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeTAIBroadcastItemExtIEsValueFieldIsOpaque(v *TAIBroadcastItemExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeTAIBroadcastItemExtIEsValueFieldOpaque(v *TAIBroadcastItemExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTAIBroadcastItemExtIEsValueMethodCaptureSemantics(v TAIBroadcastItemExtIEsValue, a0 aper.SemanticCapture) TAIBroadcastItemExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTAIBroadcastItemExtIEsValueMethodCompareSemantics(v TAIBroadcastItemExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTAIBroadcastItemExtIEsValueMethodDecode(v TAIBroadcastItemExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TAIBroadcastItemExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTAIBroadcastItemExtIEsValueMethodEncodeFresh(v TAIBroadcastItemExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTAIBroadcastItemExtIEsValueMethodMatchesID(v TAIBroadcastItemExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTAIBroadcastItemExtIEsValueMethodReason(v TAIBroadcastItemExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTAIBroadcastItemExtIEsValueMethodRule(v TAIBroadcastItemExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTAICancelledItemExtIEsValueFieldId(v *TAICancelledItemExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeTAICancelledItemExtIEsValueFieldIsOpaque(v *TAICancelledItemExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeTAICancelledItemExtIEsValueFieldOpaque(v *TAICancelledItemExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTAICancelledItemExtIEsValueMethodCaptureSemantics(v TAICancelledItemExtIEsValue, a0 aper.SemanticCapture) TAICancelledItemExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTAICancelledItemExtIEsValueMethodCompareSemantics(v TAICancelledItemExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTAICancelledItemExtIEsValueMethodDecode(v TAICancelledItemExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TAICancelledItemExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTAICancelledItemExtIEsValueMethodEncodeFresh(v TAICancelledItemExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTAICancelledItemExtIEsValueMethodMatchesID(v TAICancelledItemExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTAICancelledItemExtIEsValueMethodReason(v TAICancelledItemExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTAICancelledItemExtIEsValueMethodRule(v TAICancelledItemExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTAIExtIEsValueFieldId(v *TAIExtIEsValue) *s00.ProtocolIEID        { return &v.id }
func BridgeTAIExtIEsValueFieldIsOpaque(v *TAIExtIEsValue) *bool              { return &v.isOpaque }
func BridgeTAIExtIEsValueFieldOpaque(v *TAIExtIEsValue) *aper.OpaqueOpenType { return &v.opaque }
func BridgeTAIExtIEsValueMethodCaptureSemantics(v TAIExtIEsValue, a0 aper.SemanticCapture) TAIExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTAIExtIEsValueMethodCompareSemantics(v TAIExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTAIExtIEsValueMethodDecode(v TAIExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TAIExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTAIExtIEsValueMethodEncodeFresh(v TAIExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTAIExtIEsValueMethodMatchesID(v TAIExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTAIExtIEsValueMethodReason(v TAIExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTAIExtIEsValueMethodRule(v TAIExtIEsValue) aper.SourceRule         { return v.rule() }
func BridgeTAIItemExtIEsValueFieldId(v *TAIItemExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeTAIItemExtIEsValueFieldIsOpaque(v *TAIItemExtIEsValue) *bool       { return &v.isOpaque }
func BridgeTAIItemExtIEsValueFieldOpaque(v *TAIItemExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTAIItemExtIEsValueMethodCaptureSemantics(v TAIItemExtIEsValue, a0 aper.SemanticCapture) TAIItemExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTAIItemExtIEsValueMethodCompareSemantics(v TAIItemExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTAIItemExtIEsValueMethodDecode(v TAIItemExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TAIItemExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTAIItemExtIEsValueMethodEncodeFresh(v TAIItemExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTAIItemExtIEsValueMethodMatchesID(v TAIItemExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTAIItemExtIEsValueMethodReason(v TAIItemExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTAIItemExtIEsValueMethodRule(v TAIItemExtIEsValue) aper.SourceRule { return v.rule() }
func BridgeTargetNgRanNodeIDExtIEsValueFieldId(v *TargetNgRanNodeIDExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeTargetNgRanNodeIDExtIEsValueFieldIsOpaque(v *TargetNgRanNodeIDExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeTargetNgRanNodeIDExtIEsValueFieldOpaque(v *TargetNgRanNodeIDExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTargetNgRanNodeIDExtIEsValueMethodCaptureSemantics(v TargetNgRanNodeIDExtIEsValue, a0 aper.SemanticCapture) TargetNgRanNodeIDExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTargetNgRanNodeIDExtIEsValueMethodCompareSemantics(v TargetNgRanNodeIDExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTargetNgRanNodeIDExtIEsValueMethodDecode(v TargetNgRanNodeIDExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TargetNgRanNodeIDExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTargetNgRanNodeIDExtIEsValueMethodEncodeFresh(v TargetNgRanNodeIDExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTargetNgRanNodeIDExtIEsValueMethodMatchesID(v TargetNgRanNodeIDExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTargetNgRanNodeIDExtIEsValueMethodReason(v TargetNgRanNodeIDExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTargetNgRanNodeIDExtIEsValueMethodRule(v TargetNgRanNodeIDExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTargetRNCIDExtIEsValueFieldId(v *TargetRNCIDExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeTargetRNCIDExtIEsValueFieldIsOpaque(v *TargetRNCIDExtIEsValue) *bool       { return &v.isOpaque }
func BridgeTargetRNCIDExtIEsValueFieldOpaque(v *TargetRNCIDExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTargetRNCIDExtIEsValueMethodCaptureSemantics(v TargetRNCIDExtIEsValue, a0 aper.SemanticCapture) TargetRNCIDExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTargetRNCIDExtIEsValueMethodCompareSemantics(v TargetRNCIDExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTargetRNCIDExtIEsValueMethodDecode(v TargetRNCIDExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TargetRNCIDExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTargetRNCIDExtIEsValueMethodEncodeFresh(v TargetRNCIDExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTargetRNCIDExtIEsValueMethodMatchesID(v TargetRNCIDExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTargetRNCIDExtIEsValueMethodReason(v TargetRNCIDExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTargetRNCIDExtIEsValueMethodRule(v TargetRNCIDExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTargeteNBIDExtIEsValueFieldId(v *TargeteNBIDExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeTargeteNBIDExtIEsValueFieldIsOpaque(v *TargeteNBIDExtIEsValue) *bool       { return &v.isOpaque }
func BridgeTargeteNBIDExtIEsValueFieldOpaque(v *TargeteNBIDExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTargeteNBIDExtIEsValueMethodCaptureSemantics(v TargeteNBIDExtIEsValue, a0 aper.SemanticCapture) TargeteNBIDExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTargeteNBIDExtIEsValueMethodCompareSemantics(v TargeteNBIDExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTargeteNBIDExtIEsValueMethodDecode(v TargeteNBIDExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TargeteNBIDExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTargeteNBIDExtIEsValueMethodEncodeFresh(v TargeteNBIDExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTargeteNBIDExtIEsValueMethodMatchesID(v TargeteNBIDExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTargeteNBIDExtIEsValueMethodReason(v TargeteNBIDExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTargeteNBIDExtIEsValueMethodRule(v TargeteNBIDExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTimeBasedHandoverInformationExtIEsValueFieldId(v *TimeBasedHandoverInformationExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeTimeBasedHandoverInformationExtIEsValueFieldIsOpaque(v *TimeBasedHandoverInformationExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeTimeBasedHandoverInformationExtIEsValueFieldOpaque(v *TimeBasedHandoverInformationExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTimeBasedHandoverInformationExtIEsValueMethodCaptureSemantics(v TimeBasedHandoverInformationExtIEsValue, a0 aper.SemanticCapture) TimeBasedHandoverInformationExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTimeBasedHandoverInformationExtIEsValueMethodCompareSemantics(v TimeBasedHandoverInformationExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTimeBasedHandoverInformationExtIEsValueMethodDecode(v TimeBasedHandoverInformationExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TimeBasedHandoverInformationExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTimeBasedHandoverInformationExtIEsValueMethodEncodeFresh(v TimeBasedHandoverInformationExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTimeBasedHandoverInformationExtIEsValueMethodMatchesID(v TimeBasedHandoverInformationExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTimeBasedHandoverInformationExtIEsValueMethodReason(v TimeBasedHandoverInformationExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTimeBasedHandoverInformationExtIEsValueMethodRule(v TimeBasedHandoverInformationExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTimeSynchronisationInfoExtIEsValueFieldId(v *TimeSynchronisationInfoExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeTimeSynchronisationInfoExtIEsValueFieldIsOpaque(v *TimeSynchronisationInfoExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeTimeSynchronisationInfoExtIEsValueFieldOpaque(v *TimeSynchronisationInfoExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTimeSynchronisationInfoExtIEsValueFieldRowMutingAvailabilityIndication(v *TimeSynchronisationInfoExtIEsValue) **s00.MutingAvailabilityIndication {
	return &v.rowMutingAvailabilityIndication
}
func BridgeTimeSynchronisationInfoExtIEsValueMethodCaptureSemantics(v TimeSynchronisationInfoExtIEsValue, a0 aper.SemanticCapture) TimeSynchronisationInfoExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTimeSynchronisationInfoExtIEsValueMethodCompareSemantics(v TimeSynchronisationInfoExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTimeSynchronisationInfoExtIEsValueMethodDecode(v TimeSynchronisationInfoExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TimeSynchronisationInfoExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTimeSynchronisationInfoExtIEsValueMethodEncodeFresh(v TimeSynchronisationInfoExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTimeSynchronisationInfoExtIEsValueMethodMatchesID(v TimeSynchronisationInfoExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTimeSynchronisationInfoExtIEsValueMethodReason(v TimeSynchronisationInfoExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTimeSynchronisationInfoExtIEsValueMethodRule(v TimeSynchronisationInfoExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeTunnelInformationExtIEsValueFieldId(v *TunnelInformationExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeTunnelInformationExtIEsValueFieldIsOpaque(v *TunnelInformationExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeTunnelInformationExtIEsValueFieldOpaque(v *TunnelInformationExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeTunnelInformationExtIEsValueMethodCaptureSemantics(v TunnelInformationExtIEsValue, a0 aper.SemanticCapture) TunnelInformationExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeTunnelInformationExtIEsValueMethodCompareSemantics(v TunnelInformationExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeTunnelInformationExtIEsValueMethodDecode(v TunnelInformationExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (TunnelInformationExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeTunnelInformationExtIEsValueMethodEncodeFresh(v TunnelInformationExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeTunnelInformationExtIEsValueMethodMatchesID(v TunnelInformationExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeTunnelInformationExtIEsValueMethodReason(v TunnelInformationExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeTunnelInformationExtIEsValueMethodRule(v TunnelInformationExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeUEAggregateMaximumBitratesExtIEsValueFieldId(v *UEAggregateMaximumBitratesExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeUEAggregateMaximumBitratesExtIEsValueFieldIsOpaque(v *UEAggregateMaximumBitratesExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeUEAggregateMaximumBitratesExtIEsValueFieldOpaque(v *UEAggregateMaximumBitratesExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeUEAggregateMaximumBitratesExtIEsValueFieldRowExtendedUEaggregateMaximumBitRateDL(v *UEAggregateMaximumBitratesExtIEsValue) **s00.ExtendedBitRate {
	return &v.rowExtendedUEaggregateMaximumBitRateDL
}
func BridgeUEAggregateMaximumBitratesExtIEsValueFieldRowExtendedUEaggregateMaximumBitRateUL(v *UEAggregateMaximumBitratesExtIEsValue) **s00.ExtendedBitRate {
	return &v.rowExtendedUEaggregateMaximumBitRateUL
}
func BridgeUEAggregateMaximumBitratesExtIEsValueMethodCaptureSemantics(v UEAggregateMaximumBitratesExtIEsValue, a0 aper.SemanticCapture) UEAggregateMaximumBitratesExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeUEAggregateMaximumBitratesExtIEsValueMethodCompareSemantics(v UEAggregateMaximumBitratesExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeUEAggregateMaximumBitratesExtIEsValueMethodDecode(v UEAggregateMaximumBitratesExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (UEAggregateMaximumBitratesExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeUEAggregateMaximumBitratesExtIEsValueMethodEncodeFresh(v UEAggregateMaximumBitratesExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeUEAggregateMaximumBitratesExtIEsValueMethodMatchesID(v UEAggregateMaximumBitratesExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeUEAggregateMaximumBitratesExtIEsValueMethodReason(v UEAggregateMaximumBitratesExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeUEAggregateMaximumBitratesExtIEsValueMethodRule(v UEAggregateMaximumBitratesExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueFieldId(v *UEAssociatedLogicalS1ConnectionItemExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueFieldIsOpaque(v *UEAssociatedLogicalS1ConnectionItemExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueFieldOpaque(v *UEAssociatedLogicalS1ConnectionItemExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueMethodCaptureSemantics(v UEAssociatedLogicalS1ConnectionItemExtIEsValue, a0 aper.SemanticCapture) UEAssociatedLogicalS1ConnectionItemExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueMethodCompareSemantics(v UEAssociatedLogicalS1ConnectionItemExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueMethodDecode(v UEAssociatedLogicalS1ConnectionItemExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (UEAssociatedLogicalS1ConnectionItemExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueMethodEncodeFresh(v UEAssociatedLogicalS1ConnectionItemExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueMethodMatchesID(v UEAssociatedLogicalS1ConnectionItemExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueMethodReason(v UEAssociatedLogicalS1ConnectionItemExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeUEAssociatedLogicalS1ConnectionItemExtIEsValueMethodRule(v UEAssociatedLogicalS1ConnectionItemExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeUES1APIDPairExtIEsValueFieldId(v *UES1APIDPairExtIEsValue) *s00.ProtocolIEID { return &v.id }
func BridgeUES1APIDPairExtIEsValueFieldIsOpaque(v *UES1APIDPairExtIEsValue) *bool       { return &v.isOpaque }
func BridgeUES1APIDPairExtIEsValueFieldOpaque(v *UES1APIDPairExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeUES1APIDPairExtIEsValueMethodCaptureSemantics(v UES1APIDPairExtIEsValue, a0 aper.SemanticCapture) UES1APIDPairExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeUES1APIDPairExtIEsValueMethodCompareSemantics(v UES1APIDPairExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeUES1APIDPairExtIEsValueMethodDecode(v UES1APIDPairExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (UES1APIDPairExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeUES1APIDPairExtIEsValueMethodEncodeFresh(v UES1APIDPairExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeUES1APIDPairExtIEsValueMethodMatchesID(v UES1APIDPairExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeUES1APIDPairExtIEsValueMethodReason(v UES1APIDPairExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeUES1APIDPairExtIEsValueMethodRule(v UES1APIDPairExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeUESecurityCapabilitiesExtIEsValueFieldId(v *UESecurityCapabilitiesExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeUESecurityCapabilitiesExtIEsValueFieldIsOpaque(v *UESecurityCapabilitiesExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeUESecurityCapabilitiesExtIEsValueFieldOpaque(v *UESecurityCapabilitiesExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeUESecurityCapabilitiesExtIEsValueMethodCaptureSemantics(v UESecurityCapabilitiesExtIEsValue, a0 aper.SemanticCapture) UESecurityCapabilitiesExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeUESecurityCapabilitiesExtIEsValueMethodCompareSemantics(v UESecurityCapabilitiesExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeUESecurityCapabilitiesExtIEsValueMethodDecode(v UESecurityCapabilitiesExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (UESecurityCapabilitiesExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeUESecurityCapabilitiesExtIEsValueMethodEncodeFresh(v UESecurityCapabilitiesExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeUESecurityCapabilitiesExtIEsValueMethodMatchesID(v UESecurityCapabilitiesExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeUESecurityCapabilitiesExtIEsValueMethodReason(v UESecurityCapabilitiesExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeUESecurityCapabilitiesExtIEsValueMethodRule(v UESecurityCapabilitiesExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueFieldId(v *UESidelinkAggregateMaximumBitratesExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueFieldIsOpaque(v *UESidelinkAggregateMaximumBitratesExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueFieldOpaque(v *UESidelinkAggregateMaximumBitratesExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueMethodCaptureSemantics(v UESidelinkAggregateMaximumBitratesExtIEsValue, a0 aper.SemanticCapture) UESidelinkAggregateMaximumBitratesExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueMethodCompareSemantics(v UESidelinkAggregateMaximumBitratesExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueMethodDecode(v UESidelinkAggregateMaximumBitratesExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (UESidelinkAggregateMaximumBitratesExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueMethodEncodeFresh(v UESidelinkAggregateMaximumBitratesExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueMethodMatchesID(v UESidelinkAggregateMaximumBitratesExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueMethodReason(v UESidelinkAggregateMaximumBitratesExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeUESidelinkAggregateMaximumBitratesExtIEsValueMethodRule(v UESidelinkAggregateMaximumBitratesExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeULCPSecurityInformationExtIEsValueFieldId(v *ULCPSecurityInformationExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeULCPSecurityInformationExtIEsValueFieldIsOpaque(v *ULCPSecurityInformationExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeULCPSecurityInformationExtIEsValueFieldOpaque(v *ULCPSecurityInformationExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeULCPSecurityInformationExtIEsValueMethodCaptureSemantics(v ULCPSecurityInformationExtIEsValue, a0 aper.SemanticCapture) ULCPSecurityInformationExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeULCPSecurityInformationExtIEsValueMethodCompareSemantics(v ULCPSecurityInformationExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeULCPSecurityInformationExtIEsValueMethodDecode(v ULCPSecurityInformationExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (ULCPSecurityInformationExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeULCPSecurityInformationExtIEsValueMethodEncodeFresh(v ULCPSecurityInformationExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeULCPSecurityInformationExtIEsValueMethodMatchesID(v ULCPSecurityInformationExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeULCPSecurityInformationExtIEsValueMethodReason(v ULCPSecurityInformationExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeULCPSecurityInformationExtIEsValueMethodRule(v ULCPSecurityInformationExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeV2XServicesAuthorizedExtIEsValueFieldId(v *V2XServicesAuthorizedExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeV2XServicesAuthorizedExtIEsValueFieldIsOpaque(v *V2XServicesAuthorizedExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeV2XServicesAuthorizedExtIEsValueFieldOpaque(v *V2XServicesAuthorizedExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeV2XServicesAuthorizedExtIEsValueMethodCaptureSemantics(v V2XServicesAuthorizedExtIEsValue, a0 aper.SemanticCapture) V2XServicesAuthorizedExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeV2XServicesAuthorizedExtIEsValueMethodCompareSemantics(v V2XServicesAuthorizedExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeV2XServicesAuthorizedExtIEsValueMethodDecode(v V2XServicesAuthorizedExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (V2XServicesAuthorizedExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeV2XServicesAuthorizedExtIEsValueMethodEncodeFresh(v V2XServicesAuthorizedExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeV2XServicesAuthorizedExtIEsValueMethodMatchesID(v V2XServicesAuthorizedExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeV2XServicesAuthorizedExtIEsValueMethodReason(v V2XServicesAuthorizedExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeV2XServicesAuthorizedExtIEsValueMethodRule(v V2XServicesAuthorizedExtIEsValue) aper.SourceRule {
	return v.rule()
}
func BridgeWLANMeasurementConfigurationExtIEsValueFieldId(v *WLANMeasurementConfigurationExtIEsValue) *s00.ProtocolIEID {
	return &v.id
}
func BridgeWLANMeasurementConfigurationExtIEsValueFieldIsOpaque(v *WLANMeasurementConfigurationExtIEsValue) *bool {
	return &v.isOpaque
}
func BridgeWLANMeasurementConfigurationExtIEsValueFieldOpaque(v *WLANMeasurementConfigurationExtIEsValue) *aper.OpaqueOpenType {
	return &v.opaque
}
func BridgeWLANMeasurementConfigurationExtIEsValueMethodCaptureSemantics(v WLANMeasurementConfigurationExtIEsValue, a0 aper.SemanticCapture) WLANMeasurementConfigurationExtIEsValue {
	return v.captureSemantics(a0)
}
func BridgeWLANMeasurementConfigurationExtIEsValueMethodCompareSemantics(v WLANMeasurementConfigurationExtIEsValue, a0 aper.SemanticComparison) aper.SemanticComparison {
	return v.compareSemantics(a0)
}
func BridgeWLANMeasurementConfigurationExtIEsValueMethodDecode(v WLANMeasurementConfigurationExtIEsValue, a0 s00.ProtocolIEID, a1 aper.OpaqueOpenType) (WLANMeasurementConfigurationExtIEsValue, error) {
	return v.decode(a0, a1)
}
func BridgeWLANMeasurementConfigurationExtIEsValueMethodEncodeFresh(v WLANMeasurementConfigurationExtIEsValue, a0 bool, a1 *aper.DecodeBudget) ([]byte, error) {
	return v.encodeFresh(a0, a1)
}
func BridgeWLANMeasurementConfigurationExtIEsValueMethodMatchesID(v WLANMeasurementConfigurationExtIEsValue, a0 s00.ProtocolIEID, a1 ...*aper.DecodeBudget) bool {
	return v.matchesID(a0, a1...)
}
func BridgeWLANMeasurementConfigurationExtIEsValueMethodReason(v WLANMeasurementConfigurationExtIEsValue, a0 s00.ProtocolIEID) aper.OpaqueReason {
	return v.reason(a0)
}
func BridgeWLANMeasurementConfigurationExtIEsValueMethodRule(v WLANMeasurementConfigurationExtIEsValue) aper.SourceRule {
	return v.rule()
}

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *SensorMeasurementConfigurationExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *SensorNameConfigExtIEValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *ServedDCNsItemExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *ServedGUMMEIsItemExtIEsValue) Selected() (any, bool) {
	if v == nil || v.isOpaque {
		return nil, false
	}
	switch v.id {
	case 170:
		if value, ok := v.AsGUMMEIType(); ok {
			return value, true
		}
	}
	return nil, false
}

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *SourceNgRanNodeIDExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *SourceNodeIDExtensionIEIEValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *SourceeNBIDExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *SubscriptionBasedUEDifferentiationInfoExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *SynchronisationInformationExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TABasedMDTExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TABasedQMCExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TAIBasedMDTExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TAIBasedQMCExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TAIBroadcastItemExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TAICancelledItemExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TAIExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TAIItemExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TargetNgRanNodeIDExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TargetRNCIDExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TargeteNBIDExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TimeBasedHandoverInformationExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TimeSynchronisationInfoExtIEsValue) Selected() (any, bool) {
	if v == nil || v.isOpaque {
		return nil, false
	}
	switch v.id {
	case 207:
		if value, ok := v.AsMutingAvailabilityIndication(); ok {
			return value, true
		}
	}
	return nil, false
}

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *TunnelInformationExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
// The field's Id distinguishes alternatives with the same Go type.
func (v *UEAggregateMaximumBitratesExtIEsValue) Selected() (any, bool) {
	if v == nil || v.isOpaque {
		return nil, false
	}
	switch v.id {
	case 259:
		if value, ok := v.AsExtendedUEaggregateMaximumBitRateDL(); ok {
			return value, true
		}
	case 260:
		if value, ok := v.AsExtendedUEaggregateMaximumBitRateUL(); ok {
			return value, true
		}
	}
	return nil, false
}

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *UEAssociatedLogicalS1ConnectionItemExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *UES1APIDPairExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *UESecurityCapabilitiesExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *UESidelinkAggregateMaximumBitratesExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *ULCPSecurityInformationExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *V2XServicesAuthorizedExtIEsValue) Selected() (any, bool) { return nil, false }

// Selected returns the decoded value of the active alternative, as the matching As method returns it, or false when the value is opaque or empty.
func (v *WLANMeasurementConfigurationExtIEsValue) Selected() (any, bool) { return nil, false }
