// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s06 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s06"
	s07 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s07"
	s13 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s13"
	s14 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s14"
	s15 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s15"
)

func replayBoundMakeOps(r replayBoundInput, raw []byte) (replayBoundOps, []byte) {
	switch r.Set {
	case "HandoverRequest-IEs":
		if r.Selector == 15 {
			return uEHistoryInformationreplayBoundCodecOps(s13.HandoverRequestIEs().UEHistoryInformation().Codec(), raw), raw
		}
		return uEX2APIDreplayBoundCodecOps(s13.HandoverRequestIEs().OldENBUEX2APID().Codec(), raw), raw
	case "E-RABs-ToBeSetup-ItemIEs":
		wire := replayBoundWrap(raw, r.Selector)
		return eRABsToBeSetupItemIEFieldreplayBoundCodecOps(eRABsToBeSetupItemIEValuereplayBoundFieldCodec(), wire), wire
	case "E-RABs-Admitted-Item-ExtIEs":
		if r.Selector == 366 {
			return dAPSResponseInforeplayBoundCodecOps(s04.ERABsAdmittedItemExtIEs().DAPSResponseInfo().Codec(), raw), raw
		}
		wire := replayBoundWrap(raw, r.Selector)
		return eRABsAdmittedItemExtIEsExtFieldreplayBoundCodecOps(eRABsAdmittedItemExtIEsValuereplayBoundExtensionFieldCodec(), wire), wire
	}
	switch r.Type {
	case "X2APPDU":
		var v s15.X2APPDU
		_, _ = v.UnmarshalAPER(raw)
		return replayBoundOps{decode: func() error { var v s15.X2APPDU; _, err := v.UnmarshalAPER(raw); return err }, encode: func() ([]byte, error) { return v.MarshalAPER() }}, raw
	case "ProtocolIEField":
		return errorIndicationIEFieldreplayBoundCodecOps(errorIndicationIEValuereplayBoundFieldCodec(), raw), raw
	case "GlobalGNBID":
		return globalGNBIDreplayBoundCodecOps(s07.GlobalGNBIDCodec(), raw), raw
	case "ERABsToBeSetupItem":
		return eRABsToBeSetupItemreplayBoundCodecOps(s07.ERABsToBeSetupItemCodec(), raw), raw
	case "ERABsAdmittedItem":
		return eRABsAdmittedItemreplayBoundCodecOps(s06.ERABsAdmittedItemCodec(), raw), raw
	case "AccessAndMobilityIndication":
		return accessAndMobilityIndicationreplayBoundCodecOps(s15.AccessAndMobilityIndicationCodec(), raw), raw
	case "SuccessfulOutcome":
		return successfulOutcomereplayBoundCodecOps(s14.SuccessfulOutcomeCodec(), raw), raw
	}
	panic(r.Type)
}
