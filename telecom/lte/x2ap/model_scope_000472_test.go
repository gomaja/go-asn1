// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s08 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s08"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
)

func (c ErrorIndicationIEFieldValueCodec) encodeChanged(value s08.ErrorIndicationIEField, fresh bool, plan aper.ReplayPlan) ([]byte, error) {
	budget := plan.EncodingBudget()
	aper.NewBudgetBuffer(&budget).SetReplayPlan(&plan)
	out, err := c.encode(value, fresh, &budget)
	if failure := aper.NewBudgetBuffer(&budget).CheckOutput(uint64(len(out))); failure != nil {
		err = failure
	}
	return out, aper.OperationError(err, c.path)
}
