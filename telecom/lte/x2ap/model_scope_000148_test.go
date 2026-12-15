// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s14 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s14"
)

func successfulOutcomeapiMust(v s14.SuccessfulOutcome, err error) s14.SuccessfulOutcome {
	if err != nil {
		panic(err)
	}
	return v
}
