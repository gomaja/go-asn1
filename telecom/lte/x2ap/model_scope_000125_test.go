// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	s04 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s04"
	s10 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s10"
	testing "testing"
)

func replayListWire(t *testing.T, n int) []byte {
	t.Helper()
	return listByteapiMust((&s10.CriticalityDiagnosticsIEListComplete{Value: make(s04.CriticalityDiagnosticsIEList, n)}).MarshalAPER())
}
