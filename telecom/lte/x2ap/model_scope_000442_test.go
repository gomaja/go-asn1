// Code generated from the locked X2AP source closure. DO NOT EDIT.

package x2ap

import (
	bytes "bytes"
	s02 "github.com/gomaja/go-asn1/telecom/lte/x2ap/internal/model/s02"
	aper "github.com/gomaja/go-asn1/telecom/lte/x2ap/runtime/aper"
	testing "testing"
)

// eRABUsageReportItemsemanticEditRestore is the concrete semanticEditRestore[ERABUsageReportItem].
func eRABUsageReportItemsemanticEditRestore(t *testing.T, c s02.ERABUsageReportItemValueCodec, initial s02.ERABUsageReportItem, edit, restore func(*s02.ERABUsageReportItem)) {
	t.Helper()
	encoder := *s02.X2apInternalERABUsageReportItemValueCodecFieldEncode(&c)
	calls := 0
	*s02.X2apInternalERABUsageReportItemValueCodecFieldEncode(&c) = func(v s02.ERABUsageReportItem, fresh bool, budget *aper.DecodeBudget) ([]byte, error) {
		calls++
		return encoder(v, fresh, budget)
	}
	wire := listByteapiMust(c.EncodeAPER(eRABUsageReportItemAPERValueapiMust(c.New(initial))))
	original := bytes.Clone(wire)
	calls = 0
	v, _, err := c.DecodeAPER(wire)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatal("decode called value encoder")
	}
	for i := range wire {
		wire[i] ^= 0xff
	}
	got := listByteapiMust(c.EncodeAPER(v))
	if !bytes.Equal(got, original) || calls != 0 {
		t.Fatal("unchanged encode called encoder or borrowed input")
	}
	got[0] ^= 0xff
	if !bytes.Equal(listByteapiMust(c.EncodeAPER(v)), original) {
		t.Fatal("encode exposed received storage")
	}
	edit(&v.Value)
	got = listByteapiMust(c.EncodeAPER(v))
	want := listByteapiMust(c.EncodeAPER(v, aper.WithoutReplay()))
	if bytes.Equal(got, original) || !bytes.Equal(got, want) {
		t.Fatal("edit did not reach encoder")
	}
	before := calls
	restore(&v.Value)
	if !bytes.Equal(listByteapiMust(c.EncodeAPER(v)), original) || calls != before {
		t.Fatal("restored encode called value encoder")
	}
}
