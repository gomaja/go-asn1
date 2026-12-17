// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/integer_value_test.go; SHA-256 766d77d17bd7576cb0e35266996a060d6ec44ad22916b9d3f458a5cf8a06e49c.
package runtime

import (
	"encoding/json"
	"math/big"
	"testing"
)

func TestBigIntValueJSONAndCloning(t *testing.T) {
	t.Parallel()

	const decimal = "922337203685477580812345678901234567890"
	original, _ := new(big.Int).SetString(decimal, 10)
	clone := CloneBigInt(original)
	original.SetInt64(1)
	if got := clone.String(); got != decimal {
		t.Fatalf("CloneBigInt() = %s after source mutation, want %s", got, decimal)
	}

	encoded, err := MarshalBigIntJSON(clone)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(encoded), `"`+decimal+`"`; got != want {
		t.Fatalf("MarshalBigIntJSON() = %s, want %s", got, want)
	}
	for _, input := range [][]byte{encoded, []byte(decimal)} {
		decoded, err := UnmarshalBigIntJSON(input)
		if err != nil || decoded.Cmp(clone) != 0 {
			t.Fatalf("UnmarshalBigIntJSON(%s) = %v, %v", input, decoded, err)
		}
	}

	var generic any
	if err := json.Unmarshal(encoded, &generic); err != nil {
		t.Fatal(err)
	}
	if generic != decimal {
		t.Fatalf("generic JSON value = %#v, want exact decimal string", generic)
	}
}

func TestParseBigIntDecimalRejectsNonCanonicalText(t *testing.T) {
	t.Parallel()

	for _, input := range []string{"", "+1", "01", "-0", "1.0", "1e3", " 1"} {
		if _, err := ParseBigIntDecimal(input); err == nil {
			t.Fatalf("ParseBigIntDecimal(%q) succeeded", input)
		}
	}
	if got, err := ParseBigIntDecimal("-42"); err != nil || got.Int64() != -42 {
		t.Fatalf("ParseBigIntDecimal(-42) = %v, %v", got, err)
	}
}

func FuzzBigIntJSONRoundTrip(f *testing.F) {
	for _, seed := range []string{"0", "-1", "9007199254740992", "922337203685477580812345678901234567890", "01", "+1"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		value, err := ParseBigIntDecimal(input)
		if err != nil {
			return
		}
		encoded, err := MarshalBigIntJSON(value)
		if err != nil {
			t.Fatalf("MarshalBigIntJSON(%q): %v", input, err)
		}
		decoded, err := UnmarshalBigIntJSON(encoded)
		if err != nil {
			t.Fatalf("UnmarshalBigIntJSON(%s): %v", encoded, err)
		}
		if decoded.Cmp(value) != 0 {
			t.Fatalf("round trip = %s, want %s", decoded, value)
		}
	})
}

func TestBigIntEqualsDecimal(t *testing.T) {
	huge, _ := new(big.Int).SetString("123456789012345678901234567890", 10)
	for _, test := range []struct {
		value *big.Int
		text  string
		want  bool
	}{
		{big.NewInt(-3), "-3", true},
		{big.NewInt(3), "-3", false},
		{big.NewInt(0), "0", true},
		{huge, "123456789012345678901234567890", true},
		{huge, "123456789012345678901234567891", false},
		{big.NewInt(7), "123456789012345678901234567890", false},
		{huge, "7", false},
		{nil, "0", false},
		{big.NewInt(1), "+1", false},
		{big.NewInt(1), "01", false},
		{big.NewInt(0), "-0", false},
		{big.NewInt(0), "00", false},
		{big.NewInt(-1), "-01", false},
		{big.NewInt(0), "", false},
		{big.NewInt(0), "-", false},
		{big.NewInt(1), " 1", false},
		{huge, "+123456789012345678901234567890", false},
		{huge, "0123456789012345678901234567890", false},
		{big.NewInt(-7), "-7", true},
	} {
		if got := BigIntEqualsDecimal(test.value, test.text); got != test.want {
			t.Errorf("BigIntEqualsDecimal(%v, %s) = %t, want %t", test.value, test.text, got, test.want)
		}
	}
	small := big.NewInt(-3)
	if allocations := testing.AllocsPerRun(100, func() { BigIntEqualsDecimal(small, "-3") }); allocations != 0 {
		t.Errorf("an int64 comparison allocates %v times", allocations)
	}
}
