package ua_test

import (
	"bytes"
	"testing"

	"github.com/awcullen/opcua/ua"
)

func TestReadVariantNestingDepthIsBounded(t *testing.T) {
	var out ua.Variant

	shallow := append(bytes.Repeat([]byte{ua.VariantTypeVariant}, 10), ua.VariantTypeNull)
	dec := ua.NewBinaryDecoder(bytes.NewBuffer(shallow), ua.NewEncodingContext())
	if err := dec.ReadVariant(&out); err != nil {
		t.Fatalf("shallow nesting must still decode: %v", err)
	}

	cases := []struct {
		name  string
		bytes []byte
	}{
		{"Variant", bytes.Repeat([]byte{ua.VariantTypeVariant}, 1000)},
		{"DiagnosticInfo", append([]byte{ua.VariantTypeDiagnosticInfo}, bytes.Repeat([]byte{0x40}, 1000)...)},
	}
	for _, c := range cases {
		buf := bytes.NewBuffer(c.bytes)
		dec := ua.NewBinaryDecoder(buf, ua.NewEncodingContext())
		if err := dec.ReadVariant(&out); err == nil {
			t.Fatalf("%s: expected an error for 1000 nesting levels", c.name)
		}
		if buf.Len() == 0 {
			t.Fatalf("%s: decoder recursed through the whole input, nesting depth is not bounded", c.name)
		}
	}
}
