package ua_test

import (
	"bytes"
	"runtime"
	"testing"

	"github.com/awcullen/opcua/ua"
	"gotest.tools/assert"
)

func TestReadDiagnosticInfo(t *testing.T) {
	in := []byte{
		0x7f,
		0x01, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x00, 0x00,
		0x03, 0x00, 0x00, 0x00,
		0x04, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x00, 0x00, 0x61, 0x62,
		0x00, 0x00, 0x00, 0x80,
		0x01,
		0x05, 0x00, 0x00, 0x00,
	}
	dec := ua.NewBinaryDecoder(bytes.NewReader(in), ua.NewEncodingContext())
	var out ua.DiagnosticInfo
	if err := dec.ReadDiagnosticInfo(&out); err != nil {
		t.Fatal(err)
	}
	symbolicID, namespaceURI, locale, localizedText := int32(1), int32(2), int32(3), int32(4)
	additionalInfo := "ab"
	innerStatusCode := ua.StatusCode(0x80000000)
	innerSymbolicID := int32(5)
	assert.DeepEqual(t, out, ua.DiagnosticInfo{
		SymbolicID:          &symbolicID,
		NamespaceURI:        &namespaceURI,
		Locale:              &locale,
		LocalizedText:       &localizedText,
		AdditionalInfo:      &additionalInfo,
		InnerStatusCode:     &innerStatusCode,
		InnerDiagnosticInfo: &ua.DiagnosticInfo{SymbolicID: &innerSymbolicID},
	})

	nested := append(bytes.Repeat([]byte{0x40}, 100000), 0x00)
	dec = ua.NewBinaryDecoder(bytes.NewReader(nested), ua.NewEncodingContext())
	if err := dec.ReadDiagnosticInfo(&out); err == nil {
		t.Fatal("expected an error for deeply nested DiagnosticInfo")
	}
}

func TestDecodeLengthPrefixDoesNotSizeAllocation(t *testing.T) {
	cases := []struct {
		name string
		read func(dec *ua.BinaryDecoder) error
	}{
		{"String", func(dec *ua.BinaryDecoder) error {
			var v string
			return dec.ReadString(&v)
		}},
		{"ByteString", func(dec *ua.BinaryDecoder) error {
			var v ua.ByteString
			return dec.ReadByteString(&v)
		}},
		{"ByteArray", func(dec *ua.BinaryDecoder) error {
			var v []byte
			return dec.ReadByteArray(&v)
		}},
		{"Int32Array", func(dec *ua.BinaryDecoder) error {
			var v []int32
			return dec.ReadInt32Array(&v)
		}},
		{"StringArray", func(dec *ua.BinaryDecoder) error {
			var v []string
			return dec.ReadStringArray(&v)
		}},
		{"Slice", func(dec *ua.BinaryDecoder) error {
			var v []uint32
			return dec.Decode(&v)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			claims4MiBElements := []byte{0x00, 0x00, 0x40, 0x00}
			dec := ua.NewBinaryDecoder(bytes.NewReader(claims4MiBElements), ua.NewEncodingContext())
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			err := c.read(dec)
			runtime.ReadMemStats(&after)
			if err == nil {
				t.Fatal("expected an error for a truncated body")
			}
			if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
				t.Fatalf("allocated %d bytes decoding a 4 byte input", n)
			}
		})
	}
}

func TestDecodeGrowsPastPreallocation(t *testing.T) {
	bs := make([]byte, 300_000)
	for i := range bs {
		bs[i] = byte('a' + i%23)
	}
	ints := make([]int32, 20_000)
	for i := range ints {
		ints[i] = int32(i)
	}
	buf := &bytes.Buffer{}
	enc := ua.NewBinaryEncoder(buf, ua.NewEncodingContext())
	if err := enc.WriteByteArray(bs); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteString(string(bs)); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteInt32Array(ints); err != nil {
		t.Fatal(err)
	}
	if err := enc.WriteInt32Array(ints); err != nil {
		t.Fatal(err)
	}

	dec := ua.NewBinaryDecoder(buf, ua.NewEncodingContext())
	var outBytes []byte
	if err := dec.ReadByteArray(&outBytes); err != nil {
		t.Fatal(err)
	}
	assert.DeepEqual(t, outBytes, bs)
	var outString string
	if err := dec.ReadString(&outString); err != nil {
		t.Fatal(err)
	}
	assert.DeepEqual(t, outString, string(bs))
	var outInts []int32
	if err := dec.ReadInt32Array(&outInts); err != nil {
		t.Fatal(err)
	}
	assert.DeepEqual(t, outInts, ints)
	var outSlice []int32
	if err := dec.Decode(&outSlice); err != nil {
		t.Fatal(err)
	}
	assert.DeepEqual(t, outSlice, ints)
}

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