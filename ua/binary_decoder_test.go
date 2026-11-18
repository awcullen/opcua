package ua_test

import (
	"bytes"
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
