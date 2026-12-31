package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/awcullen/opcua/ua"
)

func TestReadRequestRejectsOversizedAsymmetricPadding(t *testing.T) {
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "padding-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	clientCert, err := x509.CreateCertificate(rand.Reader, template, template, &clientKey.PublicKey, clientKey)
	if err != nil {
		t.Fatal(err)
	}

	policy := new(ua.SecurityPolicyBasic256Sha256)
	plainTextBlockSize := serverKey.Size() - policy.RSAPaddingSize()
	fillerSize := 2*plainTextBlockSize - sequenceHeaderSize - 1 - clientKey.Size()

	var chunk []byte
	chunk = binary.LittleEndian.AppendUint32(chunk, ua.MessageTypeOpenFinal)
	chunk = binary.LittleEndian.AppendUint32(chunk, 0)
	chunk = binary.LittleEndian.AppendUint32(chunk, 0)
	for _, field := range [][]byte{[]byte(ua.SecurityPolicyURIBasic256Sha256), clientCert, make([]byte, 20)} {
		chunk = binary.LittleEndian.AppendUint32(chunk, uint32(len(field)))
		chunk = append(chunk, field...)
	}
	plainHeaderSize := len(chunk)
	binary.LittleEndian.PutUint32(chunk[4:], uint32(plainHeaderSize+2*serverKey.Size()))
	chunk = append(chunk, make([]byte, sequenceHeaderSize+fillerSize)...)
	chunk = append(chunk, 255)
	signature, err := policy.RSASign(clientKey, chunk)
	if err != nil {
		t.Fatal(err)
	}
	chunk = append(chunk, signature...)

	wire := append([]byte{}, chunk[:plainHeaderSize]...)
	for ii := plainHeaderSize; ii < len(chunk); ii += plainTextBlockSize {
		cipherText, err := policy.RSAEncrypt(&serverKey.PublicKey, chunk[ii:ii+plainTextBlockSize])
		if err != nil {
			t.Fatal(err)
		}
		wire = append(wire, cipherText...)
	}

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	srv := &Server{
		maxBufferSize:         defaultMaxBufferSize,
		localCertificate:      []byte{0},
		localPrivateKey:       serverKey,
		allowSecurityPolicies: map[string]bool{ua.SecurityPolicyURIBasic256Sha256: true},
		helloTimeout:          15 * time.Second,
	}
	ch := newServerSecureChannel(srv, serverConn, false)
	ch.receiveBuffer = make([]byte, ch.receiveBufferSize)

	go clientConn.Write(wire)

	if _, _, err := ch.readRequest(); err != ua.BadDecodingError {
		t.Fatalf("readRequest() error = %v, want %v", err, ua.BadDecodingError)
	}
}
