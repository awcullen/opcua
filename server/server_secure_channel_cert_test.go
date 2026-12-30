package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"github.com/djherbis/buffer"
)

func TestReadRequestRejectsNonRSAPeerCertificate(t *testing.T) {
	peerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "non-rsa-peer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	peerCert, err := x509.CreateCertificate(rand.Reader, template, template, &peerKey.PublicKey, peerKey)
	if err != nil {
		t.Fatal(err)
	}
	localKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	policyURI := ua.SecurityPolicyURIBasic256Sha256
	msg := new(bytes.Buffer)
	for _, v := range []uint32{ua.MessageTypeOpenFinal, 0, 0, uint32(len(policyURI))} {
		binary.Write(msg, binary.LittleEndian, v)
	}
	msg.WriteString(policyURI)
	binary.Write(msg, binary.LittleEndian, uint32(len(peerCert)))
	msg.Write(peerCert)
	binary.Write(msg, binary.LittleEndian, uint32(20))
	msg.Write(make([]byte, 20+256))
	chunk := msg.Bytes()
	binary.LittleEndian.PutUint32(chunk[4:8], uint32(len(chunk)))

	serverConn, peerConn := net.Pipe()
	defer serverConn.Close()
	defer peerConn.Close()
	serverConn.SetDeadline(time.Now().Add(5 * time.Second))
	go peerConn.Write(chunk)

	ch := &serverSecureChannel{
		conn:             serverConn,
		localCertificate: []byte{0},
		localPrivateKey:  localKey,
		receiveBuffer:    make([]byte, defaultMaxBufferSize),
		bufferPool:       buffer.NewMemPoolAt(int64(defaultMaxBufferSize)),
	}
	_, _, err = ch.readRequest()
	if err != ua.BadSecurityChecksFailed {
		t.Fatalf("readRequest() error = %v, want %v", err, ua.BadSecurityChecksFailed)
	}
}
