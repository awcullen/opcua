package server

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/awcullen/opcua/ua"
)

func TestOpenRejectsHelloWithUndersizedBuffers(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()

	hello := make([]byte, 32)
	binary.LittleEndian.PutUint32(hello[0:], ua.MessageTypeHello)
	binary.LittleEndian.PutUint32(hello[4:], 32)
	binary.LittleEndian.PutUint32(hello[8:], 0)      // protocol version
	binary.LittleEndian.PutUint32(hello[12:], 65535) // receive buffer size
	binary.LittleEndian.PutUint32(hello[16:], 0)     // send buffer size
	binary.LittleEndian.PutUint32(hello[20:], 0)     // max message size
	binary.LittleEndian.PutUint32(hello[24:], 0)     // max chunk count
	binary.LittleEndian.PutUint32(hello[28:], 0)     // endpoint URL length

	go func() {
		cliConn.Write(hello)
		io.Copy(io.Discard, cliConn)
	}()
	srv := &Server{
		maxBufferSize:         defaultMaxBufferSize,
		localCertificate:      []byte{0},
		localPrivateKey:       nil,
		allowSecurityPolicies: map[string]bool{ua.SecurityPolicyURIBasic256Sha256: true},
		helloTimeout:           15 * time.Second,
	}
	ch := newServerSecureChannel(srv, srvConn, false)

	if err := ch.Open(); err != ua.BadConnectionRejected {
		t.Fatalf("Open() = %v, want %v", err, ua.BadConnectionRejected)
	}
}
