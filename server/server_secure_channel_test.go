package server

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/awcullen/opcua/ua"
	"github.com/djherbis/buffer"
)

func TestOpenRejectsHelloWithUndersizedBuffers(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()

	hello := make([]byte, 32)
	binary.LittleEndian.PutUint32(hello[0:], ua.MessageTypeHello)
	binary.LittleEndian.PutUint32(hello[4:], 32)
	binary.LittleEndian.PutUint32(hello[12:], 65535)
	go func() {
		cliConn.Write(hello)
		io.Copy(io.Discard, cliConn)
	}()

	ch := &serverSecureChannel{
		conn:              srvConn,
		receiveBufferSize: defaultMaxBufferSize,
		sendBufferSize:    defaultMaxBufferSize,
		bytesPool:         sync.Pool{New: func() any { s := make([]byte, defaultMaxBufferSize); return &s }},
		bufferPool:        buffer.NewMemPoolAt(int64(defaultMaxBufferSize)),
		tokenExpiration:   time.Now().Add(5 * time.Second),
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Open panicked on Hello with SendBufferSize 0: %v", r)
		}
	}()
	if err := ch.Open(); err != ua.BadConnectionRejected {
		t.Fatalf("Open() = %v, want %v", err, ua.BadConnectionRejected)
	}
}
