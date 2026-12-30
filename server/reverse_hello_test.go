// Copyright 2021 Converter Systems LLC. All rights reserved.

package server_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awcullen/opcua/client"
	"github.com/awcullen/opcua/server"
	"github.com/awcullen/opcua/ua"
)

// TestWithClientURLsRejectsInvalidURL checks the client URL is validated.
func TestWithClientURLsRejectsInvalidURL(t *testing.T) {
	for _, u := range []string{"http://localhost:4840", "opc.tcp://localhost", "opc.tcp://:4840", "::"} {
		_, err := server.New(
			ua.ApplicationDescription{ApplicationURI: "urn:x", ApplicationType: ua.ApplicationTypeServer},
			"./pki/server.crt", "./pki/server.key", "opc.tcp://localhost:46012",
			server.WithClientURLs(u),
		)
		if err != ua.BadTCPEndpointURLInvalid {
			t.Errorf("WithClientURLs(%q): err = %v, want BadTCPEndpointURLInvalid", u, err)
		}
	}
}

// TestReverseHelloToAPeerThatIsNotAClientBacksOff points the server at a peer that
// speaks first and is not an OPC UA client (an SSH banner, as a mistyped port would
// find). Each socket fails to open a secure channel, so the server must back off
// rather than redial at once.
func TestReverseHelloToAPeerThatIsNotAClientBacksOff(t *testing.T) {
	ln, err := net.Listen("tcp", ":46011")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	time.Sleep(7 * time.Second)

	// backoff 1,2,4... , about four dials, in 7 second.
	if n := accepted.Load(); n > 4 {
		t.Fatalf("the server dialed a peer that is not a client %d times in 7s; want backoff (at most 4)", n)
	}
}

// TestReverseHelloToAQuietClientDoesNotBackOff points the server at a client that
// accepts each socket and closes it without requesting anything.
// That is not a failure: the server reconnects after the minimum
// delay, so the client gets a socket promptly when it wants one.
func TestReverseHelloToAQuietClientDoesNotBackOff(t *testing.T) {
	ctx := context.Background()
	ln, err := client.Listen(":46011")
	if err != nil {
		t.Fatalf("Error listening. %s", err.Error())
	}
	defer ln.Close()
	var accepted atomic.Int64
	go func() {
		for {
			ch, err := ln.Accept(
				fmt.Sprintf("opc.tcp://%s:%d", host, port),
				client.WithInsecureSkipVerify(), // skips verification of server certificate
			)
			if err != nil {
				return
			}
			accepted.Add(1)
			ch.Close(ctx)
		}
	}()
	time.Sleep(7 * time.Second)
	// with backoff, the server reconnects three or four times in 7s.
	// without backoff, the server reconnects 7 times in 7s.
	if n := accepted.Load(); n < 6 {
		t.Fatalf("the server reconnected to a quiet client %d times in 7s, did not reconnect enough times", n)
	}
}

// TestReverseHelloHoldsOneSocketPerClient points the server at a peer that sends a
// byte and then holds every socket open. The server must not open a second socket
// while the first is open.
func TestReverseHelloHoldsOneSocketPerClient(t *testing.T) {
	ln, err := net.Listen("tcp", ":46011")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var open atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			open.Add(1)
			go func() {
				defer open.Add(-1)
				defer conn.Close()
				conn.Write([]byte{0})
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	time.Sleep(7 * time.Second)
	if n := open.Load(); n != 1 {
		t.Fatalf("the server held %d sockets open to one client at once; want 1", n)
	}
}
