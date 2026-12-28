// Copyright 2021 Converter Systems LLC. All rights reserved.

package server

import (
	"bytes"
	"context"
	"net"
	"net/url"
	"time"

	"github.com/awcullen/opcua/ua"
	"github.com/jpillora/backoff"
)

var (
	// reverseConnectMinDelay is the wait before reconnecting after a failed connection.
	// It doubles after each consecutive failure, up to reverseConnectMaxDelay.
	reverseConnectMinDelay = 1 * time.Second
	reverseConnectMaxDelay = 30 * time.Second
)

// reverseConnect keeps one socket open to the client at clientURL, until the server is closed.
// See https://reference.opcfoundation.org/Core/Part6/v105/docs/7.1.3
//
// It holds at most one socket to the client at a time: the next one is opened only after the
// previous one closes. Before every dial it waits: the minimum delay after a socket that ended
// well, or a delay that doubles up to the maximum after a failure. A socket ended well when the
// client opened a secure channel on it, or sent nothing at all before it closed (a client that
// had no session to open). A failure is a dial that failed, or a peer that sent bytes that did not
// open a secure channel (a service on a mistyped port), which is backed off like an unreachable one.
func (srv *Server) reverseConnect(clientURL string) error {
	u, err := url.Parse(clientURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-srv.closing:
			cancel()
		case <-ctx.Done():
		}
	}()

	var dialer net.Dialer
	b := &backoff.Backoff{
		Min: reverseConnectMinDelay,
		Max: reverseConnectMaxDelay,
	}
	for {
		conn, err := dialer.DialContext(ctx, "tcp", u.Host)
		if err == nil {
			err = srv.serveReverseConnection(ctx, conn)
			if err == nil || err == ua.BadSecureChannelClosed {
				// the connection ended well: reset the backoff.
				b.Reset()
			}
		}
		select {
		case <-time.After(b.Duration()):
			continue
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// serveReverseConnection sends the ReverseHello and serves the connection until it closes.
// It returns nil when the connection ended well, or the error that ended it.
func (srv *Server) serveReverseConnection(ctx context.Context, conn net.Conn) error {
	err := srv.writeReverseHello(conn)
	if err != nil {
		conn.Close()
		return err
	}
	return srv.handleConnection(conn)
}

// writeReverseHello writes a ReverseHello message to the connection.
func (srv *Server) writeReverseHello(conn net.Conn) error {
	serverURI := srv.localDescription.ApplicationURI
	endpointURL := srv.endpointURL
	var buf bytes.Buffer
	enc := ua.NewBinaryEncoder(&buf, ua.NewEncodingContext())
	enc.WriteUInt32(ua.MessageTypeReverseHello)
	enc.WriteUInt32(uint32(16 + len(serverURI) + len(endpointURL)))
	enc.WriteString(serverURI)
	enc.WriteString(endpointURL)
	conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err := conn.Write(buf.Bytes())
	return err
}
