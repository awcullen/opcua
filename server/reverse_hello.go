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

const (
	// reverseConnectMinDelay is the wait before reconnecting.
	// It doubles after each consecutive failure, up to reverseConnectMaxDelay.
	reverseConnectMinDelay = 500 * time.Millisecond
	reverseConnectMaxDelay = 20 * time.Second
)

// sendReverseHello keeps one socket open to the client at clientURL, until the server is closed.
// See https://reference.opcfoundation.org/Core/Part6/v105/docs/7.1.3
//
// It holds at most one socket to the client at a time: the next one is opened only after the
// previous one closes. Before every dial it waits: the minimum delay after a socket that ended
// well, or a delay that doubles up to the maximum after a failure. A socket ended well when the
// client opened a secure channel on it. A failure is a dial that failed, or a peer that sent bytes that did not
// open a secure channel (a service on a mistyped port), which is backed off like an unreachable one.
func (srv *Server) sendReverseHello(clientURL string) error {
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
			err := srv.writeReverseHello(conn)
			if err == nil {
				ch := newServerSecureChannel(srv, conn, srv.trace)
				err = ch.Open()
				if err == nil {
					// opened a secure channel: reset the backoff.
					b.Reset()
					srv.requestWorker(ch)
				}
			}
			conn.Close()
		}
		select {
		case <-time.After(b.Duration()):
			continue
		case <-ctx.Done():
			return ctx.Err()
		}
	}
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
