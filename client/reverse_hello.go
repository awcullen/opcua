// Copyright 2021 Converter Systems LLC. All rights reserved.

package client

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"sort"
	"time"

	"github.com/awcullen/opcua/ua"
)

// A Listener is a network listener for the ReverseHello message of the opc.tcp protocol.
//
// Multiple goroutines may invoke methods on a Listener simultaneously.
type Listener interface {
	// Accept waits for a ReverseHello message from an OPC UA server at the specified endpoint URL, returning a secure channel with the given options.
	Accept(endpointURL string, opts ...Option) (*Client, error)

	// Close closes the listener.
	// Any blocked Accept operations will be unblocked and return errors.
	Close()
}

// Listen creates a Listener that accepts ReverseHello messages from a OPC UAserver.
//
// The address should be in the form ":port". Listen listens on all available
// IP addresses of the local system.
func Listen(address string) (Listener, error) {
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	listener := &listener{
		ln:             ln,
		acceptRequests: make(chan *acceptRequest, 4),
		pending:        make(map[string]*acceptRequest),
		reverseHellos:  make(chan *reverseHello, 4),
		closed:         make(chan struct{}),
	}
	// goroutine to receive reverse hello messages and match to accept requests.
	go func() {
		for {
			select {
			case op := <-listener.acceptRequests:
				// log.Printf("Listener received request for %s", op.endpointURL)
				listener.pending[op.endpointURL] = op
			case op := <-listener.reverseHellos:
				// log.Printf("Listener received ReverseHello from %s", op.endpointURL)
				if out, ok := listener.pending[op.endpointURL]; ok {
					// log.Printf("Listener matched request for %s", op.endpointURL)
					delete(listener.pending, op.endpointURL)
					out.result <- acceptResult{conn: op.conn, err: nil}
				} else {
					// log.Printf("Listener found no match for %s", op.endpointURL)
					op.conn.Close()
				}
			case <-listener.closed:
				// log.Printf("Listener closing")
				listener.acceptRequests = nil
				listener.reverseHellos = nil
				for _, out := range listener.pending {
					out.result <- acceptResult{conn: nil, err: fmt.Errorf("listener closed")}
				}
				return
			}
		}
	}()
	// goroutine to accept connections and read reverse hello messages.
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, endpointURL, err := readReverseHello(conn)
			if err != nil {
				conn.Close()
				continue
			}
			select {
			case listener.reverseHellos <- &reverseHello{
				endpointURL: endpointURL,
				conn:        conn,
			}:
			case <-listener.closed:
				conn.Close()
			}
		}
	}()
	return listener, nil
}

type listener struct {
	ln             net.Listener
	closed         chan struct{}
	reverseHellos  chan *reverseHello
	acceptRequests chan *acceptRequest
	pending        map[string]*acceptRequest
}

type reverseHello struct {
	endpointURL string
	conn        net.Conn
}

type acceptResult struct {
	conn net.Conn
	err  error
}

type acceptRequest struct {
	endpointURL string
	result      chan acceptResult
}

// Accept waits for a ReverseHello message from an OPC UA server at the specified endpoint URL, returning a secure channel with the given options.
func (ln *listener) Accept(endpointURL string, opts ...Option) (*Client, error) {
	if endpointURL == "" {
		return nil, ua.BadTCPEndpointURLInvalid
	}
	var conn net.Conn
	request := acceptRequest{endpointURL, make(chan acceptResult, 1)}
	select {
	case ln.acceptRequests <- &request:
	case <-ln.closed:
		return nil, fmt.Errorf("listener closed")
	}
	result := <-request.result
	if result.err != nil {
		return nil, result.err
	}
	conn = result.conn

	cli := &Client{
		endpointURL:       endpointURL,
		userIdentity:      ua.AnonymousIdentity{},
		applicationName:   "application",
		sessionTimeout:    defaultSessionTimeout,
		securityPolicyURI: ua.SecurityPolicyURIBestAvailable,
		timeoutHint:       defaultTimeoutHint,
		diagnosticsHint:   defaultDiagnosticsHint,
		requestedLifetime: defaultRequestedLifetime,
		connectTimeout:    defaultConnectTimeout,
		maxBufferSize:     defaultMaxBufferSize,
		maxMessageSize:    defaultMaxMessageSize,
		maxChunkCount:     defaultMaxChunkCount,
		trace:             false,
	}

	// apply each option to the client.
	for _, opt := range opts {
		if err := opt(cli); err != nil {
			return nil, err
		}
	}

	// get endpoints from discovery url
	req := &ua.GetEndpointsRequest{
		EndpointURL: endpointURL,
		ProfileURIs: []string{ua.TransportProfileURIUaTcpTransport},
	}

	ch := newClientSecureChannel(
		conn,
		ua.ApplicationDescription{
			ApplicationName: ua.LocalizedText{Text: "DiscoveryClient"},
			ApplicationType: ua.ApplicationTypeClient,
		},
		nil,
		nil,
		endpointURL,
		ua.SecurityPolicyURINone,
		ua.MessageSecurityModeNone,
		nil,
		defaultConnectTimeout,
		"",
		"",
		"",
		"",
		"",
		false,
		false,
		false,
		false,
		defaultTimeoutHint,
		defaultDiagnosticsHint,
		defaultRequestedLifetime,
		defaultMaxBufferSize,
		defaultMaxMessageSize,
		defaultMaxChunkCount,
		false,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	err := ch.Open(ctx)
	if err != nil {
		return nil, err
	}
	res, err := ch.GetEndpoints(ctx, req)
	if err != nil {
		ch.Abort(ctx)
		return nil, err
	}
	err = ch.Close(ctx)
	if err != nil {
		ch.Abort(ctx)
		return nil, err
	}

	// order endpoints by decreasing security level.
	var orderedEndpoints = res.Endpoints
	sort.Slice(orderedEndpoints, func(i, j int) bool {
		return orderedEndpoints[i].SecurityLevel > orderedEndpoints[j].SecurityLevel
	})

	// if client certificate is not set then limit secuity policy to none
	securityPolicyURI := cli.securityPolicyURI
	securityMode := cli.securityMode
	if securityPolicyURI == ua.SecurityPolicyURIBestAvailable && len(cli.localCertificate) == 0 {
		securityPolicyURI = ua.SecurityPolicyURINone
		securityMode = ua.MessageSecurityModeNone
	}

	// select first endpoint with matching policy uri and security mode.
	var selectedEndpoint *ua.EndpointDescription
	for _, e := range orderedEndpoints {
		// filter out unsupported policy uri
		switch e.SecurityPolicyURI {
		case ua.SecurityPolicyURINone, ua.SecurityPolicyURIBasic128Rsa15,
			ua.SecurityPolicyURIBasic256, ua.SecurityPolicyURIBasic256Sha256,
			ua.SecurityPolicyURIAes128Sha256RsaOaep, ua.SecurityPolicyURIAes256Sha256RsaPss:
		default:
			continue
		}
		// if policy uri is a match
		if (securityPolicyURI == "" || e.SecurityPolicyURI == securityPolicyURI) &&
			(securityMode == ua.MessageSecurityModeInvalid || e.SecurityMode == securityMode) {
			selectedEndpoint = &e
			break
		}
	}
	if selectedEndpoint == nil {
		return nil, ua.BadSecurityPolicyRejected
	}

	cli.securityPolicyURI = selectedEndpoint.SecurityPolicyURI
	cli.securityMode = selectedEndpoint.SecurityMode
	cli.serverCertificate = []byte(selectedEndpoint.ServerCertificate)
	cli.userTokenPolicies = selectedEndpoint.UserIdentityTokens

	cli.localDescription = ua.ApplicationDescription{
		ApplicationName: ua.LocalizedText{Text: cli.applicationName},
		ApplicationType: ua.ApplicationTypeClient,
		ApplicationURI:  fmt.Sprintf("urn:%s:%s", host, cli.applicationName),
	}

	if len(cli.localCertificate) > 0 {
		// if cert has URI then update local description
		if crts, err := x509.ParseCertificates(cli.localCertificate); err == nil && len(crts) > 0 {
			if len(crts[0].URIs) > 0 {
				cli.localDescription.ApplicationURI = crts[0].URIs[0].String()
			}
		}
	}

	// open second secure channel.
	request = acceptRequest{endpointURL, make(chan acceptResult, 1)}
	ln.acceptRequests <- &request
	result = <-request.result
	if result.err != nil {
		return nil, result.err
	}
	conn = result.conn

	cli.channel = newClientSecureChannel(
		conn,
		cli.localDescription,
		cli.localCertificate,
		cli.localPrivateKey,
		endpointURL,
		cli.securityPolicyURI,
		cli.securityMode,
		cli.serverCertificate,
		cli.connectTimeout,
		cli.trustedCertsPath,
		cli.trustedCRLsPath,
		cli.issuerCertsPath,
		cli.issuerCRLsPath,
		cli.rejectedCertsPath,
		cli.suppressHostNameInvalid,
		cli.suppressCertificateExpired,
		cli.suppressCertificateChainIncomplete,
		cli.suppressCertificateRevocationUnknown,
		cli.timeoutHint,
		cli.diagnosticsHint,
		cli.requestedLifetime,
		cli.maxBufferSize,
		cli.maxMessageSize,
		cli.maxChunkCount,
		cli.trace)

	// open session and read the namespace table
	if err := cli.open(ctx); err != nil {
		cli.Abort(ctx)
		return nil, err
	}

	return cli, nil
}

// Close closes the listener.
// Any blocked Accept operations will be unblocked and return errors.
func (ln *listener) Close() {
	close(ln.closed)
	ln.ln.Close()
}

// maxReverseHelloLength limits the ReverseHello message: ServerUri and EndpointUrl are each at most 4096 bytes.
const maxReverseHelloLength = 8 + 4 + 4096 + 4 + 4096

// ReadReverseHello reads the ReverseHello message that a server sends first on a reverse connection.
func readReverseHello(conn net.Conn) (serverURI, endpointURL string, err error) {
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	var header [8]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return "", "", err
	}
	ec := ua.NewEncodingContext()
	dec := ua.NewBinaryDecoder(bytes.NewReader(header[:]), ec)
	var msgType, msgLen uint32
	if err := dec.ReadUInt32(&msgType); err != nil {
		return "", "", err
	}
	if err := dec.ReadUInt32(&msgLen); err != nil {
		return "", "", err
	}
	if msgType != ua.MessageTypeReverseHello || msgLen < 16 || msgLen > maxReverseHelloLength {
		return "", "", ua.BadTCPMessageTypeInvalid
	}
	body := make([]byte, msgLen-8)
	if _, err := io.ReadFull(conn, body); err != nil {
		return "", "", err
	}
	dec = ua.NewBinaryDecoder(bytes.NewReader(body), ec)
	if err := dec.ReadString(&serverURI); err != nil {
		return "", "", err
	}
	if err := dec.ReadString(&endpointURL); err != nil {
		return "", "", err
	}
	return serverURI, endpointURL, nil
}
