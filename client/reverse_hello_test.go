// Copyright 2021 Converter Systems LLC. All rights reserved.

package client_test

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/awcullen/opcua/client"
	"github.com/awcullen/opcua/ua"
)

// TestReverseHelloNoSecurity tests reading the 'ServerStatus' variable with no security.
func TestReverseHelloNoSecurity(t *testing.T) {
	ctx := context.Background()
	host, _ := os.Hostname()
	ln, err := client.Listen(":46011")
	if err != nil {
		t.Fatalf("Error listening. %s", err.Error())
	}
	defer ln.Close()
	ch, err := ln.Accept(
		fmt.Sprintf("opc.tcp://%s:46010", host),
		client.WithInsecureSkipVerify(), // skips verification of server certificate
	)
	if err != nil {
		t.Fatalf("Error opening client. %s", err.Error())
	}
	res, err := ch.Read(ctx, &ua.ReadRequest{
		NodesToRead: []ua.ReadValueID{{NodeID: ua.VariableIDServerServerStatusState, AttributeID: ua.AttributeIDValue}},
	})
	if err != nil {
		ch.Abort(ctx)
		t.Fatalf("read result: %v", err)
	}
	if res.Results[0].StatusCode.IsBad() {
		t.Fatalf("read value status code: %v", res.Results[0].StatusCode)
	}
	if err := ch.Close(ctx); err != nil {
		t.Fatalf("close result: %v", err)
	}
}

// TestReverseHelloWithSecurity tests reading the 'ServerStatus' variable with security.
func TestReverseHelloWithSecurity(t *testing.T) {
	ctx := context.Background()
	host, _ := os.Hostname()
	ln, err := client.Listen(":46011")
	if err != nil {
		t.Fatalf("Error listening. %s", err.Error())
	}
	defer ln.Close()
	ch, err := ln.Accept(
		fmt.Sprintf("opc.tcp://%s:46010", host),
		client.WithSecurityPolicyURI(ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt),
		client.WithClientCertificatePaths("./pki/client.crt", "./pki/client.key"),
		client.WithInsecureSkipVerify(), // skips verification of server certificate
	)
	if err != nil {
		t.Fatalf("Error opening client. %s", err.Error())
	}
	res, err := ch.Read(ctx, &ua.ReadRequest{
		NodesToRead: []ua.ReadValueID{{NodeID: ua.VariableIDServerServerStatusState, AttributeID: ua.AttributeIDValue}},
	})
	if err != nil {
		ch.Abort(ctx)
		t.Fatalf("read result: %v", err)
	}
	if res.Results[0].StatusCode.IsBad() {
		t.Fatalf("read value status code: %v", res.Results[0].StatusCode)
	}
	if err := ch.Close(ctx); err != nil {
		t.Fatalf("close result: %v", err)
	}
}
