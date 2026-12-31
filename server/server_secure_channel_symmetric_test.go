// Copyright 2021 Converter Systems LLC. All rights reserved.

package server

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/awcullen/opcua/ua"
	"github.com/djherbis/buffer"
)

func TestReadRequestRejectsMalformedSymmetricChunk(t *testing.T) {
	policy := new(ua.SecurityPolicyBasic256Sha256)
	signingKey := make([]byte, policy.SymSignatureKeySize())
	iv := make([]byte, policy.SymEncryptionBlockSize())
	blockCipher, err := aes.NewCipher(make([]byte, policy.SymEncryptionKeySize()))
	if err != nil {
		t.Fatalf("Error creating cipher: %v", err)
	}

	newChunk := func(size int) []byte {
		chunk := make([]byte, size)
		binary.LittleEndian.PutUint32(chunk[0:], ua.MessageTypeFinal)
		binary.LittleEndian.PutUint32(chunk[4:], uint32(size))
		binary.LittleEndian.PutUint32(chunk[8:], 1)
		binary.LittleEndian.PutUint32(chunk[12:], 1)
		return chunk
	}

	oversizedPadding := newChunk(64)
	oversizedPadding[31] = 0xFF
	mac := policy.SymHMACFactory(signingKey)
	mac.Write(oversizedPadding[:32])
	copy(oversizedPadding[32:], mac.Sum(nil))
	cipher.NewCBCEncrypter(blockCipher, iv).CryptBlocks(oversizedPadding[16:], oversizedPadding[16:])

	cases := []struct {
		name  string
		mode  ua.MessageSecurityMode
		keyed bool
		chunk []byte
		want  ua.StatusCode
	}{
		{"signed chunk shorter than signature", ua.MessageSecurityModeSign, true, newChunk(16), ua.BadDecodingError},
		{"encrypted chunk shorter than signature", ua.MessageSecurityModeSignAndEncrypt, true, newChunk(16), ua.BadDecodingError},
		{"padding larger than chunk", ua.MessageSecurityModeSignAndEncrypt, true, oversizedPadding, ua.BadDecodingError},
		{"unsigned chunk shorter than policy signature", ua.MessageSecurityModeNone, false, newChunk(24), ua.BadDecodingError},
		{"token keys never installed", ua.MessageSecurityModeSign, false, newChunk(64), ua.BadSecureChannelTokenUnknown},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srvConn, cliConn := net.Pipe()
			defer srvConn.Close()
			defer cliConn.Close()
			srvConn.SetDeadline(time.Now().Add(5 * time.Second))
			cliConn.SetDeadline(time.Now().Add(5 * time.Second))

			ch := &serverSecureChannel{
				srv:               &Server{},
				conn:              srvConn,
				channelID:         1,
				tokenID:           1,
				securityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
				securityPolicy:    policy,
				securityMode:      tc.mode,
				receiveBuffer:     make([]byte, 8192),
				bufferPool:        buffer.NewMemPoolAt(8192),
			}
			if tc.keyed {
				ch.symVerifyHMAC = policy.SymHMACFactory(signingKey)
				ch.symDecryptingBlockCipher = blockCipher
				ch.remoteInitializationVector = iv
			}

			go cliConn.Write(tc.chunk)
			if _, _, err := ch.readRequest(); err != tc.want {
				t.Errorf("readRequest() error = %v, want %v", err, tc.want)
			}
		})
	}
}
