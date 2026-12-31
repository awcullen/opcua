package server

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/awcullen/opcua/ua"
	"github.com/djherbis/buffer"
)

func openFinalChunk(channelID uint32, policyURI string, cert []byte) []byte {
	le := binary.LittleEndian
	var b bytes.Buffer
	binary.Write(&b, le, ua.MessageTypeOpenFinal)
	binary.Write(&b, le, uint32(0))
	binary.Write(&b, le, channelID)
	binary.Write(&b, le, int32(len(policyURI)))
	b.WriteString(policyURI)
	if cert == nil {
		binary.Write(&b, le, int32(-1))
	} else {
		binary.Write(&b, le, int32(len(cert)))
		b.Write(cert)
	}
	binary.Write(&b, le, int32(-1))
	binary.Write(&b, le, uint32(1))
	binary.Write(&b, le, uint32(1))
	b.Write([]byte{0x00, 0x00})
	chunk := b.Bytes()
	le.PutUint32(chunk[4:8], uint32(len(chunk)))
	return chunk
}

func TestOpenFinalAfterOpenCannotChangeChannelIdentity(t *testing.T) {
	cases := []struct {
		name      string
		policyURI string
		policy    ua.SecurityPolicy
		mode      ua.MessageSecurityMode
		chunk     []byte
		want      ua.StatusCode
	}{
		{"policy downgrade on signed channel", ua.SecurityPolicyURIBasic256Sha256, new(ua.SecurityPolicyBasic256Sha256), ua.MessageSecurityModeSign, openFinalChunk(7, ua.SecurityPolicyURINone, nil), ua.BadSecurityPolicyRejected},
		{"wrong channel id", ua.SecurityPolicyURINone, new(ua.SecurityPolicyNone), ua.MessageSecurityModeNone, openFinalChunk(8, ua.SecurityPolicyURINone, nil), ua.BadTCPSecureChannelUnknown},
		{"replaced certificate", ua.SecurityPolicyURINone, new(ua.SecurityPolicyNone), ua.MessageSecurityModeNone, openFinalChunk(7, ua.SecurityPolicyURINone, []byte{9}), ua.BadSecurityChecksFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			srv := &Server{
				maxBufferSize:         defaultMaxBufferSize,
				localCertificate:      []byte{0},
				localPrivateKey:       nil,
				allowSecurityPolicies: map[string]bool{ua.SecurityPolicyURIBasic256Sha256: true},
				helloTimeout:          15 * time.Second,
			}
			ch := &serverSecureChannel{
				srv:               srv,
				conn:              local,
				channelID:         7,
				pendingTokenID:    1,
				tokenID:           1,
				securityPolicyURI: tc.policyURI,
				securityPolicy:    tc.policy,
				securityMode:      tc.mode,
				bufferPool:        buffer.NewMemPoolAt(int64(defaultMaxBufferSize)),
				receiveBuffer:     make([]byte, defaultMaxBufferSize),
			}
			go remote.Write(tc.chunk)
			_, _, err := ch.readRequest()
			if err != tc.want {
				t.Errorf("readRequest error = %v, want %v", err, tc.want)
			}
			if ch.securityPolicyURI != tc.policyURI {
				t.Errorf("securityPolicyURI changed to %q", ch.securityPolicyURI)
			}
		})
	}
}
