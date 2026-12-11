package connect

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/webrtc/v5"
)

var testChallenge = encode(make([]byte, challengeSize))

// sealAs signs msg as sender, after edit has changed the fields that a valid
// client would have set.
func sealAs(t *testing.T, sender *Client, to string, msg wireMessage, data any, edit func(*wireMessage)) string {
	t.Helper()
	var err error
	if msg.Data, err = json.Marshal(data); err != nil {
		t.Fatal(err)
	}
	msg.From, msg.To, msg.Challenge = sender.address, to, testChallenge
	if msg.Type != typeCandidate {
		msg.Ts, msg.Key = time.Now().Unix(), sender.publicKey
	}
	if edit != nil {
		edit(&msg)
	}
	wire, _, err := seal(sender.opts.PrivateKey, msg)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// TestOfferVerification checks that only a valid offer reaches AcceptConnection.
func TestOfferVerification(t *testing.T) {
	dialer := newTestClient(t, "http://relay.invalid", nil)
	other := newTestClient(t, "http://relay.invalid", nil)
	asked := ""
	answerer := newTestClient(t, "http://relay.invalid", nil,
		WithAcceptConnection(func(address string) bool { asked = address; return false }))

	tests := []struct {
		name   string
		edit   func(*wireMessage)
		tamper func(string) string
		ok     bool
	}{
		{name: "valid", ok: true},
		{name: "addressed to someone else", edit: func(m *wireMessage) { m.To = other.address }},
		{name: "another client's address", edit: func(m *wireMessage) { m.From = other.address }},
		{name: "another client's address and key", edit: func(m *wireMessage) { m.From, m.Key = other.address, other.publicKey }},
		{name: "stale", edit: func(m *wireMessage) { m.Ts -= 60 }},
		{name: "from the future", edit: func(m *wireMessage) { m.Ts += 60 }},
		{name: "short challenge", edit: func(m *wireMessage) { m.Challenge = "AAAA" }},
		{name: "unknown type", edit: func(m *wireMessage) { m.Type = "reoffer" }},
		{name: "modified after signing", tamper: func(s string) string { return s[:len(s)-1] + " }" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			asked = ""
			wire := sealAs(t, dialer, answerer.address, wireMessage{Type: typeOffer}, "sdp", tt.edit)
			if tt.tamper != nil {
				wire = tt.tamper(wire)
			}
			answerer.handleSSEMessage(t.Context(), wire)
			if got := asked == dialer.address; got != tt.ok {
				t.Fatalf("accepted = %v (asked about %q), want %v", got, asked, tt.ok)
			}
		})
	}
}

// TestSignatureContexts checks that a signature for one message type does not
// verify as another.
func TestSignatureContexts(t *testing.T) {
	c := newTestClient(t, "http://relay.invalid", nil)
	msg, err := parse(sealAs(t, c, c.address, wireMessage{Type: typeOffer}, "sdp", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := msg.verify(c.opts.PrivateKey.PublicKey()); err != nil {
		t.Fatal(err)
	}
	msg.Type = typeAnswer
	if msg.verify(c.opts.PrivateKey.PublicKey()) == nil {
		t.Fatal("offer signature verified as an answer")
	}
}

// TestCandidateBatchFitsRelay checks that a full candidate batch fits within
// the relay's 32 KiB body limit, with token and long candidate lines.
func TestCandidateBatchFitsRelay(t *testing.T) {
	c := newTestClient(t, "http://relay.invalid", nil)
	mid, idx, ufrag := "0", uint16(0), "abcd"
	line := "candidate:1234567890 1 udp 2130706431 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff 65535 typ srflx raddr 2001:db8:ffff:ffff:ffff:ffff:ffff:fffe rport 65535 generation 0 ufrag abcd network-id 9 network-cost 50"
	var batch []webrtc.ICECandidateInit
	size := 0
	for {
		cand := webrtc.ICECandidateInit{Candidate: line, SDPMid: &mid, SDPMLineIndex: &idx, UsernameFragment: &ufrag}
		if size+candidateSize(cand) > iceBatchMaxBytes {
			break
		}
		batch = append(batch, cand)
		size += candidateSize(cand)
	}
	wire := sealAs(t, c, c.address, wireMessage{Type: typeCandidate}, batch, nil)
	if len(wire) > 32<<10 {
		t.Fatalf("batch of %d candidates is %d bytes, over the relay limit", len(batch), len(wire))
	}
}

// TestSessionVerification checks messages sent to an existing session: bad ones
// close it, and ones that do not apply are ignored.
func TestSessionVerification(t *testing.T) {
	remote := newTestClient(t, "http://relay.invalid", nil)
	other := newTestClient(t, "http://relay.invalid", nil)
	remoteKey := remote.opts.PrivateKey.PublicKey()
	candidates := []webrtc.ICECandidateInit{}
	// signedByOther claims to come from remote but is signed with other's key.
	signedByOther := &Client{address: remote.address, publicKey: remote.publicKey, opts: other.opts}

	answer := func(hash string) wireMessage { return wireMessage{Type: typeAnswer, OfferHash: hash} }
	tests := []struct {
		name   string
		pinned *mldsa.PublicKey
		sender *Client
		msg    wireMessage
		data   any
		edit   func(*wireMessage)
		closed bool
	}{
		{"answer to a different offer", nil, remote, answer("wrong"), "sdp", nil, true},
		{"answer signed by another key", nil, signedByOther, answer("offer"), "sdp", nil, true},
		{"answer with another key", nil, signedByOther, answer("offer"), "sdp", func(m *wireMessage) { m.Key = other.publicKey }, true},
		{"stale answer", nil, remote, answer("offer"), "sdp", func(m *wireMessage) { m.Ts -= 60 }, true},
		{"second answer", remoteKey, remote, answer("offer"), "sdp", nil, false},
		{"answer for another challenge", nil, remote, answer("wrong"), "sdp", func(m *wireMessage) { m.Challenge = encode(append(make([]byte, 31), 1)) }, false},
		{"candidate", remoteKey, remote, wireMessage{Type: typeCandidate}, candidates, nil, false},
		{"candidate signed by another key", remoteKey, signedByOther, wireMessage{Type: typeCandidate}, candidates, nil, true},
		{"candidate before answer", nil, signedByOther, wireMessage{Type: typeCandidate}, candidates, nil, false},
		{"unknown type", remoteKey, remote, wireMessage{Type: "reoffer"}, "sdp", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestClient(t, "http://relay.invalid", nil)
			pc, _, err := c.makePC(t.Context(), remote.address, testChallenge, "")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			c.conns.Store(connKey{remote.address, testChallenge}, &connState{pc: pc, offerHash: "offer", remoteKey: tt.pinned})

			c.handleSSEMessage(t.Context(), sealAs(t, tt.sender, c.address, tt.msg, tt.data, tt.edit))
			if closed := connCount(c) == 0; closed != tt.closed {
				t.Fatalf("session closed = %v, want %v", closed, tt.closed)
			}
		})
	}
}

// TestDTLSDowngradeRejected checks that connections need both DTLS 1.3 and the
// post-quantum key exchange, even if the caller's SettingEngine asks for less.
func TestDTLSDowngradeRejected(t *testing.T) {
	tests := []struct {
		name string
		peer func(*webrtc.SettingEngine)
		want webrtc.PeerConnectionState
	}{
		{"default peer", func(*webrtc.SettingEngine) {}, webrtc.PeerConnectionStateConnected},
		{"DTLS 1.2 only", func(se *webrtc.SettingEngine) { se.SetDTLSMaxVersion(protocol.Version1_2) }, webrtc.PeerConnectionStateFailed},
		{"classical key exchange only", func(se *webrtc.SettingEngine) { se.SetDTLSEllipticCurves(elliptic.X25519) }, webrtc.PeerConnectionStateFailed},
	}
	for _, tt := range tests {
		for _, dials := range []bool{true, false} {
			name := tt.name + "/we answer"
			if dials {
				name = tt.name + "/we dial"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				ours := newTestClient(t, "http://relay.invalid", func(se *webrtc.SettingEngine) {
					se.SetDTLSMinVersion(protocol.Version1_2)
					se.SetDTLSEllipticCurves(elliptic.X25519)
				})
				se := webrtc.SettingEngine{}
				se.SetIncludeLoopbackCandidate(true)
				tt.peer(&se)
				ourPC, err := ours.api.NewPeerConnection(webrtc.Configuration{})
				if err != nil {
					t.Fatal(err)
				}
				defer ourPC.Close()
				peerPC, err := webrtc.NewAPI(webrtc.WithSettingEngine(se)).NewPeerConnection(webrtc.Configuration{})
				if err != nil {
					t.Fatal(err)
				}
				defer peerPC.Close()

				state := make(chan webrtc.PeerConnectionState, 8)
				ourPC.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
					if s == webrtc.PeerConnectionStateConnected || s == webrtc.PeerConnectionStateFailed {
						state <- s
					}
				})
				if dials {
					connectPCs(t, ourPC, peerPC)
				} else {
					connectPCs(t, peerPC, ourPC)
				}
				select {
				case got := <-state:
					if got != tt.want {
						t.Fatalf("state = %s, want %s", got, tt.want)
					}
				case <-time.After(45 * time.Second):
					// A handshake that never completes is also a rejection.
					if tt.want == webrtc.PeerConnectionStateConnected {
						t.Fatal("did not connect")
					}
				}
			})
		}
	}
}

// connectPCs exchanges complete, non-trickle SDPs between two PeerConnections.
func connectPCs(t *testing.T, offerer, answerer *webrtc.PeerConnection) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := offerer.CreateDataChannel("test", nil)
	must(err)
	offer, err := offerer.CreateOffer(nil)
	must(err)
	gathered := webrtc.GatheringCompletePromise(offerer)
	must(offerer.SetLocalDescription(offer))
	<-gathered
	must(answerer.SetRemoteDescription(*offerer.LocalDescription()))
	answer, err := answerer.CreateAnswer(nil)
	must(err)
	gathered = webrtc.GatheringCompletePromise(answerer)
	must(answerer.SetLocalDescription(answer))
	<-gathered
	must(offerer.SetRemoteDescription(*answerer.LocalDescription()))
}

// TestRemoteCloseReleasesConn checks that a clean close by the remote peer
// releases our side without waiting for ICE to time out.
func TestRemoteCloseReleasesConn(t *testing.T) {
	relay := newTestRelay(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	incoming := make(chan *webrtc.PeerConnection, 1)
	answerer := newTestClient(t, relay.URL, nil,
		WithAcceptConnection(func(string) bool { return true }),
		WithOnIncoming(func(pc *webrtc.PeerConnection, _ string) { incoming <- pc }))
	dialer := newTestClient(t, relay.URL, nil)
	go answerer.Listen(ctx)
	go dialer.Listen(ctx)
	waitListening(answerer)

	dialerPC, err := dialer.Dial(ctx, answerer.Address(), func(pc *webrtc.PeerConnection) {
		if _, err := pc.CreateDataChannel("test", nil); err != nil {
			t.Error(err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	pc := <-incoming
	waitFor(t, 10*time.Second, "connected", func() bool {
		return pc.ConnectionState() == webrtc.PeerConnectionStateConnected
	})
	var iceFailed atomic.Bool
	pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
		if s == webrtc.PeerConnectionStateFailed {
			iceFailed.Store(true)
		}
	})
	dialerPC.Close()
	waitFor(t, 5*time.Second, "conn released", func() bool { return connCount(answerer) == 0 })
	if iceFailed.Load() {
		t.Fatal("conn was only released after ICE timed out")
	}
}
