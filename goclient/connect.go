// Package connect implements a WebRTC signaling client that works with the
// connect relay server. It handles:
//   - Authenticated SSE subscription (ML-DSA signed timestamp)
//   - Offer/answer/ICE exchange via signed relay messages
//
// The server is treated as an untrusted pipe. All message authenticity is
// verified client-side via ML-DSA-87 signatures before any SDP is applied.
// Clients are addressed by the SHA-256 hash of their public key. Offers and
// answers carry the full key, which is pinned for that session only.
// Auth is proven during the SDP exchange: the dialer generates a random
// challenge included in the offer, and all subsequent messages are signed over
// the challenge. Any verification failure closes the PeerConnection.
package connect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	mathrand "math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/webrtc/v5"
)

const (
	_ReconnectBaseMS  = 1_000
	_ReconnectMaxMS   = 30_000
	_DefaultServerURL = "https://connect.peerwave.ai"

	challengeSize = 32

	SignalInboundSSE   SignalDirection = "inbound-sse"
	SignalOutboundPOST SignalDirection = "outbound-post"
)

// defaultConfiguration uses two independent STUN providers: if one is
// unreachable or its port is blocked, server-reflexive candidates still come
// from the other. Cloudflare listens on the standard port 3478 and resolves
// over IPv6. pion gathers udp4 and udp6 by default.
var defaultConfiguration = webrtc.Configuration{
	ICEServers: []webrtc.ICEServer{
		{URLs: []string{"stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"}},
	},
}

// connCleanupInterval is how often Listen sweeps conns for dead PeerConnections. A var so tests can shorten it.
var connCleanupInterval = 5 * time.Second

// iceRetryDelays are the waits before each ICE candidate POST retry. A lost
// candidate can be the only pair that would have connected, and a POST can
// fail transiently (for example a 404 while the peer's listener is still
// propagating across nodes).
var iceRetryDelays = []time.Duration{250 * time.Millisecond, time.Second}

// iceBatchWindow is how long a candidate trickled after release waits for
// others to share its message. Each message costs a 4.6 KB signature and a
// relay round trip, so a short wait usually saves both. A var so tests can
// change it.
var iceBatchWindow = 50 * time.Millisecond

// iceBatchMaxBytes caps the JSON size of the candidates in one message. The
// relay rejects bodies over 32 KiB, and the base64 signature (6170 bytes) and
// the rest of the envelope (about 250 bytes) take part of that.
const iceBatchMaxBytes = 24 << 10

// options configures a Client.
type options struct {
	ServerURL     string
	Configuration webrtc.Configuration
	SettingEngine *webrtc.SettingEngine
	PrivateKey    *mldsa.PrivateKey
	// AcceptConnection is called after offer signature and timestamp verification,
	// before a PeerConnection is created or an answer sent. Return false to silently
	// drop the offer — no response is sent to the dialer, to avoid leaking whether
	// the key is active. If nil, all offers are denied.
	AcceptConnection func(remoteAddress string) bool
	// OnIncoming is called when an incoming offer has been verified and accepted,
	// before the answer is sent. Wire OnDataChannel and media track handlers here.
	// The PC may still be closed if a subsequent ICE candidate fails auth.
	// While Listen runs, the library also closes the PC once it fails or the
	// remote closes it, which releases its ICE, DTLS and SCTP resources.
	OnIncoming func(pc *webrtc.PeerConnection, remoteAddress string)
	// OnSignal observes every raw signaling payload sent or received by this
	// client. It is informational only; callbacks cannot mutate or drop messages.
	OnSignal func(SignalEvent)
}

// Option is a functional option for configuring a Client.
type Option func(*options)

// WithServerURL sets the relay server URL.
func WithServerURL(url string) Option {
	return func(o *options) {
		if url != "" {
			o.ServerURL = url
		}
	}
}

// WithConfiguration sets the WebRTC configuration (ICE servers, etc.).
func WithConfiguration(cfg webrtc.Configuration) Option {
	return func(o *options) { o.Configuration = cfg }
}

// WithSettingEngine sets the pion SettingEngine for advanced WebRTC tuning.
// The DTLS version and key exchange group are always overridden: connections
// require DTLS 1.3 with X25519MLKEM768.
func WithSettingEngine(se *webrtc.SettingEngine) Option {
	return func(o *options) { o.SettingEngine = se }
}

// WithPrivateKey sets the ML-DSA-87 private key. If not set, one is generated.
func WithPrivateKey(key *mldsa.PrivateKey) Option {
	return func(o *options) { o.PrivateKey = key }
}

// WithAcceptConnection sets the callback that decides whether to accept an
// incoming offer. Return false to silently drop. If not set, all offers are
// denied.
func WithAcceptConnection(fn func(remoteAddress string) bool) Option {
	return func(o *options) { o.AcceptConnection = fn }
}

// WithOnIncoming sets the callback invoked when an incoming offer is verified
// and accepted, before the answer is sent.
func WithOnIncoming(fn func(pc *webrtc.PeerConnection, remoteAddress string)) Option {
	return func(o *options) { o.OnIncoming = fn }
}

// WithOnSignal sets a passive observer for every raw signaling payload sent or
// received. It is informational only; the callback cannot mutate or drop
// messages.
func WithOnSignal(fn func(SignalEvent)) Option {
	return func(o *options) { o.OnSignal = fn }
}

// SignalDirection identifies where a signaling payload was observed.
type SignalDirection string

// SignalEvent is a passive observation of one wire payload.
type SignalEvent struct {
	Direction     SignalDirection
	RemoteAddress string
	Payload       string
}

// redirectCacheTransport is an http.RoundTripper that caches 308 redirect
// responses. On a cache hit it returns a synthetic 308 without a network
// round-trip; http.Client's built-in redirect logic then follows it directly
// to the node, skipping the entry-node hop entirely.
type redirectCacheTransport struct {
	mu    sync.RWMutex
	cache map[string]redirectEntry
}

type redirectEntry struct {
	location  string
	expiresAt time.Time
}

func (t *redirectCacheTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	key := req.URL.String()

	t.mu.RLock()
	entry, ok := t.cache[key]
	t.mu.RUnlock()

	if ok && time.Now().Before(entry.expiresAt) {
		log.Printf("[signaling] redirect cache hit: %s → %s", key, entry.location)
		return &http.Response{
			StatusCode: http.StatusPermanentRedirect,
			Header:     http.Header{"Location": []string{entry.location}},
			Body:       http.NoBody,
		}, nil
	}

	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusPermanentRedirect {
		return resp, err
	}

	// Cache the redirect using the TTL from Cache-Control: max-age=N.
	location := resp.Header.Get("Location")
	if maxAge := parseMaxAge(resp.Header.Get("Cache-Control")); location != "" && maxAge > 0 {
		t.mu.Lock()
		t.cache[key] = redirectEntry{location: location, expiresAt: time.Now().Add(maxAge)}
		t.mu.Unlock()
	}
	return resp, nil
}

// parseMaxAge extracts the max-age seconds from a Cache-Control header value.
func parseMaxAge(cc string) time.Duration {
	for _, part := range strings.Split(cc, ",") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(part), "max-age="); ok {
			if n, err := strconv.Atoi(after); err == nil && n > 0 {
				return time.Duration(n) * time.Second
			}
		}
	}
	return 0
}

// connKey is the composite key for the conns map. Including the challenge
// allows a single remote address to have multiple simultaneous connections.
type connKey struct {
	address   string
	challenge string
}

// Client connects to the relay server and manages WebRTC peer connections.
type Client struct {
	api        *webrtc.API
	address    string
	publicKey  string // base64url, sent in offers and answers
	opts       options
	httpClient *http.Client
	conns      sync.Map     // connKey → *connState
	nodeToken  atomic.Value // string; set from raw token data line on SSE connect
	// sseGate is held while there is no active SSE connection with a token.
	// Listen locks it before the reconnect loop and connectSSE unlocks it after
	// storing the token. connectSSE re-locks before returning so the next
	// reconnect starts gated. Dial callers acquire+release to wait for an
	// active connection.
	sseGate sync.Mutex
}

func (c *Client) getNodeToken() string {
	v := c.nodeToken.Load()
	if v == nil {
		return ""
	}
	return v.(string)
}

// connState holds per-connection state.
//
// For outbound connections (created by Dial): authDone is a buffered channel
// that receives nil on successful auth or an error on failure; offerHash is the
// hash of the sent offer, which the answer must echo. remoteKey is nil until the
// answer is verified.
//
// For inbound connections (created by handleOffer): authDone and offerHash are
// zero; no goroutine is waiting on auth.
//
// remoteKey is the peer's public key, pinned for this session. After the state
// is stored in conns, only the SSE read loop accesses it.
type connState struct {
	pc        *webrtc.PeerConnection
	authDone  chan error // buffered(1); nil for inbound connections
	offerHash string
	remoteKey *mldsa.PublicKey
}

// sendAuth signals the auth channel if set. Non-blocking: if a prior signal
// was already sent (e.g. timeout fired before auth completed), this is a no-op.
func sendAuth(ch chan error, err error) {
	if ch == nil {
		return
	}
	select {
	case ch <- err:
	default:
	}
}

// Address returns the address identifying this client on the relay: the
// base64url-encoded SHA-256 hash of its public key. Share this so others can
// reach you via Dial.
func (c *Client) Address() string { return c.address }

// New creates a Client. Call Listen to start receiving incoming connections.
func New(optFuncs ...Option) (*Client, error) {
	opts := options{
		ServerURL:     _DefaultServerURL,
		Configuration: defaultConfiguration,
	}
	for _, fn := range optFuncs {
		fn(&opts)
	}

	if opts.PrivateKey == nil {
		privKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, fmt.Errorf("generating key pair: %w", err)
		}
		opts.PrivateKey = privKey
	}
	publicKey := opts.PrivateKey.PublicKey()
	if publicKey.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("private key must be ML-DSA-87, got %s", publicKey.Parameters())
	}
	opts.ServerURL = strings.TrimRight(opts.ServerURL, "/")

	var se webrtc.SettingEngine
	if opts.SettingEngine != nil {
		se = *opts.SettingEngine
	}
	se.SetDTLSMinVersion(protocol.Version1_3)
	se.SetDTLSMaxVersion(protocol.Version1_3)
	se.SetDTLSEllipticCurves(elliptic.X25519MLKEM768)

	c := &Client{
		api:       webrtc.NewAPI(webrtc.WithSettingEngine(se)),
		address:   addressOf(publicKey.Bytes()),
		publicKey: encode(publicKey.Bytes()),
		opts:      opts,
		httpClient: &http.Client{
			Transport: &redirectCacheTransport{cache: make(map[string]redirectEntry)},
		},
	}
	c.sseGate.Lock() // held until connectSSE receives the first token
	return c, nil
}

// Dial opens a connection to the peer identified by remoteAddress.
// setup is called before the offer is created; add data channels, media tracks,
// and event handlers there. Dial returns after a verified answer is applied;
// the returned PC may still be ICE/DTLS connecting. Use context.WithTimeout
// to limit how long Dial waits for an authenticated answer.
func (c *Client) Dial(ctx context.Context, remoteAddress string, setup func(*webrtc.PeerConnection)) (*webrtc.PeerConnection, error) {
	if setup == nil {
		return nil, fmt.Errorf("a data channel or media track must be set up")
	}

	// Wait for an active SSE connection with a token before dialing.
	// sseGate starts locked and connectSSE unlocks it once the token is stored.
	c.sseGate.Lock()
	//nolint:SA2001
	c.sseGate.Unlock()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	challengeBytes := make([]byte, challengeSize)
	rand.Read(challengeBytes) // never fails
	challenge := encode(challengeBytes)

	pc, releaseICE, err := c.makePC(ctx, remoteAddress, challenge, "")
	if err != nil {
		return nil, err
	}

	setup(pc)

	offerDesc, err := pc.CreateOffer(nil)
	if err != nil {
		pc.Close()
		return nil, err
	}
	if err := pc.SetLocalDescription(offerDesc); err != nil {
		pc.Close()
		return nil, err
	}
	desc := pc.LocalDescription()
	if desc == nil {
		pc.Close()
		return nil, fmt.Errorf("no local description after creating offer")
	}

	offer, offerHash, err := c.sealOffer(remoteAddress, desc.SDP, challenge)
	if err != nil {
		pc.Close()
		return nil, err
	}

	// Store in conns before posting the offer, so that when the answer arrives
	// on the SSE stream it can be verified immediately.
	key := connKey{remoteAddress, challenge}
	state := &connState{pc: pc, authDone: make(chan error, 1), offerHash: offerHash}
	c.conns.Store(key, state)

	if err := c.post(ctx, remoteAddress, offer, ""); err != nil {
		c.closeConnWithError(key, state, err)
		return nil, err
	}
	releaseICE()

	select {
	case err := <-state.authDone:
		if err != nil {
			return nil, err
		}
		return pc, nil
	case <-ctx.Done():
		err := ctx.Err()
		c.closeConnWithError(key, state, err)
		return nil, err
	}
}

// Close closes all peer connections. Cancel the context passed to Listen to
// stop the SSE loop.
func (c *Client) Close() {
	c.conns.Range(func(_, v any) bool {
		state := v.(*connState)
		sendAuth(state.authDone, fmt.Errorf("client closed"))
		state.pc.Close()
		return true
	})
	c.conns.Clear()
}

func (c *Client) closeConn(key connKey, state *connState) {
	state.pc.Close()
	c.conns.Delete(key)
}

func (c *Client) closeConnWithError(key connKey, state *connState, err error) {
	sendAuth(state.authDone, err)
	c.closeConn(key, state)
}

// makePC creates a new PeerConnection and buffers ICE candidates until
// releaseICE is called. Call releaseICE after the local description is set
// and the offer/answer is sent to the remote peer. dialerToken is included
// as ?t=<token> on outgoing ICE POST requests to route to the remote node.
//
// Every candidate message carries a full ML-DSA-87 signature, so candidates
// are batched: everything gathered before release goes out together, and
// candidates trickled after release wait up to iceBatchWindow for others to
// share their message. A batch is closed early when it would pass
// iceBatchMaxBytes, so no message exceeds the relay's body limit.
func (c *Client) makePC(ctx context.Context, remoteAddress, challenge, dialerToken string) (*webrtc.PeerConnection, func(), error) {
	pc, err := c.api.NewPeerConnection(c.opts.Configuration)
	if err != nil {
		return nil, nil, fmt.Errorf("creating peer connection: %w", err)
	}

	var (
		mu         sync.Mutex
		released   bool
		full       [][]webrtc.ICECandidateInit // closed batches
		batch      []webrtc.ICECandidateInit   // open batch
		batchBytes int
		timer      *time.Timer // pending flush of the open batch, after release
	)

	// send posts candidates together under one signature. It runs in its own goroutine so retry waits never block the SSE read
	// loop or pion's candidate callback. Candidate order does not matter.
	send := func(candidates []webrtc.ICECandidateInit) {
		go func() {
			for attempt := 0; ; attempt++ {
				err := c.postCandidates(ctx, remoteAddress, candidates, challenge, dialerToken)
				if err == nil || attempt >= len(iceRetryDelays) {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(iceRetryDelays[attempt]):
				}
				if pc.ConnectionState() == webrtc.PeerConnectionStateClosed {
					return
				}
			}
		}()
	}

	// flush sends every batch. mu must be held.
	flush := func() {
		if timer != nil {
			timer.Stop()
			timer = nil
		}
		for _, b := range full {
			send(b)
		}
		if len(batch) > 0 {
			send(batch)
		}
		full, batch, batchBytes = nil, nil, 0
	}

	pc.OnICECandidate(func(candidate *webrtc.ICECandidate) {
		mu.Lock()
		defer mu.Unlock()
		if candidate == nil {
			// Gathering is complete, so nothing else can join the open batch.
			if released {
				flush()
			}
			return
		}
		init := candidate.ToJSON()
		size := candidateSize(init)
		if len(batch) > 0 && batchBytes+size > iceBatchMaxBytes {
			full = append(full, batch)
			batch, batchBytes = nil, 0
		}
		batch = append(batch, init)
		batchBytes += size
		switch {
		case !released:
		case len(full) > 0:
			flush()
		case timer == nil:
			timer = time.AfterFunc(iceBatchWindow, func() {
				mu.Lock()
				defer mu.Unlock()
				flush()
			})
		}
	})

	return pc, func() {
		mu.Lock()
		defer mu.Unlock()
		if !released {
			released = true
			flush()
		}
	}, nil
}

// candidateSize is the number of bytes a candidate adds to a message's data array.
func candidateSize(candidate webrtc.ICECandidateInit) int {
	b, _ := json.Marshal(candidate)
	return len(b) + 1 // separating comma
}

// seal fills in the sender fields of msg and signs it.
func (c *Client) seal(remoteAddress, challenge string, data any, msg wireMessage) (wire string, body []byte, err error) {
	if msg.Data, err = json.Marshal(data); err != nil {
		return "", nil, err
	}
	msg.From, msg.To, msg.Challenge = c.address, remoteAddress, challenge
	if msg.Type != typeCandidate {
		msg.Ts, msg.Key = time.Now().Unix(), c.publicKey
	}
	return seal(c.opts.PrivateKey, msg)
}

// sealOffer returns the signed offer and the hash the answer must echo.
func (c *Client) sealOffer(remoteAddress, sdp, challenge string) (wire, offerHash string, err error) {
	wire, body, err := c.seal(remoteAddress, challenge, sdp, wireMessage{Type: typeOffer, Token: c.getNodeToken()})
	return wire, hash(body), err
}

func (c *Client) postAnswer(ctx context.Context, offer receivedMessage, sdp string) error {
	wire, _, err := c.seal(offer.From, offer.Challenge, sdp, wireMessage{Type: typeAnswer, OfferHash: hash(offer.body)})
	if err != nil {
		return err
	}
	return c.post(ctx, offer.From, wire, offer.Token)
}

func (c *Client) postCandidates(ctx context.Context, remoteAddress string, candidates []webrtc.ICECandidateInit, challenge, nodeToken string) error {
	wire, _, err := c.seal(remoteAddress, challenge, candidates, wireMessage{Type: typeCandidate})
	if err != nil {
		return err
	}
	return c.post(ctx, remoteAddress, wire, nodeToken)
}

// post sends a sealed message through the relay. nodeToken, if non-empty, is
// appended as ?t=<token> to route to the remote node.
func (c *Client) post(ctx context.Context, remoteAddress, body, nodeToken string) error {
	if c.opts.OnSignal != nil {
		c.opts.OnSignal(SignalEvent{SignalOutboundPOST, remoteAddress, body})
	}
	target := c.opts.ServerURL + "/" + remoteAddress
	if nodeToken != "" {
		target += "?t=" + url.QueryEscape(nodeToken)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		target, strings.NewReader(body))
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("relay POST failed: %s", resp.Status)
	}
	return nil
}

// handleOffer verifies an incoming offer, checks AcceptConnection, creates a
// PC, and sends an answer. Silently returns on any verification failure.
// AcceptConnection is called after signature verification to prevent untrusted
// senders from driving policy decisions.
func (c *Client) handleOffer(ctx context.Context, msg receivedMessage) {
	remoteKey, err := msg.verifyWithKey()
	if err != nil {
		return
	}
	var offerSDP string
	if json.Unmarshal(msg.Data, &offerSDP) != nil {
		return
	}

	if c.opts.AcceptConnection == nil || !c.opts.AcceptConnection(msg.From) {
		return
	}

	pc, releaseICE, err := c.makePC(ctx, msg.From, msg.Challenge, msg.Token)
	if err != nil {
		return
	}

	if c.opts.OnIncoming != nil {
		c.opts.OnIncoming(pc, msg.From)
	}

	if err := pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: offerSDP}); err != nil {
		pc.Close()
		return
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		pc.Close()
		return
	}
	if err := pc.SetLocalDescription(answer); err != nil {
		pc.Close()
		return
	}
	desc := pc.LocalDescription()
	if desc == nil {
		pc.Close()
		return
	}
	if err := c.postAnswer(ctx, msg, desc.SDP); err != nil {
		fmt.Println("failed to post answer:", err)
		pc.Close()
		return
	}
	releaseICE()
	c.conns.Store(connKey{msg.From, msg.Challenge}, &connState{pc: pc, remoteKey: remoteKey})
}

// handleAnswer verifies the answer, including that it responds to the exact
// offer we sent, then pins the remote key and applies the remote description.
// Returns an error on any failure.
func (c *Client) handleAnswer(state *connState, msg receivedMessage) error {
	if msg.OfferHash != state.offerHash {
		return fmt.Errorf("answer from %s is for a different offer", msg.From)
	}
	remoteKey, err := msg.verifyWithKey()
	if err != nil {
		return fmt.Errorf("verifying answer from %s: %w", msg.From, err)
	}
	var sdp string
	if err := json.Unmarshal(msg.Data, &sdp); err != nil {
		return fmt.Errorf("parsing answer: %w", err)
	}
	if err := state.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: sdp}); err != nil {
		return err
	}
	state.remoteKey = remoteKey
	sendAuth(state.authDone, nil)
	return nil
}

// handleCandidates verifies the message with the session's pinned key and adds
// its ICE candidates. Returns an error on any failure.
func (c *Client) handleCandidates(state *connState, msg receivedMessage) error {
	if err := msg.verify(state.remoteKey); err != nil {
		return fmt.Errorf("verifying ICE candidates from %s: %w", msg.From, err)
	}
	var candidates []webrtc.ICECandidateInit
	if err := json.Unmarshal(msg.Data, &candidates); err != nil {
		return fmt.Errorf("parsing ICE candidates: %w", err)
	}
	for _, candidate := range candidates {
		if err := state.pc.AddICECandidate(candidate); err != nil {
			return err
		}
	}
	return nil
}

// Listen opens an authenticated SSE stream and delivers incoming messages
// until ctx is cancelled. It reconnects automatically on transient failures.
// Returns ctx.Err() when ctx is cancelled.
func (c *Client) Listen(ctx context.Context) error {
	backoff := time.Duration(_ReconnectBaseMS) * time.Millisecond

	go func() {
		ticker := time.NewTicker(connCleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.conns.Range(func(k, v any) bool {
					state := v.(*connState)
					if isDead(state.pc) {
						// A dead PC still holds its ICE agent, DTLS/SCTP
						// goroutines and sockets until Close is called. After the
						// delete nothing in the library references it, so close it
						// here. Close on an already-closed PC is a no-op.
						c.closeConnWithError(k.(connKey), state, fmt.Errorf("peer connection closed before authentication"))
					}
					return true
				})
			}
		}
	}()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := c.connectSSE(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			backoff = _ReconnectBaseMS * time.Millisecond
		} else {
			backoff = min(backoff*2, _ReconnectMaxMS*time.Millisecond)
		}
		jitter := time.Duration(mathrand.IntN(1000)) * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff + jitter):
		}
	}
}

// isDead reports whether pc can no longer carry traffic. pion leaves a PC in the
// Connected state after the remote closes DTLS, until ICE times out, so the DTLS
// state is checked too.
func isDead(pc *webrtc.PeerConnection) bool {
	switch pc.ConnectionState() {
	case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
		return true
	}
	return pc.SCTP().Transport().State() == webrtc.DTLSTransportStateClosed
}

// connectSSE opens one SSE connection and reads until it closes or ctx is
// cancelled. Returns nil on clean close, error on failure.
//
// Assumes sseGate is locked on entry. Unlocks it after storing the token so
// Dial callers can proceed, then re-locks before returning so the next
// reconnect attempt starts gated. If the connection fails before the token
// is received, sseGate remains locked throughout.
func (c *Client) connectSSE(ctx context.Context) error {
	unlocked := false
	defer func() {
		if unlocked {
			// re-arm for next reconnect
			c.sseGate.Lock()
		}
	}()
	auth, err := listenAuth(c.opts.PrivateKey)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.opts.ServerURL+"/listen", bytes.NewReader(auth))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("SSE connect: %s", resp.Status)
	}

	scanner := bufio.NewScanner(resp.Body)
	firstData := true
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := line[len("data: "):]
		if firstData {
			firstData = false
			c.nodeToken.Store(payload)
			unlocked = true
			c.sseGate.Unlock()
			continue
		}
		if c.opts.OnSignal != nil {
			c.opts.OnSignal(SignalEvent{SignalInboundSSE, c.address, payload})
		}
		c.handleSSEMessage(ctx, payload)
	}
	return scanner.Err()
}

// handleSSEMessage dispatches one relayed message. Messages that do not belong
// to a session are dropped. A message that does, but fails verification, closes
// that session's PeerConnection.
func (c *Client) handleSSEMessage(ctx context.Context, line string) {
	msg, err := parse(line)
	if err != nil || msg.To != c.address {
		return
	}
	if challenge, err := decode(msg.Challenge); err != nil || len(challenge) != challengeSize {
		return
	}

	key := connKey{msg.From, msg.Challenge}
	val, known := c.conns.Load(key)
	if !known {
		if msg.Type == typeOffer {
			c.handleOffer(ctx, msg)
		}
		return
	}

	state := val.(*connState)
	switch {
	case msg.Type == typeAnswer && state.remoteKey == nil:
		err = c.handleAnswer(state, msg)
	case msg.Type == typeCandidate && state.remoteKey != nil:
		err = c.handleCandidates(state, msg)
	}
	if err != nil {
		c.closeConnWithError(key, state, err)
	}
}
