package connect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// PeerProvider supplies intra-AZ peer discovery for the gossip routing layer.
// NewServers uses it to bootstrap and track the gossip peer set; the gossip
// protocol is an internal implementation detail of the server.
//
// Implementations must be safe for concurrent use.
type PeerProvider interface {
	// Self returns this node's public HTTP base URL used by peers when proxying POSTs.
	Self() string
	// Peers returns the current set of peer gossip base URLs (excluding self),
	// e.g. "http://[2001:db8::1]:9876".
	Peers() []string
}

// TLSNamer is an optional interface for PeerProvider implementations that use
// HTTPS for inter-node communication with IP-based addresses. When implemented,
// the returned name is set as tls.Config.ServerName on all inter-node HTTP
// clients, allowing certificate verification against the node hostname even
// when connecting by IP.
type TLSNamer interface {
	TLSServerName() string
}

const (
	_AuthMessageSize            = 8 + ed25519.SignatureSize
	_MaxBodySize                = 4 << 10
	_InvalidCharacters          = "\n\r"
	_SSEPrefixLen               = 6
	_SSESuffixLen               = 2
	_FrameSize                  = _SSEPrefixLen + _MaxBodySize + _SSESuffixLen
	_HeaderConnectInternalRelay = "CIR"
)

var (
	connectInternalRelaySet = []string{"1"}
	sseAuthDomain           = []byte("connect.sse.v1\x00")
	ssePrefix               = []byte("data: ")
	sseSuffix               = []byte("\n\n")
	sseKeepalive            = []byte(": ka\n\n")
	corsOriginAny           = []string{"*"}
	sseResponse             = []byte("HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/event-stream\r\n" +
		"Cache-Control: no-cache\r\n" +
		"Connection: keep-alive\r\n" +
		"Access-Control-Allow-Origin: *\r\n" +
		"X-Accel-Buffering: no\r\n" +
		"\r\n")

	errInvalidPubKey               = errors.New("invalid public key")
	errInvalidEncoding             = errors.New("invalid encoding")
	errInvalidSignatureLength      = errors.New("invalid signature length")
	errTimestampOutsideWindow      = errors.New("timestamp outside window")
	errSignatureVerificationFailed = errors.New("signature verification failed")
)

// holderCacheEntry caches a pubkey's holder URL on the ingress node, populated
// from the X-Holder header returned by a successful directory proxy-through.
// Avoids a directory hop on repeat POSTs to the same target, which Cloudflare's
// same-origin pinning makes likely within a session.
type holderCacheEntry struct {
	holderURL string
	expiresAt time.Time
}

type server struct {
	hub            *hub
	gossip         *gossip // nil in single-node mode
	pp             PeerProvider
	proxyClient    *http.Client
	holderCache    sync.Map // map[string]*holderCacheEntry, ingress-local, populated from directory proxy-throughs
	framePool      sync.Pool
	authDecodePool sync.Pool
	authMsgPool    sync.Pool
}

// Servers holds the public-facing and internal gossip HTTP servers.
type Servers struct {
	// Public handles client SSE connections and POST relay.
	Public *http.Server
	// Gossip handles intra-node gossip on the internal listener.
	// Nil when no PeerProvider is configured (single-node mode).
	Gossip *http.Server
}

// NewServers constructs the public and gossip HTTP servers.
// When pp is nil the server runs in single-node mode and Gossip is nil.
// Serve Public on the public listener (optionally wrapped with TLS) and
// Gossip on a separate internal-only listener bound to pp.GossipAddr().
func NewServers(ctx context.Context, pp PeerProvider) *Servers {
	s := newServer(ctx, pp)
	public := &http.Server{
		Handler: s,
		// Disable HTTP/2: ServeTLS enables it automatically via ALPN, but
		// hijacking (required for SSE) is not available on HTTP/2 streams.
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 10,
	}
	var gossipSrv *http.Server
	if s.gossip != nil {
		gossipSrv = &http.Server{
			Handler:           s.gossip,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      5 * time.Second,
			MaxHeaderBytes:    4 << 10,
		}
	}
	return &Servers{Public: public, Gossip: gossipSrv}
}

func newServer(ctx context.Context, pp PeerProvider) *server {
	h := newHub(ctx)

	var interNodeTLS *tls.Config
	if tn, ok := pp.(TLSNamer); ok {
		if name := tn.TLSServerName(); name != "" {
			fmt.Println("Using inter-node TLS with ServerName:", name)
			interNodeTLS = &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13}
		}
	}

	var g *gossip
	if pp != nil {
		g = newGossip(ctx, pp, h, interNodeTLS)
	}

	proxyTransport := &http.Transport{
		TLSClientConfig:     interNodeTLS, // nil is safe: uses system defaults
		MaxIdleConnsPerHost: 2,            // one per peer is typical; 2 for burst
		IdleConnTimeout:     90 * time.Second,
	}
	return &server{
		hub:    h,
		gossip: g,
		pp:     pp,
		proxyClient: &http.Client{
			Transport: proxyTransport,
			Timeout:   2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		framePool: sync.Pool{
			New: func() any {
				b := make([]byte, _FrameSize)
				copy(b, ssePrefix)
				return &b
			},
		},
		authDecodePool: sync.Pool{
			New: func() any { b := make([]byte, _AuthMessageSize); return &b },
		},
		authMsgPool: sync.Pool{
			New: func() any {
				b := make([]byte, len(sseAuthDomain)+8)
				copy(b, sseAuthDomain)
				return &b
			},
		},
	}
}

// ServeHTTP routes:
//
//	GET  /{pubkey}  — open SSE stream (client proves ownership)
//	POST /{pubkey}  — deliver payload; proxy to peer on local miss
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	if r.Method == http.MethodOptions {
		h.Set("Access-Control-Allow-Methods", "GET, POST")
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	h["Access-Control-Allow-Origin"] = corsOriginAny
	if s.pp != nil {
		h.Set("Connect-Node", s.pp.Self())
	}
	pubKey := strings.Trim(r.URL.Path, "/")
	if len(pubKey) != 43 {
		http.Error(w, errInvalidPubKey.Error(), http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.listenForMessages(w, r, pubKey)
	case http.MethodPost:
		s.postMessage(w, r, pubKey)
	default:
		http.NotFound(w, r)
	}
}

// decodePubKey parses a base64url (no-padding) encoded ed25519 public key.
func decodePubKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("expected %d bytes, got %d", ed25519.PublicKeySize, len(b))
	}
	return ed25519.PublicKey(b), nil
}

// verifyAuth checks that the request carries a valid ed25519 signature from pubkey.
//
// rawSig is the raw base64url bytes of (sig || ts) where ts is an 8-byte
// big-endian uint64 unix timestamp. The signature covers sseAuthDomain || ts.
// Timestamp must be within ±60s of server time (lenient window for the decode
// path; the ±2s enforcement is documented in CLAUDE.md for the strict window).
func (s *server) verifyAuth(rawSig []byte, pubkey ed25519.PublicKey) error {
	rawp := s.authDecodePool.Get().(*[]byte)
	n, err := base64.RawURLEncoding.Decode(*rawp, rawSig)
	if err != nil {
		s.authDecodePool.Put(rawp)
		return errInvalidEncoding
	}
	if n != _AuthMessageSize {
		s.authDecodePool.Put(rawp)
		return errInvalidSignatureLength
	}

	sig := (*rawp)[:ed25519.SignatureSize]
	tsBytes := (*rawp)[ed25519.SignatureSize:n]
	ts := int64(binary.BigEndian.Uint64(tsBytes))

	delta := time.Now().Unix() - ts
	if delta < -60 || delta > 2 {
		s.authDecodePool.Put(rawp)
		return errTimestampOutsideWindow
	}

	msgp := s.authMsgPool.Get().(*[]byte)
	copy((*msgp)[len(sseAuthDomain):], tsBytes)
	ok := ed25519.Verify(pubkey, *msgp, sig)
	s.authMsgPool.Put(msgp)
	s.authDecodePool.Put(rawp)

	if !ok {
		return errSignatureVerificationFailed
	}
	return nil
}

// listenForMessages hijacks the connection after auth, writes the SSE response
// headers, registers with the hub, and returns — freeing the handler goroutine.
func (s *server) listenForMessages(w http.ResponseWriter, r *http.Request, pubkeyStr string) {
	pubkey, err := decodePubKey(pubkeyStr)
	if err != nil {
		http.Error(w, "invalid public key", http.StatusBadRequest)
		return
	}

	sigStr := r.URL.Query().Get("sig")
	if sigStr == "" {
		http.Error(w, "missing signature", http.StatusUnauthorized)
		return
	}

	if err := s.verifyAuth([]byte(sigStr), pubkey); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	nc, brw, err := hj.Hijack()
	if err != nil {
		http.Error(w, "failed to acquire connection", http.StatusInternalServerError)
		return
	}

	tuneSSEBuffers(nc)

	if _, err := brw.Write(sseResponse); err != nil || brw.Flush() != nil {
		nc.Close()
		return
	}

	token := ""
	if s.gossip != nil {
		token = s.gossip.tokenFor(pubkeyStr)
	}
	if _, err := nc.Write([]byte("data: " + token + "\n\n")); err != nil {
		nc.Close()
		return
	}

	fmt.Printf("Listening for %s with token %s from %s: %v\n", pubkeyStr, token, r.RemoteAddr, r.Header)

	s.hub.register(pubkeyStr, nc)
	if s.gossip != nil {
		go s.gossip.registerInDirectory(pubkeyStr)
	}
}

// tuneConnBuffers sets SO_RCVBUF and SO_SNDBUF on a connection, unwrapping
// TLS if necessary. Best-effort: errors are silently ignored.
func tuneConnBuffers(nc net.Conn, rcvbuf, sndbuf int) {
	inner := nc
	if tlsConn, ok := nc.(*tls.Conn); ok {
		inner = tlsConn.NetConn()
	}
	tc, ok := inner.(*net.TCPConn)
	if !ok {
		return
	}
	tc.SetReadBuffer(rcvbuf)  //nolint:errcheck
	tc.SetWriteBuffer(sndbuf) //nolint:errcheck
}

// tuneSSEBuffers shrinks buffers on a hijacked SSE connection to the minimum
// viable sizes for a write-only long-lived stream.
func tuneSSEBuffers(nc net.Conn) {
	tuneConnBuffers(nc, 1, _FrameSize)
}

// postMessage delivers an opaque payload to the target's SSE stream.
// On a local miss, it attempts to proxy the request to a peer via gossip.
func (s *server) postMessage(w http.ResponseWriter, r *http.Request, targetStr string) {
	framep := s.framePool.Get().(*[]byte)
	defer s.framePool.Put(framep)

	body := (*framep)[_SSEPrefixLen : _SSEPrefixLen+_MaxBodySize]
	n, err := io.ReadFull(r.Body, body)
	if err == io.EOF {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}
	if err != nil && err != io.ErrUnexpectedEOF {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}

	if bytes.ContainsAny(body[:n], _InvalidCharacters) {
		http.Error(w, "body must not contain newlines; send base64-encoded data", http.StatusBadRequest)
		return
	}

	copy((*framep)[_SSEPrefixLen+n:], sseSuffix)
	frame := (*framep)[:_SSEPrefixLen+n+_SSESuffixLen]

	if s.hub.deliver(targetStr, frame) {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	// Local miss: try gossip filter then directory fallback.
	// Already-proxied requests are not forwarded further (prevent loops).
	if s.gossip != nil && r.Header.Get(_HeaderConnectInternalRelay) == "" {
		token := r.URL.Query().Get("t")
		if proxyURL, ok := s.gossip.findPeer(targetStr, token); ok {
			s.proxyPost(w, r, proxyURL, targetStr, body[:n])
			return
		}
		s.proxyPostDirectory(w, r, targetStr, body[:n])
		return
	}

	http.Error(w, "recipient not connected", http.StatusNotFound)
}

// proxyPost forwards a POST body to a filter-identified peer node.
// Used on the gossip filter hit path. Writes the peer's response status directly.
// body must remain valid until proxyPost returns (caller owns the backing buffer).
func (s *server) proxyPost(w http.ResponseWriter, r *http.Request, proxyBaseURL, pubkey string, body []byte) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost,
		proxyBaseURL+"/"+pubkey, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	req.Header[_HeaderConnectInternalRelay] = connectInternalRelaySet

	resp, err := s.proxyClient.Do(req)
	if err != nil {
		http.Error(w, "peer unreachable", http.StatusBadGateway)
		return
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
	resp.Body.Close()
}

// proxyPostDirectory delivers body to the target on the directory path.
// It checks the ingress holder cache first, then falls through to a proxy-through
// request to the HRW directory owner. Successful deliveries populate the cache
// so subsequent POSTs to the same target skip the directory entirely.
func (s *server) proxyPostDirectory(w http.ResponseWriter, r *http.Request, pubkey string, body []byte) {
	// Check ingress holder cache — populated by prior directory proxy-throughs.
	if v, ok := s.holderCache.Load(pubkey); ok {
		e := v.(*holderCacheEntry)
		if time.Now().Before(e.expiresAt) {
			if s.tryDirectProxy(r.Context(), e.holderURL, pubkey, body) {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			// Cached holder is stale — evict and fall through to directory.
			s.holderCache.Delete(pubkey)
		} else {
			s.holderCache.Delete(pubkey)
		}
	}

	ownerURL := s.gossip.hrwOwner(pubkey)

	var holderURL string
	var delivered bool

	if ownerURL == s.pp.Self() {
		// We own this directory shard. Look up the holder locally and proxy directly.
		if h, ok := s.gossip.dir.get(pubkey); ok {
			holderURL = h
			delivered = s.tryDirectProxy(r.Context(), holderURL, pubkey, body)
			if !delivered {
				s.gossip.dir.deleteIfHolder(pubkey, holderURL)
				holderURL = ""
			}
		}
	} else {
		// Proxy through the remote directory owner. The owner does the local
		// lookup and forwards to the holder, returning X-Holder on success.
		holderURL, delivered = s.proxyThroughDirectoryOwner(r.Context(), ownerURL, pubkey, body)
	}

	if !delivered {
		http.Error(w, "recipient not connected", http.StatusNotFound)
		return
	}

	if holderURL != "" {
		s.holderCache.Store(pubkey, &holderCacheEntry{
			holderURL: holderURL,
			expiresAt: time.Now().Add(_DirectoryTTL),
		})
	}
	w.WriteHeader(http.StatusAccepted)
}

// tryDirectProxy POSTs body directly to holderURL/pubkey with an internal relay
// header. Returns true on 202. Used for holder cache hits to bypass the directory.
func (s *server) tryDirectProxy(ctx context.Context, holderURL, pubkey string, body []byte) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		holderURL+"/"+pubkey, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header[_HeaderConnectInternalRelay] = connectInternalRelaySet
	resp, err := s.proxyClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusAccepted
}

// proxyThroughDirectoryOwner POSTs body to the directory owner, which performs
// the local lookup and forwards to the holder. Returns the holder URL from the
// X-Holder response header on success, for the caller to populate the cache.
func (s *server) proxyThroughDirectoryOwner(ctx context.Context, ownerURL, pubkey string, body []byte) (holderURL string, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		ownerURL+_DirectoryPath+pubkey, bytes.NewReader(body))
	if err != nil {
		return "", false
	}
	req.Header[_HeaderConnectInternalRelay] = connectInternalRelaySet
	resp, err := s.proxyClient.Do(req)
	if err != nil {
		return "", false
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return "", false
	}
	return resp.Header.Get("X-Holder"), true
}
