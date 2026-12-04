package connect

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

// newTestRelay starts a minimal in-process relay: GET /{pubkey} opens an SSE
// stream whose first data line is an empty routing token, and POST /{pubkey}
// forwards the body to that stream. It does not check SSE auth.
func newTestRelay(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	streams := map[string]chan string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pubkey := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodGet:
			ch := make(chan string, 64)
			mu.Lock()
			streams[pubkey] = ch
			mu.Unlock()
			defer func() {
				mu.Lock()
				if streams[pubkey] == ch {
					delete(streams, pubkey)
				}
				mu.Unlock()
			}()
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: \n\n")
			w.(http.Flusher).Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case msg := <-ch:
					fmt.Fprintf(w, "data: %s\n\n", msg)
					w.(http.Flusher).Flush()
				}
			}
		case http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			ch, ok := streams[pubkey]
			mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			ch <- string(body)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestClient(t *testing.T, relayURL string, tune func(*webrtc.SettingEngine), opts ...Option) *Client {
	t.Helper()
	se := &webrtc.SettingEngine{}
	if tune != nil {
		tune(se)
	}
	se.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	se.SetIncludeLoopbackCandidate(true)
	se.SetICETimeouts(500*time.Millisecond, time.Second, 100*time.Millisecond)
	base := []Option{
		WithServerURL(relayURL),
		WithConfiguration(webrtc.Configuration{}),
		WithSettingEngine(se),
	}
	c, err := New(append(base, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func connCount(c *Client) int {
	n := 0
	c.conns.Range(func(_, _ any) bool { n++; return true })
	return n
}

// TestFailedIncomingConnClosed checks that when the remote peer goes away
// without a clean close, the library closes the inbound PC once it reaches
// Failed. Before the fix the cleanup sweep only removed it from conns, which
// left its ICE agent, DTLS/SCTP goroutines and sockets alive.
func TestFailedIncomingConnClosed(t *testing.T) {
	prev := connCleanupInterval
	connCleanupInterval = 100 * time.Millisecond
	t.Cleanup(func() { connCleanupInterval = prev })

	relay := newTestRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	incoming := make(chan *webrtc.PeerConnection, 1)
	var sawFailed sync.Once
	failed := make(chan struct{})
	// The answerer ignores the dialer's DTLS close_notify, as if that packet
	// were lost. pion then has to detect the loss through ICE consent, which
	// is the path that ends in Failed rather than Closed.
	answerer := newTestClient(t, relay.URL,
		func(se *webrtc.SettingEngine) { se.DisableCloseByDTLS(true) },
		WithAcceptConnection(func(string) bool { return true }),
		WithOnIncoming(func(pc *webrtc.PeerConnection, _ string) {
			pc.OnConnectionStateChange(func(s webrtc.PeerConnectionState) {
				if s == webrtc.PeerConnectionStateFailed {
					sawFailed.Do(func() { close(failed) })
				}
			})
			incoming <- pc
		}),
	)
	dialer := newTestClient(t, relay.URL, nil)
	go answerer.Listen(ctx)
	go dialer.Listen(ctx)

	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	defer dialCancel()
	dialerPC, err := dialer.Dial(dialCtx, answerer.Pubkey(), func(pc *webrtc.PeerConnection) {
		if _, err := pc.CreateDataChannel("test", nil); err != nil {
			t.Error(err)
		}
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	var answererPC *webrtc.PeerConnection
	select {
	case answererPC = <-incoming:
	case <-dialCtx.Done():
		t.Fatal("no incoming connection")
	}
	waitFor(t, 10*time.Second, "answerer connected", func() bool {
		return answererPC.ConnectionState() == webrtc.PeerConnectionStateConnected
	})
	if got := connCount(answerer); got != 1 {
		t.Fatalf("answerer conns = %d, want 1", got)
	}

	// Stop the dialer's PC. The answerer sees consent checks stop and goes
	// Disconnected, then Failed. A clean close (close_notify delivered) already
	// makes pion close the PC itself, so only this path can leak.
	dialerPC.Close()

	select {
	case <-failed:
	case <-time.After(10 * time.Second):
		t.Fatalf("answerer never reached Failed, state %s", answererPC.ConnectionState())
	}
	waitFor(t, 5*time.Second, "answerer PC closed", func() bool {
		return answererPC.ConnectionState() == webrtc.PeerConnectionStateClosed
	})
	waitFor(t, 5*time.Second, "answerer conns empty", func() bool {
		return connCount(answerer) == 0
	})
}
