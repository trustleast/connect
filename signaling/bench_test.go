package connect

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

var testSDP = []byte(base64.StdEncoding.EncodeToString([]byte("v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:test\r\na=ice-pwd:testpassword\r\na=fingerprint:sha-256 AA:BB:CC\r\na=setup:actpass\r\na=mid:0\r\n")))

// listenAuth builds a listen request body: public key ‖ signature ‖ ts.
func listenAuth(tb testing.TB, priv *mldsa.PrivateKey, hostname string, at time.Time) []byte {
	tb.Helper()
	ts := binary.BigEndian.AppendUint64(nil, uint64(at.Unix()))
	sig, err := priv.Sign(nil, append(bytes.Clone(ts), hostname...), sseAuthOptions)
	if err != nil {
		tb.Fatal(err)
	}
	return slices.Concat(priv.PublicKey().Bytes(), sig, ts)
}

func connectSSE(tb testing.TB, serverURL string, priv *mldsa.PrivateKey) *http.Response {
	tb.Helper()

	u, err := url.Parse(serverURL)
	if err != nil {
		tb.Fatal(err)
	}
	resp, err := http.Post(serverURL+_ListenPath, "", bytes.NewReader(listenAuth(tb, priv, u.Hostname(), time.Now())))
	if err != nil {
		tb.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		tb.Fatalf("SSE connect: unexpected status %d", resp.StatusCode)
	}
	return resp
}

func postSDP(client *http.Client, serverURL, targetPubStr string, body []byte) *http.Response {
	req, _ := http.NewRequest(http.MethodPost, serverURL+"/"+targetPubStr, bytes.NewReader(body))
	resp, _ := client.Do(req)
	return resp
}

// BenchmarkSSERoundtrip measures end-to-end delivery: POST entering the server
// to the message appearing on the receiver's SSE stream.
func BenchmarkSSERoundtrip(b *testing.B) {
	srv := httptest.NewServer(newServer(b.Context(), nil))
	defer srv.Close()

	receiverPriv := newTestKey(b)
	receiverStr := keyAddress(receiverPriv)

	sse := connectSSE(b, srv.URL, receiverPriv)
	defer sse.Body.Close()

	delivered := make(chan string, 1)
	go func() {
		s := bufio.NewScanner(sse.Body)
		for s.Scan() {
			if data, ok := strings.CutPrefix(s.Text(), "data: "); ok {
				delivered <- data
			}
		}

		// Connection closed error is expected because we don't synchronize with teardown
		if err := s.Err(); err != nil && !strings.HasSuffix(err.Error(), "use of closed network connection") {
			b.Errorf("SSE read error: %v", err)
		}
	}()

	<-delivered // node routing token

	expected := string(testSDP)

	client := &http.Client{}
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		resp := postSDP(client, srv.URL, receiverStr, testSDP)
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			b.Fatalf("unexpected status %d", resp.StatusCode)
		}
		data := <-delivered
		if data != expected {
			b.Fatalf("unexpected SSE data:\ngot  %q\nwant %q", data, expected)
		}
	}
}

// BenchmarkSSEConnect measures the cost of opening a single SSE connection:
// auth verification, hijack, sseResponse write, and hub registration.
//
// Keypairs are pre-generated to exclude key generation from the measured
// path. A pool of 256 pubkeys is reused in rotation — each new connection
// evicts its predecessor, keeping the hub size bounded at 256 entries.
func BenchmarkSSEConnect(b *testing.B) {
	srv := httptest.NewServer(newServer(b.Context(), nil))
	defer srv.Close()

	const poolSize = 256
	pool := make([]*mldsa.PrivateKey, poolSize)
	for i := range pool {
		pool[i] = newTestKey(b)
	}

	var open [poolSize]*http.Response

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		resp := connectSSE(b, srv.URL, pool[i%poolSize])
		if old := open[i%poolSize]; old != nil {
			old.Body.Close()
		}
		open[i%poolSize] = resp
	}

	b.StopTimer()
	for _, resp := range open {
		if resp != nil {
			resp.Body.Close()
		}
	}
}

/*
Reference benchmarks below — not testing our API, but establishing baselines.
These are theoretical things we can't avoid paying on every request.
BenchmarkHTTPRoundtrip is the net/http floor — the minimum overhead a request can ever cost.
*/

// BenchmarkMLDSA measures a single ML-DSA-87 Sign + Verify pair — the minimum
// crypto cost of opening an SSE stream (client signs, server verifies).
func BenchmarkMLDSA(b *testing.B) {
	priv := newTestKey(b)
	pub := priv.PublicKey()
	msg := []byte("ts-hostname")

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		sig, _ := priv.Sign(nil, msg, sseAuthOptions)
		if err := mldsa.Verify(pub, msg, sig, sseAuthOptions); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkHTTPRoundtrip measures a plain net/http POST round-trip to a no-op
// handler — the minimum net/http overhead paid on every request.
func BenchmarkHTTPRoundtrip(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	client := &http.Client{}
	body := strings.NewReader("hello")

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		body.Reset("hello")
		resp, _ := client.Post(srv.URL, "text/plain", body)
		resp.Body.Close()
	}
}
