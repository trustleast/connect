package connect

import (
	"bufio"
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVerifyAuth(t *testing.T) {
	priv := newTestKey(t)
	now := time.Now()
	valid := listenAuth(t, priv, now)

	address, err := verifyAuth(valid)
	assertEqual(t, err, nil)
	assertEqual(t, address, keyAddress(priv))
	assertEqual(t, len(address), _AddressLen)

	// Claiming another client's key with our own signature must fail.
	swappedKey := bytes.Clone(valid)
	copy(swappedKey, newTestKey(t).PublicKey().Bytes())
	// The timestamp is the last field and must be covered by the signature.
	changedTs := bytes.Clone(valid)
	changedTs[len(changedTs)-1] ^= 1

	tests := []struct {
		name string
		auth []byte
		want error
	}{
		{"swapped key", swappedKey, errSignatureVerificationFailed},
		{"changed timestamp", changedTs, errSignatureVerificationFailed},
		{"stale", listenAuth(t, priv, now.Add(-time.Minute)), errTimestampOutsideWindow},
		{"future", listenAuth(t, priv, now.Add(time.Minute)), errTimestampOutsideWindow},
		{"empty", nil, errInvalidAuthLength},
		{"short", valid[1:], errInvalidAuthLength},
		{"long", append(bytes.Clone(valid), 0), errInvalidAuthLength},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := verifyAuth(tt.auth)
			assertEqual(t, err, tt.want)
		})
	}
}

// TestBodyLimit verifies that the largest allowed payload arrives intact and
// that a larger one is rejected instead of being truncated.
func TestBodyLimit(t *testing.T) {
	srv := httptest.NewServer(newServer(t.Context(), nil))
	defer srv.Close()
	priv := newTestKey(t)
	sse := connectSSE(t, srv.URL, priv)
	defer sse.Body.Close()

	got := make(chan string, 2)
	go func() {
		s := bufio.NewScanner(sse.Body)
		for s.Scan() {
			if data, ok := strings.CutPrefix(s.Text(), "data: "); ok {
				got <- data
			}
		}
	}()
	<-got // node routing token

	tooLarge := postSDP(http.DefaultClient, srv.URL, keyAddress(priv), bytes.Repeat([]byte("a"), _MaxBodySize+1))
	tooLarge.Body.Close()
	assertEqual(t, tooLarge.StatusCode, http.StatusRequestEntityTooLarge)

	largest := bytes.Repeat([]byte("b"), _MaxBodySize)
	resp := postSDP(http.DefaultClient, srv.URL, keyAddress(priv), largest)
	resp.Body.Close()
	assertEqual(t, resp.StatusCode, http.StatusAccepted)
	assertEqual(t, <-got, string(largest))
}
