package connect

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Message types. Receivers ignore types they do not know.
const (
	typeOffer     = "offer"
	typeAnswer    = "answer"
	typeCandidate = "candidate"
)

// ML-DSA context strings, one per signing use. They prevent a signature made
// for one purpose from being accepted for another. Must match across all
// client implementations.
const contextSSE = "connect.sse.v2"

var messageContexts = map[string]string{
	typeOffer:     "connect.offer.v2",
	typeAnswer:    "connect.answer.v2",
	typeCandidate: "connect.ice.v2",
}

const tsWindowSecs = 30

// wireMessage is the signed part of a relayed message. Every field is covered
// by the signature, and receivers ignore fields they do not know.
type wireMessage struct {
	Type      string          `json:"type"`
	From      string          `json:"from"`                // sender address
	To        string          `json:"to"`                  // recipient address
	Challenge string          `json:"challenge"`           // base64url(random[32]), set by the dialer, echoed in all replies
	Data      json.RawMessage `json:"data"`                // SDP string, or an array of ICE candidates
	Ts        int64           `json:"ts,omitempty"`        // unix seconds; offers and answers only
	Key       string          `json:"key,omitempty"`       // base64url sender public key; offers and answers only
	OfferHash string          `json:"offerHash,omitempty"` // base64url(SHA-256(offer JSON)); answers only
	Token     string          `json:"token,omitempty"`     // sender's node routing token; offers only
}

// receivedMessage is a parsed but not yet verified message. body holds the JSON
// exactly as received, because that is what the signature covers.
type receivedMessage struct {
	wireMessage
	body []byte
	sig  []byte
}

// seal signs msg and returns its wire form, base64url(signature) "." JSON, along
// with the signed JSON. Compact JSON has no raw newlines, so the result is safe
// to frame as SSE.
func seal(key *mldsa.PrivateKey, msg wireMessage) (wire string, body []byte, err error) {
	body, err = json.Marshal(msg)
	if err != nil {
		return "", nil, err
	}
	sig, err := key.Sign(nil, body, &mldsa.Options{Context: messageContexts[msg.Type]})
	if err != nil {
		return "", nil, err
	}
	return encode(sig) + "." + string(body), body, nil
}

// parse decodes a wire message without verifying it.
func parse(wire string) (receivedMessage, error) {
	var m receivedMessage
	sig, body, ok := strings.Cut(wire, ".")
	if !ok {
		return m, errors.New("malformed message")
	}
	var err error
	if m.sig, err = decode(sig); err != nil {
		return m, err
	}
	m.body = []byte(body)
	return m, json.Unmarshal(m.body, &m.wireMessage)
}

// verify checks the signature under key.
func (m *receivedMessage) verify(key *mldsa.PublicKey) error {
	return mldsa.Verify(key, m.body, m.sig, &mldsa.Options{Context: messageContexts[m.Type]})
}

// verifyWithKey checks an offer or answer, which carry the sender's public key:
// the timestamp is fresh, the key hashes to the sender's address, and the
// signature is valid. It returns the key for use in the rest of the session.
func (m *receivedMessage) verifyWithKey() (*mldsa.PublicKey, error) {
	if d := time.Now().Unix() - m.Ts; d < -tsWindowSecs || d > tsWindowSecs {
		return nil, errors.New("timestamp outside window")
	}
	keyBytes, err := decode(m.Key)
	if err != nil {
		return nil, fmt.Errorf("decoding public key: %w", err)
	}
	if addressOf(keyBytes) != m.From {
		return nil, errors.New("public key does not match sender address")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), keyBytes)
	if err != nil {
		return nil, err
	}
	return key, m.verify(key)
}

// listenAuth returns the body that authenticates an SSE subscription:
// public key ‖ signature(ts ‖ hostname) ‖ ts. Naming the server stops it from
// replaying the signature to another one.
func listenAuth(key *mldsa.PrivateKey, hostname string) ([]byte, error) {
	ts := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
	sig, err := key.Sign(nil, slices.Concat(ts, []byte(hostname)), &mldsa.Options{Context: contextSSE})
	if err != nil {
		return nil, err
	}
	return slices.Concat(key.PublicKey().Bytes(), sig, ts), nil
}

// addressOf returns the address of an encoded public key.
func addressOf(publicKey []byte) string { return hash(publicKey) }

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return encode(sum[:])
}

func encode(b []byte) string          { return base64.RawURLEncoding.EncodeToString(b) }
func decode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
