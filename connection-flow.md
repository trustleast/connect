```mermaid
sequenceDiagram
    participant D as Dialer
    participant S as Server (relay)
    participant A as Answerer

    note over D,A: each client has an ML-DSA-87 keypair<br/>address = base64url( SHA-256(public key) )

    %% ── SSE subscription ──────────────────────────────────────────────
    D->>S: POST /listen<br/>body: public_key ‖ sign(ts[8]) ‖ ts[8]
    S-->>D: 200 text/event-stream (open)
    S-->>D: data: dialer_token (node routing token)

    A->>S: POST /listen
    S-->>A: 200 text/event-stream (open)
    S-->>A: data: answerer_token (node routing token)

    %% ── Dial ──────────────────────────────────────────────────────────
    note over D: challenge = random(32 bytes)<br/>createOffer → setLocalDescription<br/>(offer SDP contains dialer's DTLS fingerprint)

    D->>S: POST /{answerer address}<br/>signed {type: "offer", from, to, challenge, data: offer SDP,<br/>ts, key: dialer public key, token}
    S-->>A: data: (same bytes)

    %% ── Answer ────────────────────────────────────────────────────────
    note over A: 1. to is our own address<br/>2. ts within ±30s<br/>3. SHA-256(key) = from<br/>4. verify signature, pin key for this session<br/>5. AcceptConnection(from)? → false: drop silently<br/>6. onIncoming(pc, from) and setRemoteDescription(offer)<br/>7. createAnswer → setLocalDescription

    A->>S: POST /{dialer address}?t=dialer_token<br/>signed {type: "answer", from, to, challenge, data: answer SDP,<br/>ts, key: answerer public key, offerHash}
    S-->>D: data: (same bytes)

    note over D: 1. from is the dialed address, challenge is ours<br/>2. offerHash matches the offer we sent<br/>3. ts within ±30s<br/>4. SHA-256(key) = from<br/>5. verify signature, pin key for this session<br/>6. failure → pc.close()<br/>7. setRemoteDescription(answer)

    %% ── ICE trickle ───────────────────────────────────────────────────
    loop ICE candidates (both directions, simultaneously)
        D->>S: POST /{answerer address}<br/>signed {type: "candidate", from, to, challenge, data: [candidates]}
        S-->>A: data: (same bytes)
        A->>S: POST /{dialer address}?t=dialer_token<br/>signed {type: "candidate", from, to, challenge, data: [candidates]}
        S-->>D: data: (same bytes)
        note over D,A: verify with the pinned key<br/>failure → pc.close()<br/>→ addIceCandidate
    end

    %% ── DTLS ──────────────────────────────────────────────────────────
    note over D,A: DTLS 1.3 handshake with X25519MLKEM768 (direct P2P, not via server)<br/>fingerprints are committed in signed SDPs (see note 3)
```

## Wire format

Every relayed message is:

```
base64url(signature) "." JSON
```

The signature is ML-DSA-87 over the exact UTF-8 bytes of the JSON. Receivers verify the bytes as received and never re-serialize. The JSON must be compact: it cannot contain a raw `\n` or `\r`, which would break SSE framing.

| Field | Offer | Answer | Candidate | Value |
|---|---|---|---|---|
| `type` | yes | yes | yes | `"offer"`, `"answer"` or `"candidate"` |
| `from`, `to` | yes | yes | yes | sender and recipient address |
| `challenge` | yes | yes | yes | base64url of 32 random bytes, chosen by the dialer |
| `data` | SDP string | SDP string | array of `RTCIceCandidateInit` | |
| `ts` | yes | yes | no | unix seconds (number) |
| `key` | yes | yes | no | base64url sender public key |
| `offerHash` | no | yes | no | base64url SHA-256 of the offer's JSON bytes |
| `token` | optional | no | no | sender's node routing token |

Receivers ignore fields and `type` values they do not know. This leaves room for encrypted signaling and ICE restart.

## Notes

1. **Domain separation** — each use of a key has its own ML-DSA context string (FIPS 204), so a signature from one context cannot be replayed in another:
   - `connect.sse.v2` — SSE subscription auth
   - `connect.offer.v2`, `connect.answer.v2`, `connect.ice.v2` — relayed messages, selected by `type`

2. **Session binding via challenge** — every message in a session carries the dialer's random challenge under its signature. A signed message from an earlier session cannot be replayed into a new one.

3. **DTLS fingerprint binding** — each SDP contains its sender's DTLS certificate fingerprint and is signed by that sender. The answer also covers the hash of the entire offer, so it states "I received this exact offer and answered it with this SDP". The DTLS session is therefore bound to both identities without a post-connection handshake.

4. **Addresses and keys** — an address is the hash of a public key, so allowlists and URLs stay short. Offers and answers carry the full key. The receiver checks it against the address, then pins it for that session only. There is no key cache.

5. **Recipient binding** — `to` is signed. A relay cannot forward a message to someone else or reflect it to its sender.

6. **Timestamp freshness** — offers and answers outside ±30s are rejected. Candidates carry no `ts`, because the challenge already ties them to one session.

7. **SSE subscription auth** — the signature covers only the timestamp, which must be within ±30s. It proves the subscriber holds the key for its address, so no one else can squat on it. It does not name the server: a relay a client subscribes to can replay that subscription to another relay within the window and take over the client's stream there. The attacker then receives offers sent to that client (SDPs, including candidate IPs) and can evict the real listener, but cannot answer, because answers must be signed by the client's key. A client already trusts its relay with this metadata, so the added exposure only applies to clients that subscribe to more than one relay. Binding the server's hostname was rejected: it breaks when `/listen` is redirected to a node hostname, and a server-issued nonce would add a round trip and state.

8. **Authorization callback** — `AcceptConnection(from)` runs after verification and before a PeerConnection exists. Returning false sends no response, so the dialer cannot learn whether the address is active.

9. **Auth failure closes the PC** — a message that belongs to a session but fails verification closes that session's PeerConnection. Messages that do not apply are ignored: an offer for an existing session, a second answer, or a candidate that arrives before the answer. `onIncoming` means "a valid authenticated offer arrived", not "a working P2P connection exists".

10. **Node routing token** — the first `data:` line of each SSE stream is `base64url(sha256(address || node_proxy_url)[:8])`, or empty in single-node deployments. The answerer appends it as `?t=<token>` on replies. It routes to the dialer's node before gossip has propagated, and it breaks ties when several peers' filters claim the address. It is only a routing hint. A stale one costs at most one failed proxy attempt.

## Post-quantum status

| Layer | Protection |
|---|---|
| Identity and signaling signatures | ML-DSA-87 |
| DTLS key exchange | X25519MLKEM768, so recorded traffic stays protected |
| DTLS certificate | **Classical.** A fresh P-256 key per connection by default |

The certificate is the remaining gap. An active attacker on the network path who can break a fresh P-256 key during the handshake could intercept that connection. Browsers do not support ML-DSA DTLS certificates yet. Callers can supply their own through the standard `certificates` field of the WebRTC configuration.

The Go client requires DTLS 1.3 with X25519MLKEM768. The browser client closes connections that are not DTLS 1.3, but browsers do not expose the key exchange group, so a browser-to-browser connection relies on the browsers' own preference for X25519MLKEM768.
