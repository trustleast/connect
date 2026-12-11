# Connect

> [!WARNING]
> This project includes an experimental authentication flow for WebRTC signaling messages. It has not been professionally audited, formally verified, or battle-tested against real adversaries. Do not treat it as a security product. Review the design, read the code, run your own tests, and use it at your own risk.

Connect is an authenticated WebRTC signaling relay and matching client libraries.
Authentication is done over post-quantum ML-DSA-87 signatures and allows you to establish you are talking to who you intend to be talking to over malicious signaling servers.
This project is built to be a public good.
Signaling will remain free and terraform to run it yourself is available.

The server is intentionally a dumb pipe: clients POST opaque bytes to `/{address}`, and the server forwards those bytes to the active Server-Sent Events stream for that address. An address is the SHA-256 hash of a client's public key.
The server does not parse SDP, does not inspect ICE candidates, does not build envelopes, and does not own application semantics.

The goal is to keep the relay simple enough that protocol changes live in clients, not in the server.
Client libraries are responsible for signing, verifying, session binding, authorization policy, and deciding what an incoming message means.

## What This Is

- A Go signaling server for relaying small opaque WebRTC signaling payloads.
- Terraform modules under `terraform/` showing one way to run the relay on AWS with Cloudflare DNS registration.
- A TypeScript client library in `jsclient/`.
- A Go client library in `goclient/`.

## What This Is Not

- Not a TURN server.
- Not a WebRTC media or data relay.
- Not a user registry, identity provider, or key directory.

## Design Intent

The server owns only transport mechanics:

- `POST /listen` opens an authenticated SSE stream for the caller's address.
- `POST /{address}` relays the request body to that stream.
- Only one active listener is allowed per address.
- POST bodies are rejected if they contain `\n` or `\r`, because payloads are written directly into SSE frames.
- POST bodies are size-limited to keep this as a signaling channel, not a data channel.

Authentication is asymmetric by design. Subscribing to an address requires a signature from its key so callers cannot squat on someone else's receive channel. Sending to a pubkey has no server-side authentication because the server does not know which senders a recipient expects. Sender authentication is a client-layer responsibility.

## Authentication Model

The client libraries treat the signaling relay as untrusted. Offers, answers, and ICE candidates are carried in client-owned JSON messages, each signed with ML-DSA-87. Connections use DTLS 1.3 with the X25519MLKEM768 key exchange.

At a high level:

1. The dialer signs an offer with a fresh random challenge, timestamp, intended recipient address, and offer SDP, and includes its public key.
2. The answerer checks the key against the sender's address and verifies the offer before applying the remote description.
3. The answerer signs the answer over the same challenge, a fresh timestamp, the hash of the exact offer it received, and the answer SDP, and includes its public key.
4. The dialer verifies the answer before applying it.
5. ICE candidates are signed and bound to the session challenge.

Any verification failure closes the relevant `RTCPeerConnection`.

Read [connection-flow.md](connection-flow.md) for the full sequence, the security rationale, and what is not post-quantum yet.

## Creating New Clients

Client libraries should do their best to minimize wrapping WebRTC and leaving the API as exposed as possible.

Use [connection-flow.md](connection-flow.md) as the protocol spec, and run the
[spec tester](goclient/cmd/spec-tester/README.md) against new implementations.
The tester exercises both dialer and answerer behavior, checks signing and
message ordering invariants, and verifies that an authenticated WebRTC
connection can answer a challenge over a data channel.
