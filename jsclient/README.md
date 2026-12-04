# @trustleast/connect

> [!WARNING]
> The authentication flow in this library is experimental. It has not been professionally audited or formally verified. Review the design and use it at your own risk.

A browser WebRTC client that uses post-quantum ML-DSA-87 keys as peer identities. Signaling goes through a [Connect](https://github.com/trustleast/connect) relay. The library treats that relay as untrusted. It signs every offer, answer, and ICE candidate, and it verifies each one before it reaches WebRTC. A malicious relay cannot impersonate a peer or put itself in the middle of the connection.

You get back a normal `RTCPeerConnection`. The library does not wrap data channels or media tracks.

## Install

```sh
npm install @trustleast/connect
```

The library needs ML-DSA in WebCrypto (`crypto.subtle`) and DTLS 1.3 in WebRTC. Chrome 155 and later support both. Firefox and Safari do not support ML-DSA yet.

## Quick start

### Answer incoming connections

```ts
import { ConnectClient } from "@trustleast/connect";

const client = await ConnectClient.create({
  serverUrl: "https://signal.example.com",

  // Decide who may connect. If you leave this unset, all offers are dropped.
  acceptConnection: (remoteAddress) => true,

  // Attach handlers before the answer is sent.
  onIncoming: (pc, remoteAddress) => {
    pc.ondatachannel = ({ channel }) => {
      channel.onmessage = ({ data }) => {
        if (data === "ping") channel.send("pong");
      };
    };
  },
});

// Share this so other peers can dial you.
console.log(client.address);
```

### Dial a peer

```ts
import { ConnectClient, DialError } from "@trustleast/connect";

const client = await ConnectClient.create({
  serverUrl: "https://signal.example.com",
});

try {
  const pc = await client.dial(
    remoteAddress,
    (pc) => {
      // Add data channels and tracks here, before the offer is created.
      const dc = pc.createDataChannel("chat");
      dc.onopen = () => dc.send("ping");
      dc.onmessage = ({ data }) => console.log("got", data);
    },
    { signal: AbortSignal.timeout(30_000) },
  );
} catch (err) {
  if (err instanceof DialError && err.code === "peer-not-connected") {
    // The peer is not listening on the relay.
  }
  throw err;
}
```

`dial` resolves after the library verifies and applies the answer. ICE and DTLS can still be in progress at that time. Use the data channel `open` event or `pc.onconnectionstatechange` to know when the connection is usable.

## API

### `ConnectClient.create(options): Promise<ConnectClient>`

Creates a client and opens an authenticated SSE stream to the relay. If the stream drops, the client reconnects with backoff.

| Option | Type | Description |
| --- | --- | --- |
| `serverUrl` | `string` | Base URL of the signaling relay. Required. |
| `keyPair` | `CryptoKeyPair` | ML-DSA-87 identity to use. If unset, the client generates a new non-extractable key pair, so the identity changes on each page load. |
| `rtcConfiguration` | `RTCConfiguration` | Passed to every `RTCPeerConnection`. The default uses Cloudflare and Google STUN servers. Add TURN servers here if peers are behind restrictive NATs. |
| `acceptConnection` | `(remoteAddress: string) => boolean \| Promise<boolean>` | Called after the library verifies an offer's signature and timestamp, before it creates a PeerConnection. Return `false` to drop the offer. The dialer gets no response, so it cannot learn that your address is online. If unset, all incoming offers are dropped. |
| `onIncoming` | `(pc: RTCPeerConnection, remoteAddress: string) => void` | Called for each accepted offer, before the answer is sent. Attach `ondatachannel` and `ontrack` handlers here. |
| `onSignal` | `(event: SignalEvent) => void` | Read-only observer for every raw signaling payload sent or received. Use it for debugging. |

To keep the same identity across sessions, generate a key pair once and store it, for example in IndexedDB:

```ts
const keyPair = await crypto.subtle.generateKey("ML-DSA-87", false, ["sign", "verify"]);
```

### `client.address: string`

The base64url-encoded SHA-256 hash of this client's public key. Other peers dial this value and use it in allowlists.

### `client.dial(remoteAddress, setup, init?): Promise<RTCPeerConnection>`

Dials the peer at `remoteAddress`.

- `setup(pc)` runs before the offer is created. Add data channels, tracks, and event handlers in it. It can be async.
- `init.signal` is an optional `AbortSignal` that cancels the dial.

The promise rejects with a `DialError`. Its `code` is one of:

| Code | Meaning |
| --- | --- |
| `peer-not-connected` | The relay has no active listener for that address. |
| `auth-failed` | The answer or an ICE candidate failed verification, or the connection did not use DTLS 1.3. The PeerConnection is closed. |
| `signaling-failed` | The relay request failed, the dial was aborted, or the client was closed. |

### `client.close(): void`

Closes the SSE stream and every PeerConnection that the client owns.

## Security behavior

- The library verifies every signature before it calls `setRemoteDescription` or `addIceCandidate`. WebRTC never parses unauthenticated SDP.
- Each dial uses a new random 32-byte challenge. Answers and ICE candidates must echo it.
- Offer and answer timestamps must be within ±30 seconds of local time. Keep device clocks synced.
- The DTLS fingerprints are inside the signed SDPs. This binds the WebRTC session to the ML-DSA identities.
- Connections that do not use DTLS 1.3 are closed. The DTLS certificate is still a classical P-256 key. See [post-quantum status](https://github.com/trustleast/connect/blob/main/connection-flow.md#post-quantum-status).
- If any check fails, the library closes the PeerConnection. It does not report a separate error to the remote peer. The application sees the connection close.

The full protocol and security argument are in [connection-flow.md](https://github.com/trustleast/connect/blob/main/connection-flow.md).

## Compatibility

The package version is `MAJOR.MINOR.PATCH`. `MAJOR.MINOR` is the protocol line. This client interoperates with any Connect client on the same line, including the [Go client](https://github.com/trustleast/connect/tree/main/goclient).

## License

Apache-2.0
