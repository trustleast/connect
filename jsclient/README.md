# @trustleast/connect

> [!WARNING]
> The authentication flow in this library is experimental. It has not been professionally audited or formally verified. Review the design and use it at your own risk.

A browser WebRTC client that uses Ed25519 keys as peer identities. Signaling goes through a [Connect](https://github.com/trustleast/connect) relay. The library treats that relay as untrusted. It signs every offer, answer, and ICE candidate, and it verifies each one before it reaches WebRTC. A malicious relay cannot impersonate a peer or put itself in the middle of the connection.

You get back a normal `RTCPeerConnection`. The library does not wrap data channels or media tracks.

## Install

```sh
npm install @trustleast/connect
```

The library needs a runtime with WebRTC and Ed25519 in WebCrypto (`crypto.subtle`). Current Chrome, Firefox, and Safari support both.

## Quick start

### Answer incoming connections

```ts
import { ConnectClient } from "@trustleast/connect";

const client = await ConnectClient.create({
  serverUrl: "https://signal.example.com",

  // Decide who may connect. If you leave this unset, all offers are dropped.
  acceptConnection: (remoteKey) => true,

  // Attach handlers before the answer is sent.
  onIncoming: (pc, remoteKey) => {
    pc.ondatachannel = ({ channel }) => {
      channel.onmessage = ({ data }) => {
        if (data === "ping") channel.send("pong");
      };
    };
  },
});

// Share this so other peers can dial you.
console.log(client.pubkey);
```

### Dial a peer

```ts
import { ConnectClient, DialError } from "@trustleast/connect";

const client = await ConnectClient.create({
  serverUrl: "https://signal.example.com",
});

// Convert the peer's base64url pubkey string to a CryptoKey.
const remoteKey = await crypto.subtle.importKey(
  "raw",
  base64UrlDecode(remotePubkey),
  "Ed25519",
  true,
  ["verify"],
);

try {
  const pc = await client.dial(
    remoteKey,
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

function base64UrlDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(b64 + "=".repeat((4 - (s.length % 4)) % 4)), (c) =>
    c.charCodeAt(0),
  );
}
```

`dial` resolves after the library verifies and applies the answer. ICE and DTLS can still be in progress at that time. Use the data channel `open` event or `pc.onconnectionstatechange` to know when the connection is usable.

## API

### `ConnectClient.create(options): Promise<ConnectClient>`

Creates a client and opens an authenticated SSE stream to the relay. If the stream drops, the client reconnects with backoff.

| Option | Type | Description |
| --- | --- | --- |
| `serverUrl` | `string` | Base URL of the signaling relay. Required. |
| `keyPair` | `CryptoKeyPair` | Ed25519 identity to use. If unset, the client generates a new non-extractable key pair, so the identity changes on each page load. |
| `rtcConfiguration` | `RTCConfiguration` | Passed to every `RTCPeerConnection`. The default uses Cloudflare and Google STUN servers. Add TURN servers here if peers are behind restrictive NATs. |
| `acceptConnection` | `(remoteKey: CryptoKey) => boolean \| Promise<boolean>` | Called after the library verifies an offer's signature and timestamp, before it creates a PeerConnection. Return `false` to drop the offer. The dialer gets no response, so it cannot learn that your key is online. If unset, all incoming offers are dropped. |
| `onIncoming` | `(pc: RTCPeerConnection, remoteKey: CryptoKey) => void` | Called for each accepted offer, before the answer is sent. Attach `ondatachannel` and `ontrack` handlers here. |
| `onSignal` | `(event: SignalEvent) => void` | Read-only observer for every raw signaling payload sent or received. Use it for debugging. |

To keep the same identity across sessions, generate a key pair once and store it, for example in IndexedDB:

```ts
const keyPair = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
```

### `client.pubkey: string`

The base64url-encoded raw Ed25519 public key for this client. Other peers dial this value.

### `client.dial(remoteKey, setup, init?): Promise<RTCPeerConnection>`

Dials the peer that owns `remoteKey`.

- `setup(pc)` runs before the offer is created. Add data channels, tracks, and event handlers in it. It can be async.
- `init.signal` is an optional `AbortSignal` that cancels the dial.

The promise rejects with a `DialError`. Its `code` is one of:

| Code | Meaning |
| --- | --- |
| `peer-not-connected` | The relay has no active listener for that pubkey. |
| `auth-failed` | The answer or an ICE candidate failed verification. The PeerConnection is closed. |
| `signaling-failed` | The relay request failed, the dial was aborted, or the client was closed. |

### `client.close(): void`

Closes the SSE stream and every PeerConnection that the client owns.

## Security behavior

- The library verifies every signature before it calls `setRemoteDescription` or `addIceCandidate`. WebRTC never parses unauthenticated SDP.
- Each dial uses a new random 32-byte challenge. Answers and ICE candidates must echo it.
- Offer and answer timestamps must be within ±30 seconds of local time. Keep device clocks synced.
- The DTLS fingerprints are inside the signed SDPs. This binds the WebRTC session to the Ed25519 identities.
- If any check fails, the library closes the PeerConnection. It does not report a separate error to the remote peer. The application sees the connection close.

The full protocol and security argument are in [connection-flow.md](https://github.com/trustleast/connect/blob/main/connection-flow.md).

## Compatibility

The package version is `MAJOR.MINOR.PATCH`. `MAJOR.MINOR` is the protocol line. This client interoperates with any Connect client on the same line, including the [Go client](https://github.com/trustleast/connect/tree/main/goclient).

## License

Apache-2.0
