import {
  base64UrlDecode,
  base64UrlEncode,
  exportPublicKey,
  generateKeyPair,
  hash,
  listenAuth,
  parse,
  seal,
  verify,
  verifyWithKey,
  type ReceivedMessage,
  type WireMessage,
} from "./crypto.js";

// Two independent STUN providers: if one is unreachable or its port is
// blocked, server-reflexive candidates still come from the other. Cloudflare
// listens on the standard port 3478 and resolves over IPv6.
const DEFAULT_ICE_SERVERS: RTCIceServer[] = [
  { urls: ["stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"] },
];

const RECONNECT_BASE_MS = 1000;
const RECONNECT_MAX_MS = 30_000;
const TS_WINDOW_SECS = 30;
const CHALLENGE_SIZE = 32;
const DTLS_1_3 = "FEFC";
const CONN_CLEANUP_MS = 5_000;
// Delays before each ICE candidate POST retry. A lost candidate can be the
// only pair that would have connected, and a POST can fail transiently (for
// example a 404 while the peer's listener is still propagating across nodes).
const ICE_RETRY_DELAYS_MS = [250, 1_000];
// How long a candidate trickled after release waits for others to share its
// message. Each message costs a 4.6 KB signature and a relay round trip, so a
// short wait usually saves both.
const ICE_BATCH_WINDOW_MS = 50;
// Caps the JSON size of the candidates in one message. The relay rejects
// bodies over 32 KiB, and the base64 signature (6170 bytes) and the rest of
// the envelope (about 250 bytes) take part of that.
const ICE_BATCH_MAX_BYTES = 24 << 10;

const enc = new TextEncoder();
// The server writes an SSE keepalive every 20s. A stream silent for longer
// than this is dead, typically a socket that went half-open while the page
// was frozen in the background, and must be replaced before dialing over it.
const SSE_STALE_MS = 45_000;

export type SignalDirection = "inbound-sse" | "outbound-post";

export interface SignalEvent {
  direction: SignalDirection;
  remoteAddress: string;
  payload: string;
}

export interface ConnectOptions {
  serverUrl: string;
  rtcConfiguration?: RTCConfiguration;
  /** Provide an existing ML-DSA-87 key pair instead of generating a fresh one. */
  keyPair?: CryptoKeyPair;
  /**
   * Called after offer signature and timestamp verification, before a
   * PeerConnection is created or an answer sent. Return false to silently
   * drop the offer — no response is sent to the dialer, to avoid leaking
   * whether the key is active. If unset, all incoming connections are dropped.
   */
  acceptConnection?: (remoteAddress: string) => boolean | Promise<boolean>;
  /**
   * Called when an incoming offer has been verified and accepted, before
   * setRemoteDescription and before the answer is sent. Wire ondatachannel
   * and media track handlers here. The PC may still be closed by the library
   * if a subsequent ICE candidate fails auth.
   */
  onIncoming?: (pc: RTCPeerConnection, remoteAddress: string) => void;
  /**
   * Passive observer for every raw signaling payload sent or received.
   * Informational only — the callback cannot mutate or drop messages.
   */
  onSignal?: (event: SignalEvent) => void;
}

export type DialFailureCode =
  | "peer-not-connected"
  | "auth-failed"
  | "signaling-failed";

export class DialError extends Error {
  readonly code: DialFailureCode;
  readonly cause?: unknown;

  constructor(code: DialFailureCode, message: string, cause?: unknown) {
    super(message);
    this.name = "DialError";
    this.code = code;
    this.cause = cause;
  }
}

export type DialSetup = (pc: RTCPeerConnection) => void | Promise<void>;

/** Options for a single dial attempt. */
export interface DialInit {
  /** Abort the dial. Use AbortSignal.timeout(ms) for timeouts. */
  signal?: AbortSignal;
}

type DialSettler = {
  resolve: () => void;
  reject: (err: unknown) => void;
};

// Session holds the state for one active peer connection, keyed by
// "address:challenge". remoteKey is the peer's public key, pinned for this
// session. Outbound connections also set offerHash and settler, and have no
// remoteKey until the answer is verified.
type Session = {
  pc: RTCPeerConnection;
  remoteKey?: CryptoKey;
  offerHash?: string; // the answer must echo the hash of the offer we sent
  settler?: DialSettler; // set for outbound dials awaiting authentication
};

function isFresh(ts: unknown): boolean {
  return (
    typeof ts === "number" &&
    Math.abs(Math.floor(Date.now() / 1000) - ts) <= TS_WINDOW_SECS
  );
}

function isChallenge(s: string): boolean {
  try {
    return base64UrlDecode(s).length === CHALLENGE_SIZE;
  } catch {
    return false;
  }
}

export class ConnectClient {
  /**
   * Address identifying this client on the relay: the base64url-encoded SHA-256
   * hash of its public key. Share this so others can reach you via dial().
   */
  readonly address: string;

  private readonly keyPair: CryptoKeyPair;
  private readonly publicKey: string; // base64url, sent in offers and answers
  private readonly options: {
    serverUrl: string;
    rtcConfiguration: RTCConfiguration;
    acceptConnection?: (remoteAddress: string) => boolean | Promise<boolean>;
    onIncoming?: (pc: RTCPeerConnection, remoteAddress: string) => void;
    onSignal?: (event: SignalEvent) => void;
  };
  // Composite key "address:challenge" → Session. Including the challenge
  // allows a single remote address to have multiple simultaneous connections.
  private readonly sessions = new Map<string, Session>();
  private closed = false;
  private readonly abort = new AbortController();
  private nodeToken = ""; // received as raw token data line on SSE connect
  // Resolves when the SSE connection has delivered its first token. Reset at
  // the top of each runSSE iteration so Dial callers block during reconnects.
  private sseReadyResolve!: () => void;
  private sseReady: Promise<void> = new Promise(
    (r) => (this.sseReadyResolve = r),
  );
  private sseReadyResolved = false;
  // Time of the last bytes read from the SSE stream, keepalives included.
  private sseLastActivity = 0;
  // Aborts only the current SSE stream; runSSE then reconnects immediately.
  private sseAbort: AbortController | undefined;

  private constructor(
    keyPair: CryptoKeyPair,
    options: ConnectOptions,
    publicKey: string,
    address: string,
  ) {
    this.keyPair = keyPair;
    this.publicKey = publicKey;
    this.address = address;
    this.options = {
      serverUrl: options.serverUrl.replace(/\/$/, ""),
      rtcConfiguration: options.rtcConfiguration ?? {
        iceServers: DEFAULT_ICE_SERVERS,
      },
      acceptConnection: options.acceptConnection,
      onIncoming: options.onIncoming,
      onSignal: options.onSignal,
    };
  }

  /**
   * Create a ConnectClient, generating a fresh ML-DSA-87 identity (or using the
   * provided keyPair), then open an authenticated SSE stream.
   */
  static async create(options: ConnectOptions): Promise<ConnectClient> {
    const keyPair = options.keyPair ?? (await generateKeyPair());
    const publicKey = await exportPublicKey(keyPair.publicKey);
    const client = new ConnectClient(
      keyPair,
      options,
      base64UrlEncode(publicKey),
      await hash(publicKey),
    );
    void client.runSSE();
    return client;
  }

  /**
   * Open a connection to the peer identified by `remoteAddress`.
   *
   * setup is called before the first offer is created; add data channels,
   * media tracks, and event handlers there. Resolves after a verified answer
   * is applied; the returned PeerConnection may still be ICE/DTLS connecting.
   *
   * Pass `{ signal: AbortSignal.timeout(ms) }` to impose a dial timeout.
   */
  async dial(
    remoteAddress: string,
    setup: DialSetup,
    init?: DialInit,
  ): Promise<RTCPeerConnection> {
    const signal = init?.signal;
    if (signal?.aborted) {
      throw new DialError("signaling-failed", "dial aborted", signal.reason);
    }

    const challenge = base64UrlEncode(
      crypto.getRandomValues(new Uint8Array(CHALLENGE_SIZE)),
    );
    const pc = new RTCPeerConnection(this.options.rtcConfiguration);
    let settle!: DialSettler;
    const authenticated = new Promise<void>((resolve, reject) => {
      settle = { resolve, reject };
    });

    const key = this.sessionKey(remoteAddress, challenge);
    const session: Session = { pc, settler: settle };
    this.sessions.set(key, session);
    this.requireDtls13(key, pc);
    const releaseIce = this.wireIce(pc, remoteAddress, challenge);

    const onAbort = () =>
      settle.reject(
        new DialError("signaling-failed", "dial aborted", signal?.reason),
      );
    signal?.addEventListener("abort", onAbort, { once: true });

    try {
      this.replaceStaleSSE();
      // Wait for an active SSE connection before dialing. sseReady is reset at
      // the start of each runSSE iteration and resolved once the token arrives.
      await (signal
        ? Promise.race([
            this.sseReady,
            new Promise<never>((_, reject) =>
              signal.addEventListener(
                "abort",
                () =>
                  reject(
                    new DialError(
                      "signaling-failed",
                      "dial aborted",
                      signal.reason,
                    ),
                  ),
                { once: true },
              ),
            ),
          ])
        : this.sseReady);

      await setup(pc);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      const { wire, body } = await this.seal(remoteAddress, challenge, {
        type: "offer",
        data: offer.sdp!,
        ...(this.nodeToken ? { token: this.nodeToken } : {}),
      });
      session.offerHash = await hash(body);
      await this.post(remoteAddress, wire);
      releaseIce();
      await authenticated;
      signal?.removeEventListener("abort", onAbort);
      return pc;
    } catch (e) {
      signal?.removeEventListener("abort", onAbort);
      const err = this.toDialError(e);
      this.closeSession(key, err);
      throw err;
    }
  }

  /** Close the SSE stream and all peer connections. */
  close() {
    this.closed = true;
    this.abort.abort();
    for (const { pc, settler } of this.sessions.values()) {
      settler?.reject(new DialError("signaling-failed", "client closed"));
      pc.close();
    }
    this.sessions.clear();
  }

  // Blocks dialers until a new SSE stream is up. A no-op while already waiting.
  private armSseReady(): void {
    if (!this.sseReadyResolved) return;
    this.sseReadyResolved = false;
    this.sseReady = new Promise((r) => (this.sseReadyResolve = r));
  }

  // Drops the SSE stream if it has gone silent past the keepalive interval.
  private replaceStaleSSE(): void {
    if (!this.sseReadyResolved || !this.sseAbort) return;
    if (Date.now() - this.sseLastActivity < SSE_STALE_MS) return;
    this.armSseReady();
    this.sseAbort.abort();
  }

  private sessionKey(address: string, challenge: string): string {
    return `${address}:${challenge}`;
  }

  // Closes the session if it connects with anything older than DTLS 1.3, which
  // has no post-quantum key exchange. Browsers do not expose the negotiated
  // group, so the version is the strongest check available here.
  private requireDtls13(key: string, pc: RTCPeerConnection): void {
    pc.addEventListener("connectionstatechange", async () => {
      if (pc.connectionState !== "connected") return;
      const stats = await pc.getStats().catch(() => undefined);
      // A PC closed while its stats were being read has nothing left to check.
      if ((pc.connectionState as string) === "closed") return;
      const versions: string[] = [];
      stats?.forEach((s) => {
        if (s.type === "transport" && s.dtlsState === "connected") {
          versions.push(s.tlsVersion);
        }
      });
      if (versions.length === 0 || versions.some((v) => v !== DTLS_1_3)) {
        this.closeSession(
          key,
          new DialError("auth-failed", "connection did not use DTLS 1.3"),
        );
      }
    });
  }

  // Closes the session, optionally rejecting the settler with an error.
  // Safe to call with an error even if the settler has already fired.
  private closeSession(key: string, err?: unknown): void {
    const session = this.sessions.get(key);
    if (!session) return;
    if (err !== undefined) session.settler?.reject(err);
    session.pc.close();
    this.sessions.delete(key);
  }

  private toDialError(err: unknown): DialError {
    if (err instanceof DialError) return err;
    return new DialError("signaling-failed", "signaling failed", err);
  }

  // Buffers ICE candidates until the returned release function is called.
  // Every candidate message carries a full ML-DSA-87 signature, so candidates
  // are batched: everything gathered before release goes out together, and
  // candidates trickled after release wait up to ICE_BATCH_WINDOW_MS for
  // others to share their message. A batch is closed early when it would pass
  // ICE_BATCH_MAX_BYTES, so no message exceeds the relay's body limit.
  private wireIce(
    pc: RTCPeerConnection,
    remoteAddress: string,
    challenge: string,
    nodeToken?: string,
  ): () => void {
    let released = false;
    let full: RTCIceCandidateInit[][] = []; // closed batches
    let batch: RTCIceCandidateInit[] = []; // open batch
    let batchBytes = 0;
    let timer: ReturnType<typeof setTimeout> | undefined; // after release

    const flush = () => {
      clearTimeout(timer);
      timer = undefined;
      if (batch.length > 0) full.push(batch);
      for (const b of full) {
        void this.postCandidates(pc, remoteAddress, b, challenge, nodeToken);
      }
      full = [];
      batch = [];
      batchBytes = 0;
    };

    pc.onicecandidate = ({ candidate }) => {
      if (!candidate) {
        // Gathering is complete, so nothing else can join the open batch.
        if (released) flush();
        return;
      }
      const init = candidate.toJSON();
      const size = enc.encode(JSON.stringify(init)).length + 1; // + comma
      if (batch.length > 0 && batchBytes + size > ICE_BATCH_MAX_BYTES) {
        full.push(batch);
        batch = [];
        batchBytes = 0;
      }
      batch.push(init);
      batchBytes += size;
      if (!released) return;
      if (full.length > 0) flush();
      else timer ??= setTimeout(flush, ICE_BATCH_WINDOW_MS);
    };

    return () => {
      if (released) return;
      released = true;
      flush();
    };
  }

  // Fills in the sender fields of a message and signs it.
  private seal(
    remoteAddress: string,
    challenge: string,
    msg: Pick<WireMessage, "type" | "data" | "offerHash" | "token">,
  ): Promise<{ wire: string; body: string }> {
    return seal(this.keyPair.privateKey, {
      ...msg,
      from: this.address,
      to: remoteAddress,
      challenge,
      ...(msg.type === "candidate"
        ? {}
        : { ts: Math.floor(Date.now() / 1000), key: this.publicKey }),
    });
  }

  // Posts ICE candidates in one message, retrying on failure. Stops early once
  // the PC or the client is closed. Never throws.
  private async postCandidates(
    pc: RTCPeerConnection,
    remoteAddress: string,
    candidates: RTCIceCandidateInit[],
    challenge: string,
    nodeToken?: string,
  ): Promise<void> {
    for (let attempt = 0; ; attempt++) {
      try {
        const { wire } = await this.seal(remoteAddress, challenge, {
          type: "candidate",
          data: candidates,
        });
        await this.post(remoteAddress, wire, nodeToken);
        return;
      } catch {
        if (attempt >= ICE_RETRY_DELAYS_MS.length) return;
      }
      await this.sleep(ICE_RETRY_DELAYS_MS[attempt]);
      if (this.closed || pc.connectionState === "closed") return;
    }
  }

  private async post(
    remoteAddress: string,
    body: string,
    nodeToken?: string,
  ): Promise<void> {
    this.options.onSignal?.({
      direction: "outbound-post",
      remoteAddress,
      payload: body,
    });
    // redirect: 'follow' re-sends the full POST body on 307, which is correct:
    // the signed body is already computed and is valid at any node.
    const url = nodeToken
      ? `${this.options.serverUrl}/${remoteAddress}?t=${nodeToken}`
      : `${this.options.serverUrl}/${remoteAddress}`;
    const resp = await fetch(url, {
      method: "POST",
      body,
      redirect: "follow",
    });
    if (!resp.ok) {
      throw new DialError(
        resp.status === 404 ? "peer-not-connected" : "signaling-failed",
        `relay POST failed: ${resp.status}`,
      );
    }
  }

  // Dispatches one relayed message. Messages that do not belong to a session are
  // dropped. One that does, but fails verification, closes that session.
  private async dispatch(received: ReceivedMessage): Promise<void> {
    const { msg } = received;
    if (msg.to !== this.address || !isChallenge(msg.challenge)) return;

    const key = this.sessionKey(msg.from, msg.challenge);
    const session = this.sessions.get(key);
    if (!session) {
      if (msg.type === "offer") await this.handleOffer(key, received);
      return;
    }

    try {
      if (msg.type === "answer" && !session.remoteKey) {
        await this.handleAnswer(session, received);
      } else if (msg.type === "candidate" && session.remoteKey) {
        await this.handleCandidates(session.pc, session.remoteKey, received);
      }
    } catch (e) {
      this.closeSession(key, this.toDialError(e));
    }
  }

  // Handles an incoming offer: verifies timestamp, sender key and signature;
  // calls acceptConnection; creates PC; calls onIncoming; sends answer.
  private async handleOffer(
    key: string,
    received: ReceivedMessage,
  ): Promise<void> {
    const { msg, body } = received;
    if (!isFresh(msg.ts) || typeof msg.data !== "string") return;
    const remoteKey = await verifyWithKey(received);
    if (!remoteKey || !this.options.acceptConnection) return;

    const accepted = await Promise.resolve(
      this.options.acceptConnection(msg.from),
    ).catch(() => false);
    if (!accepted) return;

    const incoming = new RTCPeerConnection(this.options.rtcConfiguration);
    const releaseIce = this.wireIce(
      incoming,
      msg.from,
      msg.challenge,
      msg.token,
    );
    this.sessions.set(key, { pc: incoming, remoteKey });
    this.requireDtls13(key, incoming);

    try {
      // Before setRemoteDescription, which fires the track events.
      this.options.onIncoming?.(incoming, msg.from);
      await incoming.setRemoteDescription({ type: "offer", sdp: msg.data });
      const answer = await incoming.createAnswer();
      await incoming.setLocalDescription(answer);
      const { wire } = await this.seal(msg.from, msg.challenge, {
        type: "answer",
        data: answer.sdp!,
        offerHash: await hash(body),
      });
      await this.post(msg.from, wire, msg.token);
      releaseIce();
    } catch (e) {
      this.closeSession(key);
      throw e;
    }
  }

  // Verifies the answer, including that it responds to the exact offer we sent,
  // then pins the remote key and applies the remote description.
  private async handleAnswer(
    session: Session,
    received: ReceivedMessage,
  ): Promise<void> {
    const { msg } = received;
    const remoteKey =
      isFresh(msg.ts) &&
      session.offerHash !== undefined &&
      msg.offerHash === session.offerHash &&
      (await verifyWithKey(received));
    if (!remoteKey || typeof msg.data !== "string") {
      throw new DialError("auth-failed", "failed to authenticate answer");
    }
    await session.pc.setRemoteDescription({ type: "answer", sdp: msg.data });
    session.remoteKey = remoteKey;
    session.settler?.resolve();
    session.settler = undefined;
  }

  // Verifies the message with the session's pinned key, then adds its candidates.
  private async handleCandidates(
    pc: RTCPeerConnection,
    remoteKey: CryptoKey,
    received: ReceivedMessage,
  ): Promise<void> {
    const { data } = received.msg;
    if (!(await verify(remoteKey, received)) || !Array.isArray(data)) {
      throw new DialError(
        "auth-failed",
        "failed to authenticate ICE candidates",
      );
    }
    for (const candidate of data as RTCIceCandidateInit[]) {
      // One unusable candidate must not end the session.
      await pc.addIceCandidate(candidate).catch(() => {});
    }
  }

  // Resolves after ms, or immediately if the client is closed.
  private sleep(ms: number): Promise<void> {
    return new Promise<void>((resolve) => {
      const t = setTimeout(resolve, ms);
      this.abort.signal.addEventListener(
        "abort",
        () => {
          clearTimeout(t);
          resolve();
        },
        { once: true },
      );
    });
  }

  private async runSSE(): Promise<void> {
    const dec = new TextDecoder();
    let backoff = RECONNECT_BASE_MS;

    const cleanupId = setInterval(() => {
      this.replaceStaleSSE();
      for (const [key, session] of this.sessions) {
        if (
          session.pc.connectionState === "failed" ||
          session.pc.connectionState === "closed"
        ) {
          session.settler?.reject(
            new DialError(
              "signaling-failed",
              "peer connection closed before authentication",
            ),
          );
          session.pc.close();
          this.sessions.delete(key);
        }
      }
    }, CONN_CLEANUP_MS);
    this.abort.signal.addEventListener(
      "abort",
      () => clearInterval(cleanupId),
      { once: true },
    );

    while (!this.closed) {
      // Re-arm before each connection attempt so Dial callers block while
      // disconnected or reconnecting.
      this.armSseReady();
      const sseAbort = new AbortController();
      this.sseAbort = sseAbort;
      // Tracks whether the stream closed cleanly (server-initiated, e.g. node
      // eviction due to HRW ownership change) vs. due to an error.
      let cleanClose = false;
      try {
        // A binary body has no Content-Type, so browsers skip the CORS preflight.
        const resp = await fetch(`${this.options.serverUrl}/listen`, {
          method: "POST",
          body: await listenAuth(this.keyPair),
          signal: AbortSignal.any([this.abort.signal, sseAbort.signal]),
        });

        if (!resp.ok || !resp.body)
          throw new Error(`SSE connect failed: ${resp.status}`);

        backoff = RECONNECT_BASE_MS;
        this.sseLastActivity = Date.now();

        const reader = resp.body.getReader();
        let buf = "";
        let firstData = true;

        for (;;) {
          const { done, value } = await reader.read();
          if (done) {
            cleanClose = true;
            break;
          }
          this.sseLastActivity = Date.now();
          buf += dec.decode(value, { stream: true });
          let nl: number;
          while ((nl = buf.indexOf("\n")) >= 0) {
            const line = buf.slice(0, nl).trimEnd();
            buf = buf.slice(nl + 1);
            // trimEnd turns an empty token line ("data: ") into "data:".
            if (!line.startsWith("data:")) continue;
            const data = line.slice(line.startsWith("data: ") ? 6 : 5);
            if (firstData) {
              firstData = false;
              this.nodeToken = data;
              this.sseReadyResolved = true;
              this.sseReadyResolve();
              continue;
            }
            // Process sequentially to preserve offer-before-candidate ordering.
            // Errors are isolated per message — a bad message must not reconnect the SSE.
            this.options.onSignal?.({
              direction: "inbound-sse",
              remoteAddress: this.address,
              payload: data,
            });
            const msg = parse(data);
            if (msg)
              await this.dispatch(msg).catch((e) =>
                console.error("[signaling]", e),
              );
          }
        }
      } catch (e: unknown) {
        if (this.closed) return;
        // A stale stream was dropped on purpose; reconnect without delay.
        if (sseAbort.signal.aborted) continue;
        if (e instanceof DOMException && e.name === "AbortError") return;
        backoff = Math.min(backoff * 2, RECONNECT_MAX_MS);
      }

      // On clean close (server evicted this connection, e.g. HRW ownership
      // change after scale-out), reconnect immediately so the client quickly
      // lands on the new owner.
      // On error, delay with exponential backoff + jitter to avoid thundering
      // herd when a node goes down and many clients reconnect simultaneously.
      if (!cleanClose) {
        await this.sleep(backoff + Math.random() * 1000);
      }
    }
  }
}
