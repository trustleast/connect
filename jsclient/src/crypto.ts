// ML-DSA context strings, one per signing use. They prevent a signature made
// for one purpose from being accepted for another. Must match across all
// client implementations.
const CONTEXT_SSE = "connect.sse.v2";
const MESSAGE_CONTEXTS: Record<string, string> = {
  offer: "connect.offer.v2",
  answer: "connect.answer.v2",
  candidate: "connect.ice.v2",
};

const ALGORITHM = "ML-DSA-87";

const enc = new TextEncoder();

/**
 * The signed part of a relayed message. Every field is covered by the
 * signature, and receivers ignore fields and types they do not know.
 */
export type WireMessage = {
  type: string; // "offer" | "answer" | "candidate"
  from: string; // sender address
  to: string; // recipient address
  challenge: string; // base64url(random[32]), set by dialer, echoed in all replies
  data: unknown; // SDP string, or an array of RTCIceCandidateInit
  ts?: number; // unix seconds; offers and answers only
  key?: string; // base64url sender public key; offers and answers only
  offerHash?: string; // base64url(SHA-256(offer JSON)); answers only
  token?: string; // sender's node routing token; offers only
};

/**
 * A parsed but not yet verified message. `body` holds the JSON exactly as
 * received, because that is what the signature covers.
 */
export type ReceivedMessage = { msg: WireMessage; body: string; sig: string };

/** URL-safe base64 without padding. */
export function base64UrlEncode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

export function base64UrlDecode(str: string): Uint8Array<ArrayBuffer> {
  const std = str.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(std), (c) => c.charCodeAt(0));
}

/** base64url(SHA-256(data)). The hash of a public key is its owner's address. */
export async function hash(data: Uint8Array<ArrayBuffer> | string): Promise<string> {
  const bytes = typeof data === "string" ? enc.encode(data) : data;
  return base64UrlEncode(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
  );
}

// TypeScript's DOM types do not include ML-DSA or the "raw-public" key format.

export async function generateKeyPair(): Promise<CryptoKeyPair> {
  return (await crypto.subtle.generateKey(ALGORITHM, false, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
}

export async function exportPublicKey(
  key: CryptoKey,
): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(
    await crypto.subtle.exportKey("raw-public" as "raw", key),
  );
}

function importPublicKey(bytes: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw-public" as "raw", bytes, ALGORITHM, true, [
    "verify",
  ]);
}

function params(context: string): Algorithm {
  return { name: ALGORITHM, context: enc.encode(context) } as Algorithm;
}

async function sign(
  key: CryptoKey,
  context: string,
  data: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.sign(params(context), key, data));
}

/**
 * Signs msg and returns its wire form, base64url(signature) "." JSON, along
 * with the signed JSON. JSON.stringify emits no raw newlines, so the result is
 * safe to frame as SSE.
 */
export async function seal(
  key: CryptoKey,
  msg: WireMessage,
): Promise<{ wire: string; body: string }> {
  const body = JSON.stringify(msg);
  const sig = await sign(key, MESSAGE_CONTEXTS[msg.type], enc.encode(body));
  return { wire: `${base64UrlEncode(sig)}.${body}`, body };
}

/** Decodes a wire message without verifying it. Returns null if malformed. */
export function parse(wire: string): ReceivedMessage | null {
  const dot = wire.indexOf(".");
  if (dot < 0) return null;
  const body = wire.slice(dot + 1);
  try {
    const msg = JSON.parse(body);
    if (
      typeof msg?.type === "string" &&
      typeof msg.from === "string" &&
      typeof msg.to === "string" &&
      typeof msg.challenge === "string"
    ) {
      return { msg, body, sig: wire.slice(0, dot) };
    }
  } catch {
    // Not JSON.
  }
  return null;
}

/** Checks a message's signature. Never throws. */
export async function verify(
  key: CryptoKey,
  { msg, body, sig }: ReceivedMessage,
): Promise<boolean> {
  try {
    return await crypto.subtle.verify(
      params(MESSAGE_CONTEXTS[msg.type]),
      key,
      base64UrlDecode(sig),
      enc.encode(body),
    );
  } catch {
    return false;
  }
}

/**
 * Verifies an offer or answer, which carry the sender's public key: the key must
 * hash to the sender's address and the signature must be valid. Returns the key
 * for use in the rest of the session, or null on any failure.
 */
export async function verifyWithKey(
  received: ReceivedMessage,
): Promise<CryptoKey | null> {
  const { msg } = received;
  try {
    if (typeof msg.key !== "string") return null;
    const bytes = base64UrlDecode(msg.key);
    if ((await hash(bytes)) !== msg.from) return null;
    const key = await importPublicKey(bytes);
    return (await verify(key, received)) ? key : null;
  } catch {
    return null;
  }
}

/**
 * Body that authenticates an SSE subscription:
 *   public key ‖ signature(ts ‖ hostname) ‖ ts
 *
 * Naming the server stops it from replaying the signature to another one.
 */
export async function listenAuth(
  keyPair: CryptoKeyPair,
  hostname: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const ts = new Uint8Array(8);
  new DataView(ts.buffer).setBigUint64(0, BigInt(Math.floor(Date.now() / 1000)));
  const sig = await sign(
    keyPair.privateKey,
    CONTEXT_SSE,
    concat(ts, enc.encode(hostname)),
  );
  return concat(await exportPublicKey(keyPair.publicKey), sig, ts);
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}
