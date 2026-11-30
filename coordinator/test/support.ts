import { env, SELF, runInDurableObject } from "cloudflare:test";
import { decodeB64Url, decodeHex, encodeB64Url, encodeHex, sha256, utf8 } from "../src/bytes";
import { sourceObjectName } from "../src/gate";
import { protocol } from "../src/protocol";
import type { SessionDO } from "../src/session";
import { signBytes } from "../src/sign";

export const ORIGIN = "http://127.0.0.1:8787";
export const SHARE_URI =
  "hysteria2://example-auth-not-a-secret@192.0.2.1:443/?sni=example.invalid";
export const CIPHERTEXT = "example-ciphertext-not-a-secret";

export interface Receiver {
  raw: Uint8Array;
  b64: string;
  privateKey: CryptoKey;
}

export interface OpenedSession {
  name: string;
  stub: DurableObjectStub<SessionDO>;
  capability: string;
  key: Uint8Array;
}

export interface SessionDump {
  columns: string[];
  text: string;
  pubkey: string | null;
  state: string | null;
  op: number | null;
  envelope: string | null;
  envelopeSha256: string | null;
  expiresAt: number | null;
  alarm: number | null;
}

let sourceOctet = 20;

export function nextSource(): string {
  sourceOctet += 1;
  if (sourceOctet > 230) throw new Error("source-space");
  return `192.0.2.${sourceOctet}`;
}

export function exampleBytes(label: string): Uint8Array {
  const text = `example-${label}-not-a-secret`;
  const encoded = utf8(text);
  if (encoded.length > protocol.capability_bytes) throw new Error("fixture-length");
  const out = new Uint8Array(protocol.capability_bytes);
  out.set(encoded);
  for (let i = encoded.length; i < out.length; i++) out[i] = 0x21;
  return out;
}

export function exampleEnvelope(ctText = CIPHERTEXT): string {
  return JSON.stringify({
    v: protocol.version,
    aead: protocol.envelope.aead,
    nonce: encodeB64Url(new Uint8Array(protocol.envelope.nonce_bytes).fill(0x22)),
    ct: encodeB64Url(utf8(ctText)),
  });
}

export async function sealRealEnvelope(
  sessionHashHex: string,
  key: Uint8Array,
  plaintext: string,
): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(protocol.envelope.nonce_bytes));
  const aad = new Uint8Array(utf8(protocol.envelope.name).length + 1 + 32);
  aad.set(utf8(protocol.envelope.name), 0);
  aad[utf8(protocol.envelope.name).length] = 0;
  aad.set(hexOf(sessionHashHex), utf8(protocol.envelope.name).length + 1);
  const cryptoKey = await crypto.subtle.importKey("raw", new Uint8Array(key), { name: "AES-GCM" }, false, [
    "encrypt",
  ]);
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    cryptoKey,
    utf8(plaintext),
  );
  return JSON.stringify({
    v: protocol.version,
    aead: protocol.envelope.aead,
    nonce: encodeB64Url(iv),
    ct: encodeB64Url(new Uint8Array(ctBuf)),
  });
}

export async function receiver(): Promise<Receiver> {
  const key = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  if (!("publicKey" in key)) throw new Error("keypair");
  const exported = await crypto.subtle.exportKey("raw", key.publicKey);
  const raw =
    exported instanceof ArrayBuffer
      ? new Uint8Array(exported)
      : exported instanceof Uint8Array
        ? new Uint8Array(exported)
        : null;
  if (!raw || raw.length !== protocol.pubkey_bytes) throw new Error("pubkey");
  return { raw, b64: encodeB64Url(raw), privateKey: key.privateKey };
}

export function bytesOf(value: string, size: number): Uint8Array {
  const bytes = decodeB64Url(value);
  if (!bytes || bytes.length !== size) throw new Error("bytes");
  return bytes;
}

export function hexOf(value: string): Uint8Array {
  const bytes = decodeHex(value);
  if (!bytes) throw new Error("hex");
  return bytes;
}

export async function issueGrant(source = nextSource()): Promise<{ id: string; source_name: string }> {
  const source_name = await sourceObjectName(source);
  const granted = await env.GATE.getByName(source_name).tryAdmit(Date.now());
  if (!granted) throw new Error("grant");
  return { id: granted.id, source_name };
}

export async function signedHello(who: Receiver, sessionHash: string, origin = ORIGIN): Promise<string> {
  const sig = await signBytes(
    "hello",
    {
      origin,
      receiver_pubkey: who.raw,
      pubkey: who.raw,
      session_hash: hexOf(sessionHash),
    },
    who.privateKey,
  );
  return encodeB64Url(sig);
}

export async function signedWsHello(
  who: Receiver,
  sessionHash: string,
  nonce: string,
  origin = ORIGIN,
): Promise<string> {
  const sig = await signBytes(
    "ws_hello",
    {
      origin,
      server_nonce: bytesOf(nonce, protocol.nonce_bytes),
      receiver_pubkey: who.raw,
      pubkey: who.raw,
      session_hash: hexOf(sessionHash),
    },
    who.privateKey,
  );
  return encodeB64Url(sig);
}

export async function signedWait(
  who: Receiver,
  sessionHash: string,
  counter: number,
  origin = ORIGIN,
): Promise<string> {
  const sig = await signBytes(
    "wait",
    {
      origin,
      receiver_pubkey: who.raw,
      pubkey: who.raw,
      session_hash: hexOf(sessionHash),
      counter,
    },
    who.privateKey,
  );
  return encodeB64Url(sig);
}

export async function signedAck(
  who: Receiver,
  sessionHash: string,
  counter: number,
  envelopeSha256: string,
  origin = ORIGIN,
): Promise<string> {
  const sig = await signBytes(
    "ack",
    {
      origin,
      receiver_pubkey: who.raw,
      pubkey: who.raw,
      session_hash: hexOf(sessionHash),
      counter,
      envelope_sha256: hexOf(envelopeSha256),
    },
    who.privateKey,
  );
  return encodeB64Url(sig);
}

export async function openSession(label: string, who: Receiver): Promise<OpenedSession> {
  const secret = exampleBytes(label);
  const key = exampleBytes(`${label}k`);
  const name = encodeHex(await sha256(secret));
  const stub = env.SESSION.getByName(name);
  const grant = await issueGrant();
  const signature = await signedHello(who, name);
  const hello = await stub.hello({
    sessionHash: name,
    pubkey: who.b64,
    signature,
    origin: ORIGIN,
    grant_id: grant.id,
    grant_source: grant.source_name,
  });
  if (hello.error) throw new Error(hello.error);
  return { name, stub, capability: encodeB64Url(secret), key };
}

export async function dumpSession(name: string): Promise<SessionDump> {
  return runInDurableObject(env.SESSION.getByName(name), async (_instance, state) => {
    const columns = state.storage.sql
      .exec<{ name: string }>("PRAGMA table_info(session)")
      .toArray()
      .map((column) => column.name);
    const rows = state.storage.sql
      .exec<{
        pubkey: string | null;
        state: string | null;
        op: number | null;
        envelope: string | null;
        envelope_sha256: string | null;
        expires_at: number | null;
      }>("SELECT pubkey, state, op, envelope, envelope_sha256, expires_at FROM session WHERE id = 1")
      .toArray();
    const all = state.storage.sql.exec("SELECT * FROM session WHERE id = 1").toArray();
    const alarm = await state.storage.getAlarm();
    const row = rows[0];
    return {
      columns,
      text: JSON.stringify({ columns, all }),
      pubkey: row?.pubkey ?? null,
      state: row?.state ?? null,
      op: row?.op === null || row?.op === undefined ? null : Number(row.op),
      envelope: row?.envelope ?? null,
      envelopeSha256: row?.envelope_sha256 ?? null,
      expiresAt: row?.expires_at === null || row?.expires_at === undefined ? null : Number(row.expires_at),
      alarm: alarm ?? null,
    };
  });
}

export async function setSessionExpiry(name: string, expiresAt: number): Promise<void> {
  await runInDurableObject(env.SESSION.getByName(name), async (_instance, state) => {
    state.storage.sql.exec("UPDATE session SET expires_at = ? WHERE id = 1", expiresAt);
  });
}

export async function post(
  path: string,
  body: unknown,
  source = nextSource(),
): Promise<{ status: number; text: string; json: Record<string, unknown>; headers: Headers }> {
  const response = await SELF.fetch(`${ORIGIN}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "CF-Connecting-IP": source,
    },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = {};
  }
  return { status: response.status, text, json, headers: response.headers };
}
