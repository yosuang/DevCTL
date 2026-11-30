import { expect, it } from "vitest";
import envelopeSource from "../src/envelope.ts?raw";
import gateSource from "../src/gate.ts?raw";
import { protocol } from "../src/protocol";
import sessionSource from "../src/session.ts?raw";
import { signedMessage } from "../src/sign";

const encoder = new TextEncoder();

function join(parts: Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.byteLength;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

async function digest(parts: Uint8Array[]): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", join(parts)));
}

it("publishes one vocabulary for states, errors, envelopes, and signature order", async () => {
  expect(protocol.version).toBe(1);
  expect(protocol.session_states).toEqual(["active", "submitted", "consumed", "expired"]);
  expect(protocol.terminal_states).toEqual(["consumed", "expired"]);
  expect(protocol.errors.server).toEqual([
    "bad_request",
    "unauthorized",
    "forbidden",
    "session_not_found",
    "consumed",
    "expired",
    "too_large",
    "unsupported_version",
    "rate_limited",
    "conflict",
  ]);
  expect(protocol.envelope).toMatchObject({
    name: "devctl-pair-v1",
    aead: "aes-256-gcm",
    encoding: "base64url",
    key_bytes: 32,
    nonce_bytes: 12,
    tag_bytes: 16,
    max_bytes: 65536,
  });
  expect(protocol.limits).toMatchObject({
    source_admits_per_window: 3,
    window_ms: 300000,
    shard_count: 16,
    shard_admits_per_window: 4,
    grant_ttl_ms: 60000,
    session_ttl_ms: 300000,
    envelope_max_bytes: 65536,
    request_max_bytes: 73728,
  });
  expect(protocol.signatures.hello.path).toBe(protocol.routes.session_hello);
  expect(protocol.signatures.wait.path).toBe(protocol.routes.session_wait);
  expect(protocol.signatures.ack.path).toBe(protocol.routes.session_ack);

  const zero = new Uint8Array([0]);
  const counter = new Uint8Array([0, 0, 0, 0, 0, 0, 0, 7]);
  const sessionHash = new Uint8Array(32).fill(0x44);
  const pubkey = new Uint8Array(32).fill(0x33);
  const envHash = new Uint8Array(32).fill(0x55);
  const origin = encoder.encode("http://127.0.0.1:8787");
  const ackDigest = await digest([
    encoder.encode("POST"),
    zero,
    encoder.encode("/v1/sessions/ack"),
    zero,
    origin,
    zero,
    sessionHash,
    counter,
    envHash,
  ]);
  const ackMessage = join([
    encoder.encode("devctl-pair/ack/v1"),
    zero,
    sessionHash,
    pubkey,
    counter,
    ackDigest,
  ]);
  expect(
    await signedMessage("ack", {
      origin: "http://127.0.0.1:8787",
      session_hash: sessionHash,
      receiver_pubkey: pubkey,
      counter: 7,
      envelope_sha256: envHash,
    }),
  ).toEqual(ackMessage);
});

it("keeps storage commits local and has no argon2id", () => {
  for (const source of [sessionSource, gateSource]) {
    expect(source).not.toContain("deleteAll");
    expect(source).not.toContain("await fetch(");
    expect(source).not.toContain("globalThis.fetch");
    expect(source).not.toContain("TICKET");
  }
  expect(gateSource).not.toContain("fetch(");
  expect(sessionSource).not.toContain("argon2id");
  expect(envelopeSource).not.toContain("argon2id");
  expect(envelopeSource).not.toContain("deriveBits");
});
