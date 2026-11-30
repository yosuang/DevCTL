import { env, runInDurableObject } from "cloudflare:test";
import { expect, it } from "vitest";
import { encodeHex, sha256 } from "../src/bytes";
import { protocol } from "../src/protocol";
import {
  CIPHERTEXT,
  ORIGIN,
  SHARE_URI,
  dumpSession,
  exampleBytes,
  exampleEnvelope,
  issueGrant,
  openSession,
  receiver,
  sealRealEnvelope,
  setSessionExpiry,
  signedAck,
  signedHello,
  signedWsHello,
} from "./support";

it("hello requires a valid gate grant and does not create a row on bad signature", async () => {
  const who = await receiver();
  const other = await receiver();
  const secret = exampleBytes("badhello");
  const name = encodeHex(await sha256(secret));
  const stub = env.SESSION.getByName(name);
  const grant = await issueGrant();

  const bad = await stub.hello({
    sessionHash: name,
    pubkey: who.b64,
    signature: await signedHello(other, name),
    origin: ORIGIN,
    grant_id: grant.id,
    grant_source: grant.source_name,
  });
  expect(bad.error).toBe("unauthorized");
  expect((await dumpSession(name)).state).toBeNull();
  expect((await dumpSession(name)).alarm).toBeNull();

  // Grant was not consumed by bad signature, so valid hello still succeeds.
  const good = await stub.hello({
    sessionHash: name,
    pubkey: who.b64,
    signature: await signedHello(who, name),
    origin: ORIGIN,
    grant_id: grant.id,
    grant_source: grant.source_name,
  });
  expect(good.error).toBeUndefined();
  expect(good.fingerprint).toMatch(/^[0-9a-f]{4}(-[0-9a-f]{4}){3}$/);
  const dumped = await dumpSession(name);
  expect(dumped.state).toBe("active");
  expect(dumped.alarm).toBeTypeOf("number");
});

it("hello rejects a different public key and preview does not create rows", async () => {
  const missingName = encodeHex(await sha256(exampleBytes("missing")));
  const missing = await env.SESSION.getByName(missingName).preview({ sessionHash: missingName });
  expect(missing.error).toBe("session_not_found");
  expect((await dumpSession(missingName)).state).toBeNull();

  const owner = await receiver();
  const session = await openSession("hellok", owner);
  const before = await dumpSession(session.name);
  const other = await receiver();
  const denied = await session.stub.hello({
    sessionHash: session.name,
    pubkey: other.b64,
    signature: await signedHello(other, session.name),
    origin: ORIGIN,
  });
  expect(denied.error).toBe("forbidden");
  expect((await dumpSession(session.name)).pubkey).toBe(owner.b64);
  expect((await dumpSession(session.name)).expiresAt).toBe(before.expiresAt);

  const idem = await session.stub.hello({
    sessionHash: session.name,
    pubkey: owner.b64,
    signature: await signedHello(owner, session.name),
    origin: ORIGIN,
  });
  expect(idem.error).toBeUndefined();
  expect(idem.expires_at).toBe(before.expiresAt);
});

it("unauthenticated websocket never receives submitted ciphertext; authenticated socket receives push and ack wipes envelope", async () => {
  const who = await receiver();
  const session = await openSession("wsauth", who);

  // Connect an unauthenticated socket (does not send hello_proof).
  const unauthedRes = await session.stub.fetch(`${ORIGIN}/v1/sessions/socket`, {
    headers: { Upgrade: "websocket", [protocol.session_header]: session.name },
  });
  expect(unauthedRes.status).toBe(101);
  const unauthedSock = unauthedRes.webSocket!;
  const unauthedMsgs: string[] = [];
  unauthedSock.addEventListener("message", (ev) => unauthedMsgs.push(String(ev.data)));
  unauthedSock.accept();

  // Connect an authenticated socket.
  const authedRes = await session.stub.fetch(`${ORIGIN}/v1/sessions/socket`, {
    headers: { Upgrade: "websocket", [protocol.session_header]: session.name },
  });
  expect(authedRes.status).toBe(101);
  const authedSock = authedRes.webSocket!;
  const authedMsgs: string[] = [];
  const waitMsg = (idx: number) =>
    new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`msg-timeout-${idx}`)), 2000);
      const check = () => {
        if (authedMsgs.length > idx) {
          clearTimeout(timer);
          resolve(authedMsgs[idx]!);
          return true;
        }
        return false;
      };
      if (check()) return;
      authedSock.addEventListener("message", () => {
        check();
      });
    });
  authedSock.addEventListener("message", (ev) => authedMsgs.push(String(ev.data)));
  authedSock.accept();

  const chal = JSON.parse(await waitMsg(0)) as { type: string; nonce: string };
  expect(chal.type).toBe("challenge");

  const sig = await signedWsHello(who, session.name, chal.nonce);
  authedSock.send(JSON.stringify({ v: 1, type: "hello_proof", pubkey: who.b64, signature: sig }));
  const helloAck = JSON.parse(await waitMsg(1)) as { type: string; fingerprint: string };
  expect(helloAck.type).toBe("hello");

  const realEnvelope = await sealRealEnvelope(session.name, session.key, SHARE_URI);
  const submitted = await session.stub.submit({ sessionHash: session.name, envelope: realEnvelope });
  expect(submitted.state).toBe("submitted");

  const pushed = JSON.parse(await waitMsg(2)) as {
    v: number;
    type: string;
    envelope: string;
    envelope_sha256: string;
  };
  expect(pushed.type).toBe("submitted");
  expect(pushed.envelope).toBe(realEnvelope);
  expect(pushed.envelope_sha256).toMatch(/^[0-9a-f]{64}$/);

  // Unauthenticated socket only received initial challenge, never the ciphertext.
  await new Promise((r) => setTimeout(r, 50));
  expect(unauthedMsgs).toHaveLength(1);
  expect(unauthedMsgs[0]).not.toContain(realEnvelope);

  // Second submit fails with conflict (one-time write).
  const dup = await session.stub.submit({ sessionHash: session.name, envelope: exampleEnvelope() });
  expect(dup.error).toBe("conflict");

  // Ack wipes ciphertext from SessionDO storage.
  const ackRes = await session.stub.ack({
    sessionHash: session.name,
    pubkey: who.b64,
    counter: 0,
    envelopeSha256: pushed.envelope_sha256,
    signature: await signedAck(who, session.name, 0, pushed.envelope_sha256),
    origin: ORIGIN,
  });
  expect(ackRes.state).toBe("consumed");
  const after = await dumpSession(session.name);
  expect(after.state).toBe("consumed");
  expect(after.envelope).toBeNull();
  expect(after.text).not.toContain(pushed.envelope);
  expect(after.text).not.toContain(CIPHERTEXT);
});

it("late websocket hello_proof receives already-submitted envelope and alarm expires session", async () => {
  const who = await receiver();
  const session = await openSession("latews", who);
  const envBody = exampleEnvelope();
  expect((await session.stub.submit({ sessionHash: session.name, envelope: envBody })).state).toBe("submitted");

  const res = await session.stub.fetch(`${ORIGIN}/v1/sessions/socket`, {
    headers: { Upgrade: "websocket", [protocol.session_header]: session.name },
  });
  expect(res.status).toBe(101);
  const sock = res.webSocket!;
  const msgs: string[] = [];
  sock.addEventListener("message", (ev) => msgs.push(String(ev.data)));
  sock.accept();
  await new Promise((r) => setTimeout(r, 50));
  const chal = JSON.parse(msgs[0]!) as { nonce: string };
  sock.send(
    JSON.stringify({
      v: 1,
      type: "hello_proof",
      pubkey: who.b64,
      signature: await signedWsHello(who, session.name, chal.nonce),
    }),
  );
  await new Promise((r) => setTimeout(r, 50));
  expect(msgs.length).toBeGreaterThanOrEqual(3);
  expect(JSON.parse(msgs[1]!).type).toBe("hello");
  expect(JSON.parse(msgs[2]!).type).toBe("submitted");
  expect(JSON.parse(msgs[2]!).envelope).toBe(envBody);

  // Expiry via alarm wipes envelope.
  await setSessionExpiry(session.name, 1);
  await runInDurableObject(session.stub, async (instance) => {
    await instance.alarm();
  });
  const expired = await dumpSession(session.name);
  expect(expired.state).toBe("expired");
  expect(expired.envelope).toBeNull();
});
