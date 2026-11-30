import { DurableObject } from "cloudflare:workers";
import {
  decodeB64Url,
  decodeHex,
  encodeB64Url,
  encodeHex,
  fingerprint,
  originFromUrl,
  randomBytes,
  sha256,
  utf8,
} from "./bytes";
import { checkEnvelope } from "./envelope";
import { protocol, type ServerError, type SessionState } from "./protocol";
import { verifySignature } from "./sign";

interface SessionRow {
  pubkey: string | null;
  session_hash: string | null;
  hello_at: number | null;
  expires_at: number | null;
  state: string;
  op: number;
  envelope: string | null;
  envelope_sha256: string | null;
}

interface WsAttachment {
  authed: boolean;
  nonce?: string;
  origin?: string;
  sessionHash?: string;
}

export interface HelloResult {
  v: number;
  error?: ServerError;
  fingerprint?: string;
  expires_at?: number;
}

export interface SessionPreviewResult {
  v: number;
  state?: SessionState;
  fingerprint?: string;
  expires_at?: number;
  remaining_ms?: number;
  error?: ServerError;
}

export interface SubmitResult {
  v: number;
  state?: SessionState;
  error?: ServerError;
}

export interface WaitResult {
  v: number;
  state?: SessionState;
  envelope?: string;
  envelope_sha256?: string;
  error?: ServerError;
}

export interface AckResult {
  v: number;
  state?: SessionState;
  error?: ServerError;
}

function fixed(value: string, size: number): Uint8Array | null {
  const bytes = decodeB64Url(value);
  if (!bytes || bytes.length !== size) return null;
  return bytes;
}

export class SessionDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair(protocol.ws_auto_ping, protocol.ws_auto_pong),
    );
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(
        `CREATE TABLE IF NOT EXISTS session (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          pubkey TEXT,
          session_hash TEXT,
          hello_at INTEGER,
          expires_at INTEGER,
          state TEXT NOT NULL,
          op INTEGER NOT NULL,
          envelope TEXT,
          envelope_sha256 TEXT
        )`,
      );
      const cols = this.ctx.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(session)")
        .toArray()
        .map((col) => col.name);
      if (!cols.includes("envelope")) {
        this.ctx.storage.sql.exec("ALTER TABLE session ADD COLUMN envelope TEXT");
      }
      if (!cols.includes("envelope_sha256")) {
        this.ctx.storage.sql.exec("ALTER TABLE session ADD COLUMN envelope_sha256 TEXT");
      }
    });
  }

  async hello(input: {
    sessionHash: string;
    pubkey: string;
    signature: string;
    origin: string;
    grant_id?: string;
    grant_source?: string;
  }): Promise<HelloResult> {
    const pubkey = fixed(input.pubkey, protocol.pubkey_bytes);
    const signature = decodeB64Url(input.signature);
    const sessionHash = decodeHex(input.sessionHash);
    if (!pubkey || !signature || signature.length !== 64 || !sessionHash || sessionHash.length !== 32) {
      return { v: protocol.version, error: "bad_request" };
    }
    const ok = await verifySignature(
      "hello",
      {
        origin: input.origin,
        receiver_pubkey: pubkey,
        pubkey,
        session_hash: sessionHash,
      },
      pubkey,
      signature,
    );
    if (!ok) return { v: protocol.version, error: "unauthorized" };

    const existing = this.#load();
    if (existing) {
      if (existing.session_hash && existing.session_hash !== input.sessionHash) {
        return { v: protocol.version, error: "forbidden" };
      }
      if (existing.pubkey && existing.pubkey !== input.pubkey) {
        return { v: protocol.version, error: "forbidden" };
      }
      if (this.#isExpired(existing)) {
        this.#expire();
        return { v: protocol.version, error: "expired" };
      }
      if (existing.state === "consumed") {
        return { v: protocol.version, error: "consumed" };
      }
      return {
        v: protocol.version,
        fingerprint: await fingerprint(pubkey),
        expires_at: Number(existing.expires_at ?? 0),
      };
    }

    if (!input.grant_id || !input.grant_source) {
      return { v: protocol.version, error: "unauthorized" };
    }
    const admitted = await this.env.GATE.getByName(input.grant_source).consume(input.grant_id, input.sessionHash);
    if (!admitted) {
      return { v: protocol.version, error: "unauthorized" };
    }

    const now = Date.now();
    const expiresAt = now + protocol.limits.session_ttl_ms;
    this.ctx.storage.sql.exec(
      `INSERT INTO session (id, pubkey, session_hash, hello_at, expires_at, state, op, envelope, envelope_sha256)
       VALUES (1, ?, ?, ?, ?, ?, 0, NULL, NULL)`,
      input.pubkey,
      input.sessionHash,
      now,
      expiresAt,
      "active",
    );
    await this.ctx.storage.setAlarm(expiresAt);
    return {
      v: protocol.version,
      fingerprint: await fingerprint(pubkey),
      expires_at: expiresAt,
    };
  }

  async preview(input: { sessionHash: string }): Promise<SessionPreviewResult> {
    const row = this.#load();
    if (!row?.pubkey || row.session_hash !== input.sessionHash) {
      return { v: protocol.version, error: "session_not_found" };
    }
    if (this.#isExpired(row)) {
      this.#expire();
      return { v: protocol.version, error: "expired" };
    }
    if (row.state === "consumed") {
      return { v: protocol.version, error: "consumed" };
    }
    const pubkey = fixed(row.pubkey, protocol.pubkey_bytes);
    if (!pubkey) return { v: protocol.version, error: "session_not_found" };
    const expiresAt = Number(row.expires_at ?? 0);
    const remaining = Math.max(0, expiresAt - Date.now());
    return {
      v: protocol.version,
      state: this.#sessionState(row.state),
      fingerprint: await fingerprint(pubkey),
      expires_at: expiresAt,
      remaining_ms: remaining,
    };
  }

  async submit(input: { sessionHash: string; envelope: string }): Promise<SubmitResult> {
    const row = this.#load();
    if (!row?.pubkey || row.session_hash !== input.sessionHash) {
      return { v: protocol.version, error: "session_not_found" };
    }
    if (this.#isExpired(row)) {
      this.#expire();
      return { v: protocol.version, error: "expired" };
    }
    if (row.state === "consumed") {
      return { v: protocol.version, error: "consumed" };
    }
    if (row.state !== "active") {
      return { v: protocol.version, error: "conflict" };
    }
    const envelopeErr = checkEnvelope(input.envelope);
    if (envelopeErr) {
      return { v: protocol.version, error: envelopeErr };
    }
    const envelopeSha256 = encodeHex(await sha256(utf8(input.envelope)));
    this.ctx.storage.sql.exec(
      "UPDATE session SET state = ?, envelope = ?, envelope_sha256 = ? WHERE id = 1 AND state = ?",
      "submitted",
      input.envelope,
      envelopeSha256,
      "active",
    );
    const message = JSON.stringify({
      v: protocol.version,
      type: protocol.ws_messages[3],
      envelope: input.envelope,
      envelope_sha256: envelopeSha256,
    });
    for (const socket of this.ctx.getWebSockets()) {
      const attachment = socket.deserializeAttachment() as WsAttachment | null;
      if (!attachment?.authed) continue;
      try {
        socket.send(message);
      } catch {
        // The envelope stays stored for wait polling or late WS auth.
      }
    }
    return { v: protocol.version, state: "submitted" };
  }

  async wait(input: {
    sessionHash: string;
    pubkey: string;
    counter: number;
    signature: string;
    origin: string;
  }): Promise<WaitResult> {
    const pubkey = fixed(input.pubkey, protocol.pubkey_bytes);
    const signature = decodeB64Url(input.signature);
    const sessionHash = decodeHex(input.sessionHash);
    if (
      !pubkey ||
      !signature ||
      signature.length !== 64 ||
      !sessionHash ||
      !Number.isSafeInteger(input.counter) ||
      input.counter < 0
    ) {
      return { v: protocol.version, error: "bad_request" };
    }
    const row = this.#load();
    if (!row?.pubkey || row.session_hash !== input.sessionHash) {
      return { v: protocol.version, error: "session_not_found" };
    }
    if (row.pubkey !== input.pubkey) {
      return { v: protocol.version, error: "unauthorized" };
    }
    const ok = await verifySignature(
      "wait",
      {
        origin: input.origin,
        receiver_pubkey: pubkey,
        pubkey,
        session_hash: sessionHash,
        counter: input.counter,
      },
      pubkey,
      signature,
    );
    if (!ok) return { v: protocol.version, error: "unauthorized" };
    if (this.#isExpired(row)) {
      this.#expire();
      return { v: protocol.version, error: "expired" };
    }
    if (row.state === "consumed") {
      return { v: protocol.version, error: "consumed" };
    }
    if (Number(row.op) !== input.counter) {
      return { v: protocol.version, error: "conflict" };
    }
    this.ctx.storage.sql.exec("UPDATE session SET op = ? WHERE id = 1", Number(row.op) + 1);
    const out: WaitResult = {
      v: protocol.version,
      state: this.#sessionState(row.state),
    };
    if (row.state === "submitted" && row.envelope !== null && row.envelope_sha256 !== null) {
      out.envelope = row.envelope;
      out.envelope_sha256 = row.envelope_sha256;
    }
    return out;
  }

  async ack(input: {
    sessionHash: string;
    pubkey: string;
    counter: number;
    envelopeSha256: string;
    signature: string;
    origin: string;
  }): Promise<AckResult> {
    const pubkey = fixed(input.pubkey, protocol.pubkey_bytes);
    const signature = decodeB64Url(input.signature);
    const sessionHash = decodeHex(input.sessionHash);
    const envelopeHashBytes = decodeHex(input.envelopeSha256);
    if (
      !pubkey ||
      !signature ||
      signature.length !== 64 ||
      !sessionHash ||
      !envelopeHashBytes ||
      envelopeHashBytes.length !== 32 ||
      !Number.isSafeInteger(input.counter) ||
      input.counter < 0
    ) {
      return { v: protocol.version, error: "bad_request" };
    }
    const row = this.#load();
    if (!row?.pubkey || row.session_hash !== input.sessionHash) {
      return { v: protocol.version, error: "session_not_found" };
    }
    if (row.pubkey !== input.pubkey) {
      return { v: protocol.version, error: "unauthorized" };
    }
    const ok = await verifySignature(
      "ack",
      {
        origin: input.origin,
        receiver_pubkey: pubkey,
        pubkey,
        session_hash: sessionHash,
        counter: input.counter,
        envelope_sha256: envelopeHashBytes,
      },
      pubkey,
      signature,
    );
    if (!ok) return { v: protocol.version, error: "unauthorized" };
    if (this.#isExpired(row)) {
      this.#expire();
      return { v: protocol.version, error: "expired" };
    }
    if (row.state === "consumed") {
      return { v: protocol.version, error: "consumed" };
    }
    if (Number(row.op) !== input.counter || row.state !== "submitted" || row.envelope_sha256 !== input.envelopeSha256) {
      return { v: protocol.version, error: "conflict" };
    }
    this.ctx.storage.sql.exec(
      "UPDATE session SET state = ?, envelope = NULL, op = ? WHERE id = 1",
      "consumed",
      Number(row.op) + 1,
    );
    for (const socket of this.ctx.getWebSockets()) {
      try {
        socket.close(1000, "consumed");
      } catch {
        // Ignore already-closed sockets.
      }
    }
    return { v: protocol.version, state: "consumed" };
  }

  async alarm(): Promise<void> {
    const row = this.#load();
    if (!row?.expires_at || row.state === "expired" || row.state === "consumed") return;
    if (Date.now() < Number(row.expires_at)) {
      await this.ctx.storage.setAlarm(Number(row.expires_at));
      return;
    }
    this.#expire();
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response(null, { status: protocol.http.method_not_allowed });
    }
    const sessionHash = request.headers.get(protocol.session_header) ?? "";
    if (!/^[0-9a-f]{64}$/.test(sessionHash)) {
      return new Response(null, { status: protocol.error_status.unauthorized });
    }
    const row = this.#load();
    if (!row?.pubkey || row.session_hash !== sessionHash) {
      return new Response(null, { status: protocol.error_status.session_not_found });
    }
    if (this.#isExpired(row)) {
      this.#expire();
      return new Response(null, { status: protocol.error_status.expired });
    }
    if (row.state === "consumed") {
      return new Response(null, { status: protocol.error_status.consumed });
    }

    const nonce = encodeB64Url(randomBytes(protocol.nonce_bytes));
    const origin = originFromUrl(new URL(request.url));
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    const attachment: WsAttachment = { authed: false, nonce, origin, sessionHash };
    server.serializeAttachment(attachment);
    this.ctx.acceptWebSocket(server);
    server.send(
      JSON.stringify({
        v: protocol.version,
        type: protocol.ws_messages[1],
        nonce,
      }),
    );
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string") {
      ws.send(JSON.stringify({ v: protocol.version, error: "bad_request" }));
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(message);
    } catch {
      ws.send(JSON.stringify({ v: protocol.version, error: "bad_request" }));
      return;
    }
    if (!parsed || typeof parsed !== "object") {
      ws.send(JSON.stringify({ v: protocol.version, error: "bad_request" }));
      return;
    }
    const body = parsed as Record<string, unknown>;
    if (body.v !== protocol.version || body.type !== protocol.ws_messages[2]) {
      ws.send(JSON.stringify({ v: protocol.version, error: "unsupported_version" }));
      return;
    }
    if (typeof body.pubkey !== "string" || typeof body.signature !== "string") {
      ws.send(JSON.stringify({ v: protocol.version, error: "bad_request" }));
      return;
    }
    const attachment = ws.deserializeAttachment() as WsAttachment | null;
    if (!attachment?.nonce || !attachment.origin || !attachment.sessionHash) {
      ws.send(JSON.stringify({ v: protocol.version, error: "unauthorized" }));
      return;
    }
    const pubkey = fixed(body.pubkey, protocol.pubkey_bytes);
    const nonce = fixed(attachment.nonce, protocol.nonce_bytes);
    const signature = decodeB64Url(body.signature);
    const sessionHash = decodeHex(attachment.sessionHash);
    if (!pubkey || !nonce || !signature || signature.length !== 64 || !sessionHash) {
      ws.send(JSON.stringify({ v: protocol.version, error: "bad_request" }));
      return;
    }
    const row = this.#load();
    if (!row?.pubkey || row.session_hash !== attachment.sessionHash) {
      ws.send(JSON.stringify({ v: protocol.version, error: "session_not_found" }));
      return;
    }
    if (row.pubkey !== body.pubkey) {
      ws.send(JSON.stringify({ v: protocol.version, error: "forbidden" }));
      return;
    }
    if (this.#isExpired(row)) {
      this.#expire();
      ws.send(JSON.stringify({ v: protocol.version, error: "expired" }));
      return;
    }
    if (row.state === "consumed") {
      ws.send(JSON.stringify({ v: protocol.version, error: "consumed" }));
      return;
    }
    const ok = await verifySignature(
      "ws_hello",
      {
        origin: attachment.origin,
        server_nonce: nonce,
        receiver_pubkey: pubkey,
        pubkey,
        session_hash: sessionHash,
      },
      pubkey,
      signature,
    );
    if (!ok) {
      ws.send(JSON.stringify({ v: protocol.version, error: "unauthorized" }));
      return;
    }
    ws.serializeAttachment({ authed: true, sessionHash: attachment.sessionHash } satisfies WsAttachment);
    ws.send(
      JSON.stringify({
        v: protocol.version,
        type: protocol.ws_messages[0],
        fingerprint: await fingerprint(pubkey),
      }),
    );
    if (row.state === "submitted" && row.envelope !== null && row.envelope_sha256 !== null) {
      ws.send(
        JSON.stringify({
          v: protocol.version,
          type: protocol.ws_messages[3],
          envelope: row.envelope,
          envelope_sha256: row.envelope_sha256,
        }),
      );
    }
  }

  async webSocketClose(): Promise<void> {
    // Closing a socket does not mutate session state.
  }

  #isExpired(row: SessionRow): boolean {
    if (row.state === "expired") return true;
    return row.expires_at !== null && Date.now() >= Number(row.expires_at);
  }

  #expire(): void {
    this.ctx.storage.sql.exec("UPDATE session SET state = ?, envelope = NULL WHERE id = 1", "expired");
    for (const socket of this.ctx.getWebSockets()) {
      try {
        socket.close(1000, "expired");
      } catch {
        // Ignore already-closed sockets.
      }
    }
  }

  #sessionState(value: string): SessionState {
    if ((protocol.session_states as readonly string[]).includes(value)) {
      return value as SessionState;
    }
    return "active";
  }

  #load(): SessionRow | null {
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT pubkey, session_hash, hello_at, expires_at, state, op, envelope, envelope_sha256
         FROM session WHERE id = 1`,
      )
      .toArray() as unknown as SessionRow[];
    return rows[0] ?? null;
  }
}
