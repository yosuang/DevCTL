import { handleArtifacts, WEB_CSP } from "./artifacts";
import { decodeB64Url, encodeHex, originFromUrl, sha256 } from "./bytes";
import { admit, sourceKey } from "./gate";
import { errorResponse, intField, jsonResponse, objectShape, readBody, textField } from "./http";
import { handleInstallScript, isInstallScriptPath } from "./install";
import { logError, logResult, routeName } from "./log";
import { errorStatus, protocol, type ServerError } from "./protocol";

export { CreateGate } from "./gate";
export { SessionDO } from "./session";

interface Located {
  stubName: string;
}

async function locate(secret: string): Promise<Located | null> {
  const raw = decodeB64Url(secret);
  if (!raw || raw.length !== protocol.capability_bytes) return null;
  return { stubName: encodeHex(await sha256(raw)) };
}

function isHex64(value: string): boolean {
  return /^[0-9a-f]{64}$/.test(value);
}

async function sessionHello(request: Request, env: Env, origin: string, record: Record<string, unknown>): Promise<Response> {
  const capability = textField(record, "session_capability");
  const pubkey = textField(record, "pubkey");
  const signature = textField(record, "signature");
  const located = capability ? await locate(capability) : null;
  if (!pubkey || !signature || !located) return errorResponse("bad_request");

  const stub = env.SESSION.getByName(located.stubName);
  let result = await stub.hello({
    sessionHash: located.stubName,
    pubkey,
    signature,
    origin,
  });
  if (result.error === "unauthorized") {
    const granted = await admit(env, sourceKey(request));
    if ("error" in granted) return errorResponse(granted.error);
    result = await stub.hello({
      sessionHash: located.stubName,
      pubkey,
      signature,
      origin,
      grant_id: granted.id,
      grant_source: granted.source_name,
    });
  }
  const bodyOut: Record<string, unknown> = { v: protocol.version };
  if (result.fingerprint) bodyOut.fingerprint = result.fingerprint;
  if (result.expires_at !== undefined) bodyOut.expires_at = result.expires_at;
  if (result.error) bodyOut.error = result.error;
  return jsonResponse(bodyOut, result.error ? errorStatus(result.error) : protocol.http.success);
}

async function handlePost(request: Request, env: Env, url: URL): Promise<Response> {
  const origin = originFromUrl(url);
  const body = await readBody(request);
  if ("error" in body) return errorResponse(body.error);
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.text);
  } catch {
    return errorResponse("bad_request");
  }
  const path = url.pathname;
  if (path === protocol.routes.session_hello) {
    const shaped = objectShape(parsed, protocol.bodies.hello);
    if (!shaped.ok) return errorResponse(shaped.error);
    return sessionHello(request, env, origin, shaped.value);
  }
  if (path === protocol.routes.session_preview) {
    const shaped = objectShape(parsed, protocol.bodies.session_preview);
    if (!shaped.ok) return errorResponse(shaped.error);
    const capability = textField(shaped.value, "session_capability");
    const located = capability ? await locate(capability) : null;
    if (!located) return errorResponse("bad_request");
    const result = await env.SESSION.getByName(located.stubName).preview({ sessionHash: located.stubName });
    if (result.error) return errorResponse(result.error);
    return jsonResponse(
      {
        v: protocol.version,
        state: result.state,
        fingerprint: result.fingerprint,
        expires_at: result.expires_at,
        remaining_ms: result.remaining_ms,
      },
      protocol.http.success,
    );
  }
  if (path === protocol.routes.session_submit) {
    const shaped = objectShape(parsed, protocol.bodies.submit);
    if (!shaped.ok) return errorResponse(shaped.error);
    const capability = textField(shaped.value, "session_capability");
    const envelope = textField(shaped.value, "envelope");
    const located = capability ? await locate(capability) : null;
    if (!envelope || !located) return errorResponse("bad_request");
    const result = await env.SESSION.getByName(located.stubName).submit({
      sessionHash: located.stubName,
      envelope,
    });
    if (result.error) return errorResponse(result.error);
    return jsonResponse({ v: protocol.version, state: result.state }, protocol.http.success);
  }
  if (path === protocol.routes.session_wait) {
    const shaped = objectShape(parsed, protocol.bodies.wait);
    if (!shaped.ok) return errorResponse(shaped.error);
    const capability = textField(shaped.value, "session_capability");
    const pubkey = textField(shaped.value, "pubkey");
    const signature = textField(shaped.value, "signature");
    const counter = intField(shaped.value, "counter");
    const located = capability ? await locate(capability) : null;
    if (!pubkey || !signature || counter === null || !located) return errorResponse("bad_request");
    const result = await env.SESSION.getByName(located.stubName).wait({
      sessionHash: located.stubName,
      pubkey,
      counter,
      signature,
      origin,
    });
    if (result.error) return errorResponse(result.error);
    const bodyOut: Record<string, unknown> = { v: protocol.version, state: result.state };
    if (result.envelope !== undefined) bodyOut.envelope = result.envelope;
    if (result.envelope_sha256 !== undefined) bodyOut.envelope_sha256 = result.envelope_sha256;
    return jsonResponse(bodyOut, protocol.http.success);
  }
  if (path === protocol.routes.session_ack) {
    const shaped = objectShape(parsed, protocol.bodies.ack);
    if (!shaped.ok) return errorResponse(shaped.error);
    const capability = textField(shaped.value, "session_capability");
    const pubkey = textField(shaped.value, "pubkey");
    const envelopeSha256 = textField(shaped.value, "envelope_sha256");
    const signature = textField(shaped.value, "signature");
    const counter = intField(shaped.value, "counter");
    const located = capability ? await locate(capability) : null;
    if (!pubkey || !envelopeSha256 || !isHex64(envelopeSha256) || !signature || counter === null || !located) {
      return errorResponse("bad_request");
    }
    const result = await env.SESSION.getByName(located.stubName).ack({
      sessionHash: located.stubName,
      pubkey,
      counter,
      envelopeSha256,
      signature,
      origin,
    });
    if (result.error) return errorResponse(result.error);
    return jsonResponse({ v: protocol.version, state: result.state }, protocol.http.success);
  }
  return errorResponse("bad_request", 404);
}

async function handleSocket(request: Request, env: Env): Promise<Response> {
  const hash = request.headers.get(protocol.session_header) ?? "";
  if (!isHex64(hash)) return errorResponse("unauthorized");
  return env.SESSION.getByName(hash).fetch(request);
}

async function serveHtmlAsset(request: Request, env: Env, path: string, allowCamera: boolean): Promise<Response> {
  const assetReq = new Request(new URL(path, request.url), { method: request.method });
  const assetRes = await env.ASSETS.fetch(assetReq);
  const headers = new Headers(assetRes.headers);
  headers.set("content-security-policy", WEB_CSP);
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "no-referrer");
  if (allowCamera) {
    headers.set("cache-control", "no-store");
    headers.set("permissions-policy", "camera=(self), microphone=(), geolocation=()");
  }
  return new Response(request.method === "HEAD" ? null : assetRes.body, {
    status: assetRes.status,
    headers,
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/artifacts" || url.pathname.startsWith("/artifacts/")) {
      const response = await handleArtifacts(request, url, env.ARTIFACTS, env.ASSETS);
      logResult(routeName(url.pathname), response.status);
      return response;
    }
    if (isInstallScriptPath(url.pathname)) {
      const response = await handleInstallScript(request, url, env.ASSETS);
      logResult(routeName(url.pathname), response.status);
      return response;
    }
    const upgrade = request.headers.get("Upgrade");
    if (
      request.method === "GET" &&
      url.pathname === protocol.routes.session_socket &&
      upgrade?.toLowerCase() === "websocket"
    ) {
      const response = await handleSocket(request, env);
      logResult(routeName(url.pathname), response.status);
      return response;
    }
    if (request.method === "GET" && url.pathname.startsWith("/v1/")) {
      const response = errorResponse("bad_request", protocol.http.method_not_allowed);
      logResult(routeName(url.pathname), response.status, "bad_request");
      return response;
    }
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      (url.pathname === "/" || url.pathname === "/index.html")
    ) {
      return serveHtmlAsset(request, env, "/index.html", false);
    }
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      (url.pathname === protocol.routes.page || url.pathname === "/p.html")
    ) {
      return serveHtmlAsset(request, env, "/p.html", true);
    }
    if (request.method === "GET") {
      return env.ASSETS.fetch(request);
    }
    if (request.method !== "POST" || !url.pathname.startsWith("/v1/")) {
      const response = errorResponse("bad_request", protocol.http.method_not_allowed);
      logResult(routeName(url.pathname), response.status, "bad_request");
      return response;
    }
    try {
      const response = await handlePost(request, env, url);
      let error: ServerError | undefined;
      const cloned = response.clone();
      try {
        const payload = (await cloned.json()) as { error?: string };
        if (payload.error && (protocol.errors.server as readonly string[]).includes(payload.error)) {
          error = payload.error as ServerError;
        }
      } catch {
        error = undefined;
      }
      logResult(routeName(url.pathname), response.status, error);
      return response;
    } catch {
      logError(routeName(url.pathname), 500, "bad_request");
      return errorResponse("bad_request", 500);
    }
  },
} satisfies ExportedHandler<Env>;
