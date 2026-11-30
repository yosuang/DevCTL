const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const PLATFORM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const SHA256_RE = /^[0-9a-f]{64}$/i;
const RANGE_RE = /^bytes=(?:(\d+)-(\d*)|-(\d+))$/;
const MAX_LIST_PAGES = 10;
const MAX_MANIFEST_BYTES = 1024 * 1024;
export const WEB_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

export type ArtifactType = "app" | "data";

function isArtifactType(value: unknown): value is ArtifactType {
  return value === "app" || value === "data";
}

export type ArtifactRoute =
  | { ok: true; kind: "root" }
  | { ok: true; kind: "artifact"; name: string }
  | { ok: true; kind: "file"; name: string; version: string; filename: string }
  | { ok: false; status: 400 | 404; error: "bad_request" | "not_found" };

interface ParsedRange {
  start?: number;
  end?: number;
  suffix?: number;
}

interface ResolvedRange {
  start: number;
  end: number;
  total: number;
}

function baseHeaders(cacheControl: string): Headers {
  const headers = new Headers();
  headers.set("cache-control", cacheControl);
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  return headers;
}

function jsonResponse(payload: unknown, status: number, cacheControl: string, headOnly = false): Response {
  const headers = baseHeaders(cacheControl);
  headers.set("content-type", "application/json; charset=utf-8");
  return new Response(headOnly ? null : JSON.stringify(payload), { status, headers });
}

function jsonError(
  error: "bad_request" | "not_found" | "method_not_allowed" | "range_not_satisfiable",
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = baseHeaders("no-store");
  headers.set("content-type", "application/json; charset=utf-8");
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      headers.set(key, value);
    }
  }
  return new Response(JSON.stringify({ error }), { status, headers });
}

function isSafeSegment(value: string, pattern: RegExp): boolean {
  return pattern.test(value) && !value.includes("..");
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Validate an upstream source URL, permitting only credential-free HTTPS URLs. */
export function isSafeHttpsUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) {
    return false;
  }
  if (!/^https:\/\//i.test(value) || /[\s\x00-\x1f\x7f]/.test(value)) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.hostname.length > 0 && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

async function readManifestJson(bucket: R2Bucket, key: string): Promise<unknown | null> {
  const obj = await bucket.get(key);
  if (!obj) return null;
  if (obj.size > MAX_MANIFEST_BYTES) {
    await obj.body.cancel();
    return null;
  }
  try {
    return await obj.json();
  } catch {
    return null;
  }
}

export function parseArtifactPath(pathname: string): ArtifactRoute {
  if (pathname.includes("%") || pathname.includes("\\") || pathname.includes("..")) {
    return { ok: false, status: 400, error: "bad_request" };
  }
  if (pathname === "/artifacts" || pathname === "/artifacts/") {
    return { ok: true, kind: "root" };
  }
  if (!pathname.startsWith("/artifacts/")) {
    return { ok: false, status: 404, error: "not_found" };
  }
  const rest = pathname.slice("/artifacts/".length);
  const parts = rest.split("/");
  if (parts.some((part) => part.length === 0)) {
    return { ok: false, status: 400, error: "bad_request" };
  }
  if (parts.length === 1) {
    const name = parts[0];
    if (!name || !isSafeSegment(name, NAME_RE)) {
      return { ok: false, status: 400, error: "bad_request" };
    }
    return { ok: true, kind: "artifact", name };
  }
  if (parts.length === 3) {
    const [name, version, filename] = parts;
    if (
      !name ||
      !version ||
      !filename ||
      !isSafeSegment(name, NAME_RE) ||
      !isSafeSegment(version, VERSION_RE) ||
      !isSafeSegment(filename, FILE_RE)
    ) {
      return { ok: false, status: 400, error: "bad_request" };
    }
    return { ok: true, kind: "file", name, version, filename };
  }
  return { ok: false, status: 404, error: "not_found" };
}

function stripWeakPrefix(etag: string): string {
  const trimmed = etag.trim();
  return trimmed.startsWith("W/") ? trimmed.slice(2).trim() : trimmed;
}

function matchesIfNoneMatch(header: string | null, httpEtag: string): boolean {
  if (!header) return false;
  const target = stripWeakPrefix(httpEtag);
  for (const part of header.split(",")) {
    const token = part.trim();
    if (token === "*" || stripWeakPrefix(token) === target) {
      return true;
    }
  }
  return false;
}

function parseRangeHeader(header: string): ParsedRange | null {
  const match = RANGE_RE.exec(header.trim());
  if (!match) return null;
  if (match[3] !== undefined) {
    const suffix = Number(match[3]);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return null;
    return { suffix };
  }
  const start = Number(match[1]);
  if (!Number.isSafeInteger(start) || start < 0) return null;
  if (match[2] === undefined || match[2] === "") {
    return { start };
  }
  const end = Number(match[2]);
  if (!Number.isSafeInteger(end) || end < start) return null;
  return { start, end };
}

function resolveRange(parsed: ParsedRange, size: number): ResolvedRange | null {
  if (size <= 0) return null;
  if (parsed.suffix !== undefined) {
    const length = Math.min(parsed.suffix, size);
    return { start: size - length, end: size - 1, total: size };
  }
  const start = parsed.start ?? 0;
  if (start >= size) return null;
  const end = parsed.end !== undefined ? Math.min(parsed.end, size - 1) : size - 1;
  if (end < start) return null;
  return { start, end, total: size };
}

interface RootArtifactItem {
  name: string;
  href: string;
  latest?: string;
  type?: ArtifactType;
}

function parseRootManifest(raw: unknown): RootArtifactItem[] | null {
  if (!isPlainRecord(raw)) return null;
  if (raw.schema !== undefined && raw.schema !== 1) return null;
  if (!Array.isArray(raw.items)) return null;

  const seen = new Set<string>();
  const items: RootArtifactItem[] = [];
  for (const entry of raw.items) {
    if (!isPlainRecord(entry)) return null;
    const name = entry.name;
    if (typeof name !== "string" || !isSafeSegment(name, NAME_RE) || seen.has(name)) {
      return null;
    }
    seen.add(name);

    const expectedHref = `/artifacts/${name}`;
    if (entry.href !== undefined && entry.href !== expectedHref) {
      return null;
    }

    const item: RootArtifactItem = { name, href: expectedHref };
    if (entry.latest !== undefined && entry.latest !== null) {
      if (typeof entry.latest !== "string" || !isSafeSegment(entry.latest, VERSION_RE)) {
        return null;
      }
      item.latest = entry.latest;
    }
    if (entry.type !== undefined && entry.type !== null) {
      if (!isArtifactType(entry.type)) {
        return null;
      }
      item.type = entry.type;
    }
    items.push(item);
  }

  items.sort((a, b) => a.name.localeCompare(b.name, "en"));
  return items;
}

async function handleRoot(method: string, bucket: R2Bucket): Promise<Response> {
  const raw = await readManifestJson(bucket, "manifest.json");
  const items = raw !== null ? parseRootManifest(raw) : null;
  if (items !== null) {
    return jsonResponse({ source: "manifest", items }, 200, "public, max-age=60", method === "HEAD");
  }
  return handleRootList(method, bucket);
}

async function handleRootList(method: string, bucket: R2Bucket): Promise<Response> {
  const names = new Set<string>();
  let cursor: string | undefined;

  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    const listed = await bucket.list({ delimiter: "/", cursor, limit: 1000 });
    for (const prefix of listed.delimitedPrefixes) {
      const name = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
      if (isSafeSegment(name, NAME_RE)) {
        names.add(name);
      }
    }
    if (!listed.truncated || !listed.cursor) break;
    cursor = listed.cursor;
  }

  const items = [...names]
    .sort((a, b) => a.localeCompare(b, "en"))
    .map((name) => ({ name, href: `/artifacts/${name}` }));

  return jsonResponse({ source: "list", items }, 200, "public, max-age=60", method === "HEAD");
}

interface ArtifactFileEntry {
  name: string;
  size: number;
  download_url: string;
  sha256?: string;
  os?: string;
  arch?: string;
  etag?: string;
  uploaded?: string;
}

interface ArtifactVersionEntry {
  version: string;
  upstream_url: string;
  files: ArtifactFileEntry[];
}

function parseManifestFile(
  fileRaw: unknown,
  artifactName: string,
  version: string,
  seenFiles: Set<string>,
): ArtifactFileEntry | null {
  if (!isPlainRecord(fileRaw)) return null;
  const filename = fileRaw.name;
  if (typeof filename !== "string" || !isSafeSegment(filename, FILE_RE) || seenFiles.has(filename)) {
    return null;
  }
  seenFiles.add(filename);

  const size = fileRaw.size;
  if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 0) {
    return null;
  }

  const sha256 = fileRaw.sha256;
  if (typeof sha256 !== "string" || !SHA256_RE.test(sha256)) {
    return null;
  }

  const expectedDownloadUrl = `/artifacts/${artifactName}/${version}/${filename}`;
  if (fileRaw.download_url !== undefined && fileRaw.download_url !== expectedDownloadUrl) {
    return null;
  }

  const entry: ArtifactFileEntry = {
    name: filename,
    size,
    sha256: sha256.toLowerCase(),
    download_url: expectedDownloadUrl,
  };

  if (fileRaw.os !== undefined && fileRaw.os !== null) {
    if (typeof fileRaw.os !== "string" || !isSafeSegment(fileRaw.os, PLATFORM_RE)) return null;
    entry.os = fileRaw.os;
  }
  if (fileRaw.arch !== undefined && fileRaw.arch !== null) {
    if (typeof fileRaw.arch !== "string" || !isSafeSegment(fileRaw.arch, PLATFORM_RE)) return null;
    entry.arch = fileRaw.arch;
  }
  if (fileRaw.etag !== undefined && fileRaw.etag !== null) {
    if (typeof fileRaw.etag !== "string" || fileRaw.etag.length === 0 || fileRaw.etag.length > 256) {
      return null;
    }
    entry.etag = fileRaw.etag;
  }
  if (fileRaw.uploaded !== undefined && fileRaw.uploaded !== null) {
    if (
      typeof fileRaw.uploaded !== "string" ||
      fileRaw.uploaded.length > 64 ||
      Number.isNaN(Date.parse(fileRaw.uploaded))
    ) {
      return null;
    }
    entry.uploaded = fileRaw.uploaded;
  }

  return entry;
}

function parseArtifactManifest(
  raw: unknown,
  expectedName: string,
): { latest: string | null; type?: ArtifactType; versions: ArtifactVersionEntry[] } | null {
  if (!isPlainRecord(raw)) return null;
  if (raw.schema !== undefined && raw.schema !== 1) return null;
  if (raw.name !== undefined && raw.name !== expectedName) return null;
  let artifactType: ArtifactType | undefined;
  if (raw.type !== undefined && raw.type !== null) {
    if (!isArtifactType(raw.type)) return null;
    artifactType = raw.type;
  }
  if (!Array.isArray(raw.versions) || raw.versions.length === 0) return null;

  const seenVersions = new Set<string>();
  const versions: ArtifactVersionEntry[] = [];

  for (const verRaw of raw.versions) {
    if (!isPlainRecord(verRaw)) return null;
    const version = verRaw.version;
    if (typeof version !== "string" || !isSafeSegment(version, VERSION_RE) || seenVersions.has(version)) {
      return null;
    }
    seenVersions.add(version);

    const upstreamUrl = verRaw.upstream_url;
    if (!isSafeHttpsUrl(upstreamUrl)) {
      return null;
    }

    if (!Array.isArray(verRaw.files) || verRaw.files.length === 0) {
      return null;
    }

    const seenFiles = new Set<string>();
    const files: ArtifactFileEntry[] = [];
    for (const fileRaw of verRaw.files) {
      const parsedFile = parseManifestFile(fileRaw, expectedName, version, seenFiles);
      if (!parsedFile) return null;
      files.push(parsedFile);
    }

    versions.push({ version, upstream_url: upstreamUrl, files });
  }

  let latest: string | null = null;
  if (raw.latest !== undefined && raw.latest !== null) {
    if (typeof raw.latest !== "string" || !isSafeSegment(raw.latest, VERSION_RE) || !seenVersions.has(raw.latest)) {
      return null;
    }
    latest = raw.latest;
  }

  return artifactType ? { latest, type: artifactType, versions } : { latest, versions };
}

async function handleArtifactDetail(method: string, name: string, bucket: R2Bucket): Promise<Response> {
  const raw = await readManifestJson(bucket, `${name}/manifest.json`);
  const parsed = raw !== null ? parseArtifactManifest(raw, name) : null;
  if (parsed) {
    const payload: Record<string, unknown> = {
      name,
      source: "manifest",
      latest: parsed.latest,
      versions: parsed.versions,
    };
    if (parsed.type) {
      payload.type = parsed.type;
    }
    return jsonResponse(payload, 200, "public, max-age=60", method === "HEAD");
  }
  const rootRaw = await readManifestJson(bucket, "manifest.json");
  const rootItems = rootRaw !== null ? parseRootManifest(rootRaw) : null;
  if (rootItems !== null && !rootItems.some((item) => item.name === name)) {
    return jsonError("not_found", 404);
  }
  return handleArtifactDetailList(method, name, bucket);
}

async function handleArtifactDetailList(method: string, name: string, bucket: R2Bucket): Promise<Response> {
  const prefix = `${name}/`;
  const byVersion = new Map<string, ArtifactFileEntry[]>();
  let cursor: string | undefined;

  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    const listed = await bucket.list({
      prefix,
      cursor,
      limit: 1000,
      include: ["customMetadata"],
    });
    for (const obj of listed.objects) {
      if (!obj.key.startsWith(prefix)) continue;
      const rel = obj.key.slice(prefix.length);
      const parts = rel.split("/");
      if (parts.length !== 2) continue;
      const [version, filename] = parts;
      if (!version || !filename) continue;
      if (!isSafeSegment(version, VERSION_RE) || !isSafeSegment(filename, FILE_RE)) continue;

      const entry: ArtifactFileEntry = {
        name: filename,
        size: obj.size,
        etag: obj.httpEtag,
        uploaded: obj.uploaded.toISOString(),
        download_url: `/artifacts/${name}/${version}/${filename}`,
      };
      const sha256 = obj.customMetadata?.sha256;
      if (sha256 && SHA256_RE.test(sha256)) {
        entry.sha256 = sha256.toLowerCase();
      }
      const list = byVersion.get(version);
      if (list) list.push(entry);
      else byVersion.set(version, [entry]);
    }
    if (!listed.truncated || !listed.cursor) break;
    cursor = listed.cursor;
  }

  if (byVersion.size === 0) {
    return jsonError("not_found", 404);
  }

  const versions = [...byVersion.entries()]
    .sort(([a], [b]) => b.localeCompare(a, "en", { numeric: true, sensitivity: "base" }))
    .map(([version, files]) => ({
      version,
      files: files.sort((a, b) => a.name.localeCompare(b.name, "en")),
    }));

  return jsonResponse(
    {
      name,
      source: "list",
      latest: null,
      versions,
    },
    200,
    "public, max-age=60",
    method === "HEAD",
  );
}

function fileHeaders(obj: R2Object, filename: string, contentLength: number, contentRange?: string): Headers {
  const headers = baseHeaders("public, max-age=31536000, immutable");
  headers.set("content-type", obj.httpMetadata?.contentType ?? "application/octet-stream");
  headers.set("content-length", String(contentLength));
  headers.set("etag", obj.httpEtag);
  headers.set("last-modified", obj.uploaded.toUTCString());
  headers.set("accept-ranges", "bytes");
  headers.set("content-disposition", `attachment; filename="${filename}"`);
  if (contentRange) {
    headers.set("content-range", contentRange);
  }
  return headers;
}

function notModifiedResponse(httpEtag: string): Response {
  const headers = baseHeaders("public, max-age=31536000, immutable");
  headers.set("etag", httpEtag);
  return new Response(null, { status: 304, headers });
}

async function handleFileDownload(
  request: Request,
  name: string,
  version: string,
  filename: string,
  bucket: R2Bucket,
): Promise<Response> {
  const key = `${name}/${version}/${filename}`;

  if (request.method === "HEAD") {
    const head = await bucket.head(key);
    if (!head) return jsonError("not_found", 404);
    if (matchesIfNoneMatch(request.headers.get("if-none-match"), head.httpEtag)) {
      return notModifiedResponse(head.httpEtag);
    }
    return new Response(null, { status: 200, headers: fileHeaders(head, filename, head.size) });
  }

  const rangeHeader = request.headers.get("range");
  let resolved: ResolvedRange | undefined;
  let r2Range: R2Range | undefined;

  if (rangeHeader !== null) {
    const parsed = parseRangeHeader(rangeHeader);
    if (!parsed) {
      return jsonError("range_not_satisfiable", 416);
    }
    const head = await bucket.head(key);
    if (!head) return jsonError("not_found", 404);
    const bounded = resolveRange(parsed, head.size);
    if (!bounded) {
      return jsonError("range_not_satisfiable", 416, { "content-range": `bytes */${head.size}` });
    }
    resolved = bounded;
    r2Range = {
      offset: bounded.start,
      length: bounded.end - bounded.start + 1,
    };
  }

  const object = await bucket.get(
    key,
    r2Range ? { range: r2Range, onlyIf: request.headers } : { onlyIf: request.headers },
  );
  if (!object) return jsonError("not_found", 404);
  if (!("body" in object)) {
    return notModifiedResponse(object.httpEtag);
  }

  if (resolved) {
    const length = resolved.end - resolved.start + 1;
    const headers = fileHeaders(
      object,
      filename,
      length,
      `bytes ${resolved.start}-${resolved.end}/${resolved.total}`,
    );
    return new Response(object.body, { status: 206, headers });
  }

  return new Response(object.body, {
    status: 200,
    headers: fileHeaders(object, filename, object.size),
  });
}

export function prefersHtml(request: Request, url: URL): boolean {
  if (url.searchParams.get("format") === "json") {
    return false;
  }
  const accept = (request.headers.get("accept") ?? "").toLowerCase();
  if (!accept || accept.startsWith("application/json")) {
    return false;
  }
  return accept.includes("text/html");
}

function withVaryAccept(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.set("vary", "Accept");
  return new Response(response.body, { status: response.status, headers });
}

async function serveArtifactsPage(request: Request, url: URL, assets: Fetcher): Promise<Response> {
  const pageRes = await assets.fetch(
    new Request(new URL("/artifacts.html", url), { method: request.method }),
  );
  const headers = baseHeaders("public, max-age=60");
  headers.set("content-type", "text/html; charset=utf-8");
  headers.set("vary", "Accept");
  headers.set("content-security-policy", WEB_CSP);
  headers.set("referrer-policy", "no-referrer");
  if (request.method === "HEAD") {
    await pageRes.body?.cancel();
    return new Response(null, { status: pageRes.status, headers });
  }
  return new Response(pageRes.body, { status: pageRes.status, headers });
}

export async function handleArtifacts(
  request: Request,
  url: URL,
  bucket: R2Bucket,
  assets?: Fetcher,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonError("method_not_allowed", 405);
  }
  const route = parseArtifactPath(url.pathname);
  if (!route.ok) {
    return jsonError(route.error, route.status);
  }
  if (route.kind === "root") {
    if (assets && prefersHtml(request, url)) {
      return serveArtifactsPage(request, url, assets);
    }
    return withVaryAccept(await handleRoot(request.method, bucket));
  }
  if (route.kind === "artifact") {
    if (assets && prefersHtml(request, url)) {
      return serveArtifactsPage(request, url, assets);
    }
    return withVaryAccept(await handleArtifactDetail(request.method, route.name, bucket));
  }
  return handleFileDownload(request, route.name, route.version, route.filename, bucket);
}
