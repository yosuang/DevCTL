import { env, SELF } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import { handleArtifacts, isSafeHttpsUrl, parseArtifactPath, WEB_CSP } from "../src/artifacts";
import artifactsSource from "../src/artifacts.ts?raw";
import homeScriptSource from "../public/home.js?raw";
import artifactsScriptSource from "../public/artifacts.js?raw";
import indexHtmlSource from "../public/index.html?raw";
import artifactsHtmlSource from "../public/artifacts.html?raw";
import { ORIGIN } from "./support";

beforeEach(async () => {
  let cursor: string | undefined;
  do {
    const listed = await env.ARTIFACTS.list({ cursor, limit: 1000 });
    if (listed.objects.length > 0) {
      await env.ARTIFACTS.delete(listed.objects.map((o) => o.key));
    }
    cursor = listed.truncated ? listed.cursor : undefined;
  } while (cursor);
});

it("parses valid artifact paths and rejects traversal or invalid segments", () => {
  expect(parseArtifactPath("/artifacts")).toEqual({ ok: true, kind: "root" });
  expect(parseArtifactPath("/artifacts/")).toEqual({ ok: true, kind: "root" });
  expect(parseArtifactPath("/artifacts/pi")).toEqual({ ok: true, kind: "artifact", name: "pi" });
  expect(parseArtifactPath("/artifacts/mihomo/v1.19.0/mihomo-darwin-arm64-v1.19.0.gz")).toEqual({
    ok: true,
    kind: "file",
    name: "mihomo",
    version: "v1.19.0",
    filename: "mihomo-darwin-arm64-v1.19.0.gz",
  });

  expect(parseArtifactPath("/artifacts/pi/v1.0.0")).toEqual({ ok: false, status: 404, error: "not_found" });
  expect(parseArtifactPath("/artifacts/pi/v1/a/b")).toEqual({ ok: false, status: 404, error: "not_found" });
  expect(parseArtifactPath("/artifacts/pi/../secret")).toEqual({ ok: false, status: 400, error: "bad_request" });
  expect(parseArtifactPath("/artifacts/pi/%2e%2e/secret")).toEqual({ ok: false, status: 400, error: "bad_request" });
  expect(parseArtifactPath("/artifacts/pi/v1/file%2fname")).toEqual({ ok: false, status: 400, error: "bad_request" });
  expect(parseArtifactPath("/artifacts/pi\\evil")).toEqual({ ok: false, status: 400, error: "bad_request" });
  expect(parseArtifactPath("/artifacts//pi")).toEqual({ ok: false, status: 400, error: "bad_request" });
});

it("lists empty bucket cleanly on GET and HEAD /artifacts", async () => {
  const res = await SELF.fetch(`${ORIGIN}/artifacts`);
  expect(res.status).toBe(200);
  expect(res.headers.get("cache-control")).toBe("public, max-age=60");
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  expect(res.headers.get("x-frame-options")).toBe("DENY");
  expect(await res.json()).toEqual({ source: "list", items: [] });

  const headRes = await SELF.fetch(`${ORIGIN}/artifacts`, { method: "HEAD" });
  expect(headRes.status).toBe(200);
  expect(await headRes.text()).toBe("");
});

it("lists artifacts and versioned files from R2 while ignoring non-3-segment keys", async () => {
  const digest = "a".repeat(64);
  await env.ARTIFACTS.put("pi/v0.42.0/pi-darwin-arm64.tar.gz", "pi-mac", {
    httpMetadata: { contentType: "application/gzip" },
  });
  await env.ARTIFACTS.put("mihomo/v1.18.0/mihomo-linux-amd64.gz", "old-bin");
  await env.ARTIFACTS.put("mihomo/v1.19.0/mihomo-linux-amd64.gz", "linux-bin");
  await env.ARTIFACTS.put("mihomo/v1.19.0/mihomo-darwin-arm64.gz", "mac-bin", {
    customMetadata: { sha256: digest.toUpperCase() },
  });
  await env.ARTIFACTS.put("mihomo/manifest.json", '{"latest":"v1.19.0"}');

  const rootRes = await SELF.fetch(`${ORIGIN}/artifacts`);
  expect(rootRes.status).toBe(200);
  expect(await rootRes.json()).toEqual({
    source: "list",
    items: [
      { name: "mihomo", href: "/artifacts/mihomo" },
      { name: "pi", href: "/artifacts/pi" },
    ],
  });

  const detailRes = await SELF.fetch(`${ORIGIN}/artifacts/mihomo`);
  expect(detailRes.status).toBe(200);
  expect(detailRes.headers.get("cache-control")).toBe("public, max-age=60");
  expect(detailRes.headers.get("x-content-type-options")).toBe("nosniff");
  expect(detailRes.headers.get("x-frame-options")).toBe("DENY");
  const detail = (await detailRes.json()) as {
    name: string;
    source: string;
    latest: null;
    versions: Array<{
      version: string;
      files: Array<{
        name: string;
        size: number;
        etag: string;
        uploaded: string;
        download_url: string;
        sha256?: string;
      }>;
    }>;
  };
  expect(detail.name).toBe("mihomo");
  expect(detail.source).toBe("list");
  expect(detail.latest).toBeNull();
  expect(detail.versions.map((v) => v.version)).toEqual(["v1.19.0", "v1.18.0"]);
  expect(detail.versions[0]?.files.map((f) => f.name)).toEqual([
    "mihomo-darwin-arm64.gz",
    "mihomo-linux-amd64.gz",
  ]);
  expect(detail.versions[0]?.files[0]).toMatchObject({
    name: "mihomo-darwin-arm64.gz",
    size: 7,
    download_url: "/artifacts/mihomo/v1.19.0/mihomo-darwin-arm64.gz",
    sha256: digest,
  });
  expect(detail.versions[0]?.files[0]?.etag.length).toBeGreaterThan(0);
  expect(Date.parse(detail.versions[0]?.files[0]?.uploaded ?? "")).not.toBeNaN();

  const headDetail = await SELF.fetch(`${ORIGIN}/artifacts/mihomo`, { method: "HEAD" });
  expect(headDetail.status).toBe(200);
  expect(await headDetail.text()).toBe("");

  const missingRes = await SELF.fetch(`${ORIGIN}/artifacts/unknown`);
  expect(missingRes.status).toBe(404);
  expect(missingRes.headers.get("cache-control")).toBe("no-store");
  expect(await missingRes.json()).toEqual({ error: "not_found" });
});

it("streams R2 files with HEAD, Range (206/416), and ETag (304) support", async () => {
  await env.ARTIFACTS.put("pi/v0.42.0/pi-darwin-arm64.tar.gz", "0123456789", {
    httpMetadata: { contentType: "application/gzip" },
  });

  const fileUrl = `${ORIGIN}/artifacts/pi/v0.42.0/pi-darwin-arm64.tar.gz`;
  const fullRes = await SELF.fetch(fileUrl);
  expect(fullRes.status).toBe(200);
  expect(fullRes.headers.get("content-type")).toBe("application/gzip");
  expect(fullRes.headers.get("content-length")).toBe("10");
  expect(fullRes.headers.get("content-disposition")).toBe('attachment; filename="pi-darwin-arm64.tar.gz"');
  expect(fullRes.headers.get("accept-ranges")).toBe("bytes");
  expect(fullRes.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
  expect(fullRes.headers.get("x-content-type-options")).toBe("nosniff");
  expect(fullRes.headers.get("x-frame-options")).toBe("DENY");
  const etag = fullRes.headers.get("etag") ?? "";
  expect(etag.length).toBeGreaterThan(0);
  expect(await fullRes.text()).toBe("0123456789");

  const headRes = await SELF.fetch(fileUrl, { method: "HEAD" });
  expect(headRes.status).toBe(200);
  expect(headRes.headers.get("content-length")).toBe("10");
  expect(headRes.headers.get("etag")).toBe(etag);
  expect(await headRes.text()).toBe("");

  const condGet = await SELF.fetch(fileUrl, { headers: { "if-none-match": etag } });
  expect(condGet.status).toBe(304);
  expect(await condGet.text()).toBe("");

  const condHead = await SELF.fetch(fileUrl, { method: "HEAD", headers: { "if-none-match": etag } });
  expect(condHead.status).toBe(304);

  const rangeSlice = await SELF.fetch(fileUrl, { headers: { range: "bytes=0-3" } });
  expect(rangeSlice.status).toBe(206);
  expect(rangeSlice.headers.get("content-range")).toBe("bytes 0-3/10");
  expect(rangeSlice.headers.get("content-length")).toBe("4");
  expect(await rangeSlice.text()).toBe("0123");

  const rangeOpenEnd = await SELF.fetch(fileUrl, { headers: { range: "bytes=6-" } });
  expect(rangeOpenEnd.status).toBe(206);
  expect(rangeOpenEnd.headers.get("content-range")).toBe("bytes 6-9/10");
  expect(await rangeOpenEnd.text()).toBe("6789");

  const rangeSuffix = await SELF.fetch(fileUrl, { headers: { range: "bytes=-3" } });
  expect(rangeSuffix.status).toBe(206);
  expect(rangeSuffix.headers.get("content-range")).toBe("bytes 7-9/10");
  expect(await rangeSuffix.text()).toBe("789");

  const badRange = await SELF.fetch(fileUrl, { headers: { range: "bytes=50-60" } });
  expect(badRange.status).toBe(416);
  expect(badRange.headers.get("content-range")).toBe("bytes */10");
  expect(await badRange.json()).toEqual({ error: "range_not_satisfiable" });

  const invalidSyntaxRange = await SELF.fetch(fileUrl, { headers: { range: "bytes=abc" } });
  expect(invalidSyntaxRange.status).toBe(416);
  expect(await invalidSyntaxRange.json()).toEqual({ error: "range_not_satisfiable" });

  const missingFile = await SELF.fetch(`${ORIGIN}/artifacts/pi/v0.42.0/missing.tar.gz`);
  expect(missingFile.status).toBe(404);
  expect(await missingFile.json()).toEqual({ error: "not_found" });
});

it("enforces strictly read-only methods, rejects traversal, and contains no R2 write calls", async () => {
  for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
    const rootMethod = await SELF.fetch(`${ORIGIN}/artifacts`, { method });
    expect(rootMethod.status).toBe(405);
    expect(rootMethod.headers.get("cache-control")).toBe("no-store");
    expect(await rootMethod.json()).toEqual({ error: "method_not_allowed" });

    const fileMethod = await SELF.fetch(`${ORIGIN}/artifacts/pi/v1/a`, { method, body: "evil" });
    expect(fileMethod.status).toBe(405);
    expect(await fileMethod.json()).toEqual({ error: "method_not_allowed" });
  }

  const encodedSlash = await SELF.fetch(`${ORIGIN}/artifacts/pi/v1/file%2fname`);
  expect(encodedSlash.status).toBe(400);
  expect(await encodedSlash.json()).toEqual({ error: "bad_request" });

  expect(artifactsSource).not.toContain(".put(");
  expect(artifactsSource).not.toContain(".delete(");
  expect(artifactsSource).not.toContain("createMultipartUpload");
});

it("serves landing page and artifacts HTML via content negotiation with strict CSP", async () => {
  await env.ARTIFACTS.put("pi/v0.42.0/pi-darwin-arm64.tar.gz", "pi-archive");

  const homeRes = await SELF.fetch(`${ORIGIN}/`, {
    headers: { accept: "text/html,application/xhtml+xml" },
  });
  expect(homeRes.status).toBe(200);
  expect(homeRes.headers.get("content-type")).toContain("text/html");
  expect(homeRes.headers.get("content-security-policy")).toBe(WEB_CSP);
  expect(homeRes.headers.get("x-frame-options")).toBe("DENY");
  expect(homeRes.headers.get("x-content-type-options")).toBe("nosniff");
  const homeHtml = await homeRes.text();
  expect(homeHtml).toContain("DevCTL");
  expect(homeHtml).not.toContain("DevCTL Coordinator");
  expect(homeHtml).toContain("/install.sh");
  expect(homeHtml).toContain('href="/artifacts"');
  expect(homeScriptSource).toContain("/install.sh");
  expect(homeScriptSource).toContain("/install.ps1");
  expect(homeHtml).toContain("https://devctl.yosuang.dev/install.sh");
  expect(homeHtml).not.toContain("yujian.dev");
  expect(homeScriptSource).toContain("https://devctl.yosuang.dev");
  expect(homeScriptSource).not.toContain("yujian.dev");

  const listHtmlRes = await SELF.fetch(`${ORIGIN}/artifacts`, {
    headers: { accept: "text/html,application/xhtml+xml" },
  });
  expect(listHtmlRes.status).toBe(200);
  expect(listHtmlRes.headers.get("content-type")).toContain("text/html");
  expect(listHtmlRes.headers.get("vary")).toBe("Accept");
  expect(listHtmlRes.headers.get("content-security-policy")).toBe(WEB_CSP);
  expect(listHtmlRes.headers.get("x-frame-options")).toBe("DENY");
  expect(await listHtmlRes.text()).toContain('src="/artifacts.js"');

  const detailHtmlRes = await SELF.fetch(`${ORIGIN}/artifacts/mihomo`, {
    headers: { accept: "text/html" },
  });
  expect(detailHtmlRes.status).toBe(200);
  expect(detailHtmlRes.headers.get("vary")).toBe("Accept");
  expect(detailHtmlRes.headers.get("content-security-policy")).toBe(WEB_CSP);
  expect(await detailHtmlRes.text()).toContain('src="/artifacts.js"');

  const forceJsonRes = await SELF.fetch(`${ORIGIN}/artifacts?format=json`, {
    headers: { accept: "text/html" },
  });
  expect(forceJsonRes.status).toBe(200);
  expect(forceJsonRes.headers.get("vary")).toBe("Accept");
  expect(await forceJsonRes.json()).toEqual({
    source: "list",
    items: [{ name: "pi", href: "/artifacts/pi" }],
  });

  const downloadFromBrowserRes = await SELF.fetch(
    `${ORIGIN}/artifacts/pi/v0.42.0/pi-darwin-arm64.tar.gz`,
    { headers: { accept: "text/html,application/xhtml+xml" } },
  );
  expect(downloadFromBrowserRes.status).toBe(200);
  expect(downloadFromBrowserRes.headers.get("content-disposition")).toBe(
    'attachment; filename="pi-darwin-arm64.tar.gz"',
  );
  expect(await downloadFromBrowserRes.text()).toBe("pi-archive");

  for (const script of [homeScriptSource, artifactsScriptSource]) {
    for (const forbidden of [
      "innerHTML",
      "outerHTML",
      "insertAdjacentHTML",
      "document.write",
      "eval(",
      "localStorage",
      "sessionStorage",
    ]) {
      expect(script).not.toContain(forbidden);
    }
  }
  for (const html of [indexHtmlSource, artifactsHtmlSource]) {
    expect(html).not.toContain("<style");
    expect(html).not.toContain("style=");
    expect(html).not.toContain("javascript:");
  }
  expect(artifactsScriptSource).toContain("Verify on GitHub");
  expect(artifactsScriptSource).toContain("noopener noreferrer");
  expect(artifactsScriptSource).toContain("isSafeHttpsUrl");
  expect(artifactsScriptSource).toContain("isSafeDownloadPath");
});

it("serves root and per-artifact responses from valid manifest.json on GET and HEAD", async () => {
  const mihomoHash = "A".repeat(64);
  const sumsHash = "b".repeat(64);

  // Unlisted objects in R2 must not appear when valid manifest.json files exist (avoids R2.list()).
  await env.ARTIFACTS.put("other/v1.0.0/other.bin", "other");
  await env.ARTIFACTS.put("mihomo/v1.18.0/legacy.gz", "legacy");

  await env.ARTIFACTS.put(
    "manifest.json",
    JSON.stringify({
      schema: 1,
      items: [
        { name: "pi", latest: "v1.7.0" },
        { name: "mihomo", latest: "v1.19.34" },
      ],
    }),
  );

  await env.ARTIFACTS.put(
    "mihomo/manifest.json",
    JSON.stringify({
      schema: 1,
      name: "mihomo",
      latest: "v1.19.34",
      versions: [
        {
          version: "v1.19.34",
          upstream_url: "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34",
          files: [
            {
              name: "mihomo-darwin-arm64-v1.19.34.gz",
              size: 20649699,
              sha256: mihomoHash,
              os: "darwin",
              arch: "arm64",
              uploaded: "2026-11-30T03:31:19.093Z",
              etag: '"020dd4776f80c34ecc9190149fd64ba6"',
            },
            {
              name: "SHA256SUMS",
              size: 512,
              sha256: sumsHash,
            },
          ],
        },
      ],
    }),
  );

  const rootRes = await SELF.fetch(`${ORIGIN}/artifacts`);
  expect(rootRes.status).toBe(200);
  expect(rootRes.headers.get("vary")).toBe("Accept");
  expect(rootRes.headers.get("cache-control")).toBe("public, max-age=60");
  expect(await rootRes.json()).toEqual({
    source: "manifest",
    items: [
      { name: "mihomo", href: "/artifacts/mihomo", latest: "v1.19.34" },
      { name: "pi", href: "/artifacts/pi", latest: "v1.7.0" },
    ],
  });

  const rootHead = await SELF.fetch(`${ORIGIN}/artifacts`, { method: "HEAD" });
  expect(rootHead.status).toBe(200);
  expect(await rootHead.text()).toBe("");

  const detailRes = await SELF.fetch(`${ORIGIN}/artifacts/mihomo`);
  expect(detailRes.status).toBe(200);
  expect(detailRes.headers.get("vary")).toBe("Accept");
  expect(detailRes.headers.get("cache-control")).toBe("public, max-age=60");
  expect(await detailRes.json()).toEqual({
    name: "mihomo",
    source: "manifest",
    latest: "v1.19.34",
    versions: [
      {
        version: "v1.19.34",
        upstream_url: "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34",
        files: [
          {
            name: "mihomo-darwin-arm64-v1.19.34.gz",
            size: 20649699,
            sha256: mihomoHash.toLowerCase(),
            download_url: "/artifacts/mihomo/v1.19.34/mihomo-darwin-arm64-v1.19.34.gz",
            os: "darwin",
            arch: "arm64",
            uploaded: "2026-11-30T03:31:19.093Z",
            etag: '"020dd4776f80c34ecc9190149fd64ba6"',
          },
          {
            name: "SHA256SUMS",
            size: 512,
            sha256: sumsHash,
            download_url: "/artifacts/mihomo/v1.19.34/SHA256SUMS",
          },
        ],
      },
    ],
  });

  const detailHead = await SELF.fetch(`${ORIGIN}/artifacts/mihomo`, { method: "HEAD" });
  expect(detailHead.status).toBe(200);
  expect(await detailHead.text()).toBe("");
});

it("falls back to R2.list() when root or artifact manifest.json is corrupted or invalid", async () => {
  await env.ARTIFACTS.put("mihomo/v1.19.34/mihomo-darwin-arm64-v1.19.34.gz", "bin-data");

  const invalidRoots = [
    "{not-valid-json",
    "[]",
    JSON.stringify({ schema: 2, items: [] }),
    JSON.stringify({ items: [{ name: "../evil" }] }),
    JSON.stringify({ items: [{ name: "mihomo", href: "javascript:alert(1)" }] }),
    JSON.stringify({ items: [{ name: "mihomo" }, { name: "mihomo" }] }),
    JSON.stringify({ items: [{ name: "mihomo", latest: "../bad" }] }),
    "x".repeat(1024 * 1024 + 16),
  ];

  for (const payload of invalidRoots) {
    await env.ARTIFACTS.put("manifest.json", payload);
    const res = await SELF.fetch(`${ORIGIN}/artifacts`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      source: "list",
      items: [{ name: "mihomo", href: "/artifacts/mihomo" }],
    });
  }

  const validHash = "c".repeat(64);
  const invalidDetails = [
    "{broken",
    JSON.stringify({ schema: 2, versions: [] }),
    JSON.stringify({ name: "pi", versions: [] }),
    JSON.stringify({ versions: [] }),
    JSON.stringify({
      latest: "v9.9.9",
      versions: [
        {
          version: "v1.19.34",
          upstream_url: "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34",
          files: [{ name: "mihomo-darwin-arm64-v1.19.34.gz", size: 8, sha256: validHash }],
        },
      ],
    }),
    JSON.stringify({
      versions: [
        {
          version: "v1.19.34",
          upstream_url: "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34",
          files: [{ name: "mihomo-darwin-arm64-v1.19.34.gz", size: 8, sha256: "short" }],
        },
      ],
    }),
    JSON.stringify({
      versions: [
        {
          version: "v1.19.34",
          upstream_url: "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34",
          files: [
            {
              name: "mihomo-darwin-arm64-v1.19.34.gz",
              size: 8,
              sha256: validHash,
              download_url: "https://evil.example/payload",
            },
          ],
        },
      ],
    }),
    "y".repeat(1024 * 1024 + 16),
  ];

  for (const payload of invalidDetails) {
    await env.ARTIFACTS.put("mihomo/manifest.json", payload);
    const res = await SELF.fetch(`${ORIGIN}/artifacts/mihomo`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { source: string; latest: null; versions: Array<{ version: string }> };
    expect(body.source).toBe("list");
    expect(body.latest).toBeNull();
    expect(body.versions.map((v) => v.version)).toEqual(["v1.19.34"]);
  }
});

it("rejects non-https upstream_url values in manifests and fails closed when no files exist", async () => {
  expect(isSafeHttpsUrl("https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34")).toBe(true);
  for (const bad of [
    "",
    "http://github.com/MetaCubeX/mihomo",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "https:github.com/foo",
    "https://user:pass@github.com/foo",
    "https://github.com/foo\nbar",
    "/artifacts/mihomo",
    null,
    123,
  ]) {
    expect(isSafeHttpsUrl(bad)).toBe(false);
  }

  const validHash = "d".repeat(64);
  for (const badUrl of ["javascript:alert(1)", "http://github.com/MetaCubeX/mihomo", "https:evil.com"]) {
    await env.ARTIFACTS.put(
      "pi/manifest.json",
      JSON.stringify({
        latest: "v1.7.0",
        versions: [
          {
            version: "v1.7.0",
            upstream_url: badUrl,
            files: [{ name: "pi-darwin-arm64.tar.gz", size: 12, sha256: validHash }],
          },
        ],
      }),
    );

    // No binary files in R2: invalid manifest falls back to list and returns 404.
    const missingRes = await SELF.fetch(`${ORIGIN}/artifacts/pi`);
    expect(missingRes.status).toBe(404);
    expect(await missingRes.json()).toEqual({ error: "not_found" });
  }

  // With a binary in R2, invalid upstream_url triggers fallback to list without exposing bad upstream_url.
  await env.ARTIFACTS.put("pi/v1.7.0/pi-darwin-arm64.tar.gz", "pi-bytes");
  const fallbackRes = await SELF.fetch(`${ORIGIN}/artifacts/pi`);
  expect(fallbackRes.status).toBe(200);
  const bodyText = await fallbackRes.text();
  expect(bodyText).not.toContain("javascript:");
  expect(bodyText).not.toContain("https:evil.com");
  const body = JSON.parse(bodyText) as { source: string; latest: null };
  expect(body.source).toBe("list");
  expect(body.latest).toBeNull();
});

it("returns 404 without calling R2.list() for unlisted artifacts when root manifest exists", async () => {
  await env.ARTIFACTS.put(
    "manifest.json",
    JSON.stringify({
      schema: 1,
      items: [
        { name: "mihomo", latest: "v1.19.34" },
        { name: "pi", latest: "v1.7.0" },
      ],
    }),
  );
  await env.ARTIFACTS.put("other/v1.0.0/other.bin", "other");
  await env.ARTIFACTS.put("mihomo/manifest.json", "{broken");
  await env.ARTIFACTS.put("mihomo/v1.19.34/mihomo-darwin-arm64-v1.19.34.gz", "bin-data");

  const unknownRes = await SELF.fetch(`${ORIGIN}/artifacts/unknown`);
  expect(unknownRes.status).toBe(404);
  expect(unknownRes.headers.get("cache-control")).toBe("no-store");
  expect(unknownRes.headers.get("vary")).toBe("Accept");
  expect(await unknownRes.json()).toEqual({ error: "not_found" });

  const unlistedRes = await SELF.fetch(`${ORIGIN}/artifacts/other`);
  expect(unlistedRes.status).toBe(404);
  expect(unlistedRes.headers.get("cache-control")).toBe("no-store");
  expect(unlistedRes.headers.get("vary")).toBe("Accept");
  expect(await unlistedRes.json()).toEqual({ error: "not_found" });

  const headUnknown = await SELF.fetch(`${ORIGIN}/artifacts/unknown`, { method: "HEAD" });
  expect(headUnknown.status).toBe(404);

  let listCalls = 0;
  const spyBucket = {
    get: (...args: Parameters<R2Bucket["get"]>) => env.ARTIFACTS.get(...args),
    head: (...args: Parameters<R2Bucket["head"]>) => env.ARTIFACTS.head(...args),
    list: (...args: Parameters<R2Bucket["list"]>) => {
      listCalls += 1;
      return env.ARTIFACTS.list(...args);
    },
  } as unknown as R2Bucket;

  const spyUnknown = await handleArtifacts(
    new Request(`${ORIGIN}/artifacts/unknown`),
    new URL(`${ORIGIN}/artifacts/unknown`),
    spyBucket,
  );
  expect(spyUnknown.status).toBe(404);
  expect(listCalls).toBe(0);

  const spyUnlisted = await handleArtifacts(
    new Request(`${ORIGIN}/artifacts/other`),
    new URL(`${ORIGIN}/artifacts/other`),
    spyBucket,
  );
  expect(spyUnlisted.status).toBe(404);
  expect(listCalls).toBe(0);

  const spyListedFallback = await handleArtifacts(
    new Request(`${ORIGIN}/artifacts/mihomo`),
    new URL(`${ORIGIN}/artifacts/mihomo`),
    spyBucket,
  );
  expect(spyListedFallback.status).toBe(200);
  expect(listCalls).toBe(1);
  const fallbackBody = (await spyListedFallback.json()) as { source: string; latest: null };
  expect(fallbackBody.source).toBe("list");
  expect(fallbackBody.latest).toBeNull();
});

it("validates and propagates app/data artifact type in root and detail manifests", async () => {
  const hash = "e".repeat(64);
  await env.ARTIFACTS.put(
    "manifest.json",
    JSON.stringify({
      schema: 1,
      items: [
        { name: "mihomo", latest: "v1.19.34", type: "app" },
        { name: "mihomo-cfg", latest: "v2026.11.30", type: "data" },
      ],
    }),
  );
  await env.ARTIFACTS.put(
    "mihomo-cfg/manifest.json",
    JSON.stringify({
      schema: 1,
      name: "mihomo-cfg",
      type: "data",
      latest: "v2026.11.30",
      versions: [
        {
          version: "v2026.11.30",
          upstream_url: "https://github.com/MetaCubeX/meta-rules-dat",
          files: [
            { name: "config.template.yaml", size: 120, sha256: hash },
            { name: "cn-domain.mrs", size: 512, sha256: hash },
          ],
        },
      ],
    }),
  );

  const rootRes = await SELF.fetch(`${ORIGIN}/artifacts`);
  expect(rootRes.status).toBe(200);
  expect(await rootRes.json()).toEqual({
    source: "manifest",
    items: [
      { name: "mihomo", href: "/artifacts/mihomo", latest: "v1.19.34", type: "app" },
      { name: "mihomo-cfg", href: "/artifacts/mihomo-cfg", latest: "v2026.11.30", type: "data" },
    ],
  });

  const detailRes = await SELF.fetch(`${ORIGIN}/artifacts/mihomo-cfg`);
  expect(detailRes.status).toBe(200);
  expect(await detailRes.json()).toEqual({
    name: "mihomo-cfg",
    source: "manifest",
    type: "data",
    latest: "v2026.11.30",
    versions: [
      {
        version: "v2026.11.30",
        upstream_url: "https://github.com/MetaCubeX/meta-rules-dat",
        files: [
          {
            name: "config.template.yaml",
            size: 120,
            sha256: hash,
            download_url: "/artifacts/mihomo-cfg/v2026.11.30/config.template.yaml",
          },
          {
            name: "cn-domain.mrs",
            size: 512,
            sha256: hash,
            download_url: "/artifacts/mihomo-cfg/v2026.11.30/cn-domain.mrs",
          },
        ],
      },
    ],
  });

  // Invalid type falls back to list mode.
  await env.ARTIFACTS.put("mihomo-cfg/v2026.11.30/cn-domain.mrs", "mrs");
  await env.ARTIFACTS.put(
    "mihomo-cfg/manifest.json",
    JSON.stringify({
      schema: 1,
      name: "mihomo-cfg",
      type: "unknown",
      latest: "v2026.11.30",
      versions: [
        {
          version: "v2026.11.30",
          upstream_url: "https://github.com/MetaCubeX/meta-rules-dat",
          files: [{ name: "cn-domain.mrs", size: 3, sha256: hash }],
        },
      ],
    }),
  );
  const badTypeRes = await SELF.fetch(`${ORIGIN}/artifacts/mihomo-cfg`);
  expect(badTypeRes.status).toBe(200);
  expect((await badTypeRes.json() as { source: string }).source).toBe("list");
});
