export function isInstallScriptPath(pathname: string): boolean {
  return pathname === "/install.sh" || pathname === "/install.ps1";
}

function installHeaders(cacheControl: string): Headers {
  const headers = new Headers();
  headers.set("cache-control", cacheControl);
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  headers.set("referrer-policy", "no-referrer");
  return headers;
}

export async function handleInstallScript(
  request: Request,
  url: URL,
  assets: Fetcher,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    const headers = installHeaders("no-store");
    headers.set("content-type", "application/json; charset=utf-8");
    headers.set("allow", "GET, HEAD");
    return new Response(JSON.stringify({ error: "method_not_allowed" }), {
      status: 405,
      headers,
    });
  }

  const assetRes = await assets.fetch(
    new Request(new URL(url.pathname, url), { method: request.method }),
  );
  if (!assetRes.ok) {
    await assetRes.body?.cancel();
    const headers = installHeaders("no-store");
    headers.set("content-type", "application/json; charset=utf-8");
    return new Response(JSON.stringify({ error: "not_found" }), {
      status: 404,
      headers,
    });
  }

  const headers = installHeaders("public, max-age=300");
  headers.set("content-type", "text/plain; charset=utf-8");

  if (request.method === "HEAD") {
    await assetRes.body?.cancel();
    return new Response(null, { status: 200, headers });
  }

  return new Response(assetRes.body, { status: 200, headers });
}
