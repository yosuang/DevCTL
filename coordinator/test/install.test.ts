import { SELF } from "cloudflare:test";
import { expect, it, vi } from "vitest";
import installPs1Source from "../public/install.ps1?raw";
import installShSource from "../public/install.sh?raw";
import { routeName } from "../src/log";
import { ORIGIN } from "./support";

it("serves GET and HEAD /install.sh and /install.ps1 with expected headers and logs", async () => {
  const logged: string[] = [];
  const spy = vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    logged.push(args.map((arg) => String(arg)).join(" "));
  });

  try {
    for (const [path, expectedBody] of [
      ["/install.sh", installShSource],
      ["/install.ps1", installPs1Source],
    ] as const) {
      const getRes = await SELF.fetch(`${ORIGIN}${path}`);
      expect(getRes.status).toBe(200);
      expect(getRes.headers.get("content-type")).toBe("text/plain; charset=utf-8");
      expect(getRes.headers.get("cache-control")).toBe("public, max-age=300");
      expect(getRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(getRes.headers.get("x-frame-options")).toBe("DENY");
      expect(getRes.headers.get("referrer-policy")).toBe("no-referrer");
      expect(await getRes.text()).toBe(expectedBody);

      const headRes = await SELF.fetch(`${ORIGIN}${path}`, { method: "HEAD" });
      expect(headRes.status).toBe(200);
      expect(headRes.headers.get("content-type")).toBe("text/plain; charset=utf-8");
      expect(headRes.headers.get("cache-control")).toBe("public, max-age=300");
      expect(await headRes.text()).toBe("");
    }
  } finally {
    spy.mockRestore();
  }

  expect(routeName("/install.sh")).toBe("install_sh");
  expect(routeName("/install.ps1")).toBe("install_ps1");
  expect(logged.some((line) => line.includes('"route":"install_sh"') && line.includes('"status":200'))).toBe(true);
  expect(logged.some((line) => line.includes('"route":"install_ps1"') && line.includes('"status":200'))).toBe(true);
});

it("rejects non-GET/HEAD methods on /install.sh and /install.ps1 with 405", async () => {
  for (const path of ["/install.sh", "/install.ps1"]) {
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
      const res = await SELF.fetch(`${ORIGIN}${path}`, { method });
      expect(res.status).toBe(405);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("allow")).toBe("GET, HEAD");
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
      expect(res.headers.get("x-frame-options")).toBe("DENY");
      expect(await res.json()).toEqual({ error: "method_not_allowed" });
    }
  }
});

it("install scripts target devctl artifact gateway only and advise devctl update when already installed", () => {
  for (const script of [installShSource, installPs1Source]) {
    expect(script).toContain("https://devctl.yosuang.dev");
    expect(script).toContain("/artifacts/devctl?format=json");
    expect(script).toContain("manifest");
    expect(script).toContain("devctl update");
    expect(script).toContain(".devctl");
    expect(script).toContain("sha256");
    expect(script).not.toContain("github.com");
    expect(script).not.toContain("api.github.com");
    expect(script).not.toContain("--direct");
    expect(script).not.toContain("-Direct");
  }
  expect(installShSource).not.toContain("python3");
  expect(installShSource).toContain(".tar.gz");
  expect(installShSource).toContain(".zip");
  expect(installPs1Source).toContain("Expand-Archive");
  expect(installPs1Source).toContain("Get-FileHash");
});
