import { isServerError, protocol, type ServerError } from "./protocol";

const routes = new Set<string>([
  ...Object.keys(protocol.routes),
  "artifacts",
  "install_sh",
  "install_ps1",
  "unknown",
]);

export interface LogFields {
  route?: string;
  error?: string;
  status?: number;
}

export function logEvent(event: "result" | "error", fields: LogFields): void {
  const safe: Record<string, string | number> = {};
  if (fields.route && routes.has(fields.route)) safe.route = fields.route;
  if (fields.error && isServerError(fields.error)) safe.error = fields.error;
  if (typeof fields.status === "number" && Number.isFinite(fields.status)) {
    safe.status = fields.status;
  }
  const line = JSON.stringify({ event, ...safe });
  if (event === "error" || (typeof safe.status === "number" && safe.status >= 500)) {
    console.error(line);
    return;
  }
  console.log(line);
}

export function routeName(pathname: string): string {
  if (pathname === "/artifacts" || pathname.startsWith("/artifacts/")) {
    return "artifacts";
  }
  if (pathname === "/install.sh") {
    return "install_sh";
  }
  if (pathname === "/install.ps1") {
    return "install_ps1";
  }
  for (const [name, path] of Object.entries(protocol.routes)) {
    if (path === pathname) return name;
  }
  return "unknown";
}

export function logResult(route: string, status: number, error?: ServerError): void {
  logEvent("result", { route, status, error });
}

export function logError(route: string, status: number, error?: ServerError): void {
  logEvent("error", { route, status, error });
}
