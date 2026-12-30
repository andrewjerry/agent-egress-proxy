import { lookup as dnsLookup } from "node:dns/promises";
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { request as httpsRequest, type RequestOptions as HttpsRequestOptions } from "node:https";
import { connect as netConnect, isIP, type Socket } from "node:net";
import {
  checkDomain,
  checkResolvedIp,
  normalizeHostname,
  type NetworkPolicy,
} from "./policy.js";
import type { CredentialInjector } from "./credentials.js";
import type { AuditSink } from "./audit.js";

export type HostLookupFn = (
  hostname: string,
  options: { all: true; verbatim: true },
) => Promise<Array<{ address: string; family: number }>>;

export interface ProxyServerOptions {
  policy: NetworkPolicy;
  credentialInjector: CredentialInjector;
  auditSink: AuditSink;
  /** Optional DNS lookup override (defaults to node:dns/promises lookup). */
  lookupHost?: HostLookupFn;
}

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
]);

function emitAudit(auditSink: AuditSink, event: Parameters<AuditSink["emit"]>[0]): void {
  void auditSink.emit(event).catch(() => {
    // Sink failures must never disrupt proxy traffic.
  });
}

function buildForwardHeaders(req: IncomingMessage, targetHost: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [key, value] of Object.entries(req.headers)) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || value === undefined) continue;
    headers[lower] = Array.isArray(value) ? value.join(", ") : value;
  }
  headers["host"] = targetHost;
  return headers;
}

type ResolveResult =
  | { ok: true; address: string; family: 4 | 6 }
  | { ok: false; status: 403 | 502; reason: string };

/**
 * Resolve a hostname once before connecting and validate EVERY returned IP
 * against the SSRF/private-network blocklist to prevent DNS rebinding.
 */
async function resolveAndValidateHost(
  policy: NetworkPolicy,
  host: string,
  lookupHost: HostLookupFn = dnsLookup,
): Promise<ResolveResult> {
  const ipVersion = isIP(host);
  if (ipVersion === 4 || ipVersion === 6) {
    const decision = checkResolvedIp(policy, host);
    if (!decision.allowed) {
      return { ok: false, status: 403, reason: decision.reason };
    }
    return { ok: true, address: host, family: ipVersion };
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await lookupHost(host, { all: true, verbatim: true });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, status: 502, reason: `DNS resolution failed for '${host}': ${message}` };
  }

  if (addresses.length === 0) {
    return { ok: false, status: 502, reason: `DNS resolution returned no addresses for '${host}'` };
  }

  for (const entry of addresses) {
    const decision = checkResolvedIp(policy, entry.address);
    if (!decision.allowed) {
      return {
        ok: false,
        status: 403,
        reason: `DNS resolved '${host}' to blocked address: ${decision.reason}`,
      };
    }
  }

  const preferred = addresses.find((entry) => entry.family === 4) ?? addresses[0]!;
  return {
    ok: true,
    address: preferred.address,
    family: preferred.family === 6 ? 6 : 4,
  };
}

interface ParsedConnectTarget {
  host: string;
  port: number;
}

/**
 * Parse a CONNECT authority-form target (host:port or [ipv6]:port).
 * Returns null if the target is malformed or the port is outside 1..65535.
 */
function parseConnectTarget(target: string): ParsedConnectTarget | null {
  if (!target) return null;

  let port = 443;
  if (target.startsWith("[")) {
    const closeIdx = target.indexOf("]");
    if (closeIdx === -1) return null;
    const after = target.slice(closeIdx + 1);
    if (after.length > 0) {
      if (!/^:\d+$/.test(after)) return null;
      port = Number(after.slice(1));
    }
  } else {
    const firstColon = target.indexOf(":");
    const lastColon = target.lastIndexOf(":");
    if (firstColon !== -1 && firstColon === lastColon) {
      const portStr = target.slice(lastColon + 1);
      if (!/^\d+$/.test(portStr)) return null;
      port = Number(portStr);
    }
  }

  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    return null;
  }

  const host = normalizeHostname(target);
  if (!host) return null;

  return { host, port };
}

function writeSocketResponse(socket: Socket, statusLine: string, body: string): void {
  if (!socket.writable || socket.destroyed) return;
  socket.write(
    `${statusLine}\r\n` +
      "Content-Type: text/plain\r\n" +
      `Content-Length: ${Buffer.byteLength(body)}\r\n` +
      "Connection: close\r\n" +
      "\r\n" +
      body,
  );
  socket.end();
}

async function handleConnect(
  options: ProxyServerOptions,
  req: IncomingMessage,
  clientSocket: Socket,
  head: Buffer,
): Promise<void> {
  const target = req.url ?? "";
  const startTime = Date.now();
  const parsed = parseConnectTarget(target);

  if (!parsed) {
    writeSocketResponse(clientSocket, "HTTP/1.1 400 Bad Request", `Invalid CONNECT target: ${target}\r\n`);
    emitAudit(options.auditSink, {
      url: `https://${target}`,
      method: "CONNECT",
      domain: target,
      allowed: false,
      durationMs: Date.now() - startTime,
      reason: "invalid CONNECT target",
    });
    return;
  }

  const decision = checkDomain(options.policy, parsed.host);

  if (!decision.allowed) {
    writeSocketResponse(
      clientSocket,
      "HTTP/1.1 403 Forbidden",
      `Blocked by egress policy: ${decision.reason}\r\n`,
    );
    emitAudit(options.auditSink, {
      url: `https://${target}`,
      method: "CONNECT",
      domain: parsed.host,
      allowed: false,
      durationMs: Date.now() - startTime,
      reason: decision.reason,
    });
    return;
  }

  const resolved = await resolveAndValidateHost(options.policy, parsed.host, options.lookupHost);
  if (!resolved.ok) {
    const statusLine =
      resolved.status === 403 ? "HTTP/1.1 403 Forbidden" : "HTTP/1.1 502 Bad Gateway";
    writeSocketResponse(clientSocket, statusLine, `Blocked by egress policy: ${resolved.reason}\r\n`);
    emitAudit(options.auditSink, {
      url: `https://${target}`,
      method: "CONNECT",
      domain: parsed.host,
      allowed: false,
      durationMs: Date.now() - startTime,
      reason: resolved.reason,
    });
    return;
  }

  if (!clientSocket.writable || clientSocket.destroyed) {
    return;
  }

  // Connect directly to the validated IP to prevent DNS rebinding.
  const serverSocket = netConnect(
    { port: parsed.port, host: resolved.address, family: resolved.family },
    () => {
      if (!clientSocket.writable || clientSocket.destroyed) {
        serverSocket.destroy();
        return;
      }
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length > 0) {
        serverSocket.write(head);
      }
      serverSocket.pipe(clientSocket);
      clientSocket.pipe(serverSocket);

      emitAudit(options.auditSink, {
        url: `https://${target}`,
        method: "CONNECT",
        domain: parsed.host,
        allowed: true,
        durationMs: Date.now() - startTime,
        reason: decision.reason,
      });
    },
  );

  serverSocket.on("error", (err) => {
    writeSocketResponse(clientSocket, "HTTP/1.1 502 Bad Gateway", `Tunnel error: ${err.message}\r\n`);
  });

  clientSocket.on("error", () => {
    serverSocket.destroy();
  });
}

function parseProxyUrl(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    // Reject embedded userinfo (e.g. https://allowed.com@evil.com)
    if (parsed.username || parsed.password) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function sendPinnedRequest(
  parsed: URL,
  resolved: { address: string; family: 4 | 6 },
  normalizedHost: string,
  method: string | undefined,
  headers: Record<string, string>,
  onResponse: (proxyRes: IncomingMessage) => void,
) {
  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  const path = `${parsed.pathname}${parsed.search}`;

  if (parsed.protocol === "https:") {
    const httpsOptions: HttpsRequestOptions = {
      hostname: resolved.address,
      family: resolved.family,
      port,
      path,
      method,
      headers,
      // Preserve TLS SNI for the original hostname when connecting to the pinned IP.
      servername: isIP(normalizedHost) === 0 ? normalizedHost : undefined,
    };
    return httpsRequest(httpsOptions, onResponse);
  }

  return httpRequest(
    {
      hostname: resolved.address,
      family: resolved.family,
      port,
      path,
      method,
      headers,
    },
    onResponse,
  );
}

async function handleProxyEndpoint(
  options: ProxyServerOptions,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const targetUrl = (req.url ?? "").slice("/_proxy/".length);
  const parsed = parseProxyUrl(targetUrl);

  if (!parsed) {
    res.writeHead(400, { "Content-Type": "text/plain" });
    res.end(`Invalid target URL: ${targetUrl}`);
    return;
  }

  const normalizedHost = normalizeHostname(parsed.hostname);
  const startTime = Date.now();
  const decision = checkDomain(options.policy, parsed.hostname);

  if (!decision.allowed || !normalizedHost) {
    res.writeHead(403, { "Content-Type": "text/plain" });
    res.end(`Blocked by egress policy: ${decision.reason}`);
    emitAudit(options.auditSink, {
      url: targetUrl,
      method: req.method ?? "GET",
      domain: normalizedHost ?? parsed.hostname,
      allowed: false,
      durationMs: Date.now() - startTime,
      reason: decision.reason,
    });
    return;
  }

  const resolved = await resolveAndValidateHost(
    options.policy,
    normalizedHost,
    options.lookupHost,
  );
  if (!resolved.ok) {
    res.writeHead(resolved.status, { "Content-Type": "text/plain" });
    res.end(`Blocked by egress policy: ${resolved.reason}`);
    emitAudit(options.auditSink, {
      url: targetUrl,
      method: req.method ?? "GET",
      domain: normalizedHost,
      allowed: false,
      durationMs: Date.now() - startTime,
      reason: resolved.reason,
    });
    return;
  }

  const headers = buildForwardHeaders(req, parsed.host);

  // Late-bound credential injection only on exact domain match when caller didn't supply the header.
  let serviceName: string | undefined;
  const credential = options.credentialInjector.getCredentialHeader(normalizedHost);
  if (credential && !(credential.name in headers)) {
    headers[credential.name] = credential.value;
    serviceName = credential.service;
  }

  // Node's http.request/https.request never auto-follow redirects, ensuring
  // injected credentials cannot leak across a 3xx redirect to another domain.
  const proxyReq = sendPinnedRequest(parsed, resolved, normalizedHost, req.method, headers, (proxyRes) => {
    res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
    proxyRes.pipe(res);

    emitAudit(options.auditSink, {
      url: targetUrl,
      method: req.method ?? "GET",
      domain: normalizedHost,
      allowed: true,
      status: proxyRes.statusCode,
      durationMs: Date.now() - startTime,
      service: serviceName,
      reason: decision.reason,
    });
  });

  proxyReq.on("error", (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { "Content-Type": "text/plain" });
    }
    if (!res.writableEnded) {
      res.end(`Proxy error: ${err.message}`);
    }
  });

  req.pipe(proxyReq);
}

async function handleHttpForward(
  options: ProxyServerOptions,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const targetUrl = req.url ?? "";
  const parsed = parseProxyUrl(targetUrl);

  if (!parsed) {
    res.writeHead(400, { "Content-Type": "text/plain" });
    res.end(`Invalid URL: ${targetUrl}`);
    return;
  }

  const normalizedHost = normalizeHostname(parsed.hostname);
  const startTime = Date.now();
  const decision = checkDomain(options.policy, parsed.hostname);

  if (!decision.allowed || !normalizedHost) {
    res.writeHead(403, { "Content-Type": "text/plain" });
    res.end(`Blocked by egress policy: ${decision.reason}`);
    emitAudit(options.auditSink, {
      url: targetUrl,
      method: req.method ?? "GET",
      domain: normalizedHost ?? parsed.hostname,
      allowed: false,
      durationMs: Date.now() - startTime,
      reason: decision.reason,
    });
    return;
  }

  const resolved = await resolveAndValidateHost(
    options.policy,
    normalizedHost,
    options.lookupHost,
  );
  if (!resolved.ok) {
    res.writeHead(resolved.status, { "Content-Type": "text/plain" });
    res.end(`Blocked by egress policy: ${resolved.reason}`);
    emitAudit(options.auditSink, {
      url: targetUrl,
      method: req.method ?? "GET",
      domain: normalizedHost,
      allowed: false,
      durationMs: Date.now() - startTime,
      reason: resolved.reason,
    });
    return;
  }

  const headers = buildForwardHeaders(req, parsed.host);

  const proxyReq = sendPinnedRequest(parsed, resolved, normalizedHost, req.method, headers, (proxyRes) => {
    res.writeHead(proxyRes.statusCode ?? 502, proxyRes.headers);
    proxyRes.pipe(res);

    emitAudit(options.auditSink, {
      url: targetUrl,
      method: req.method ?? "GET",
      domain: normalizedHost,
      allowed: true,
      status: proxyRes.statusCode,
      durationMs: Date.now() - startTime,
      reason: decision.reason,
    });
  });

  proxyReq.on("error", (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { "Content-Type": "text/plain" });
    }
    if (!res.writableEnded) {
      res.end(`Proxy error: ${err.message}`);
    }
  });

  req.pipe(proxyReq);
}

/**
 * Create the HTTP/HTTPS egress proxy server.
 */
export function createProxyServer(options: ProxyServerOptions): Server {
  const server = createServer((req, res) => {
    const url = req.url ?? "";

    if (url === "/_health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
      return;
    }

    if (url.startsWith("/_proxy/")) {
      void handleProxyEndpoint(options, req, res);
      return;
    }

    if (url.startsWith("http://") || url.startsWith("https://")) {
      void handleHttpForward(options, req, res);
      return;
    }

    res.writeHead(400, { "Content-Type": "text/plain" });
    res.end("Egress proxy: use CONNECT for HTTPS tunneling or /_proxy/ for credential injection");
  });

  server.on("connect", (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
    void handleConnect(options, req, clientSocket, head);
  });

  return server;
}
