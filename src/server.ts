import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as netConnect, type Socket } from "node:net";
import { checkDomain, normalizeHostname, type NetworkPolicy } from "./policy.js";
import type { CredentialInjector } from "./credentials.js";
import type { AuditSink } from "./audit.js";

export interface ProxyServerOptions {
  policy: NetworkPolicy;
  credentialInjector: CredentialInjector;
  auditSink: AuditSink;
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

function handleConnect(
  options: ProxyServerOptions,
  req: IncomingMessage,
  clientSocket: Socket,
  head: Buffer,
): void {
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

  const serverSocket = netConnect(parsed.port, parsed.host, () => {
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
  });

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

function handleProxyEndpoint(
  options: ProxyServerOptions,
  req: IncomingMessage,
  res: ServerResponse,
): void {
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
  const requestFn = parsed.protocol === "https:" ? httpsRequest : httpRequest;
  const proxyReq = requestFn(
    targetUrl,
    {
      method: req.method,
      headers,
    },
    (proxyRes) => {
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
    },
  );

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

function handleHttpForward(
  options: ProxyServerOptions,
  req: IncomingMessage,
  res: ServerResponse,
): void {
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

  const headers = buildForwardHeaders(req, parsed.host);
  const requestFn = parsed.protocol === "https:" ? httpsRequest : httpRequest;

  const proxyReq = requestFn(
    targetUrl,
    {
      method: req.method,
      headers,
    },
    (proxyRes) => {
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
    },
  );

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
      handleProxyEndpoint(options, req, res);
      return;
    }

    if (url.startsWith("http://") || url.startsWith("https://")) {
      handleHttpForward(options, req, res);
      return;
    }

    res.writeHead(400, { "Content-Type": "text/plain" });
    res.end("Egress proxy: use CONNECT for HTTPS tunneling or /_proxy/ for credential injection");
  });

  server.on("connect", (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
    handleConnect(options, req, clientSocket, head);
  });

  return server;
}
