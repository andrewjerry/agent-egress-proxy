import { describe, it, expect, beforeAll, afterAll, beforeEach } from "vitest";
import { createServer, type Server, type IncomingMessage, type ServerResponse } from "node:http";
import { connect as netConnect } from "node:net";
import { randomBytes } from "node:crypto";
import { createProxyServer } from "../server.js";
import { buildCredentialAad, createCredentialInjector, encryptToken } from "../credentials.js";
import type { NetworkPolicy } from "../policy.js";
import type { AuditSink, ProxyAuditEvent } from "../audit.js";

function createMockUpstream(): Promise<{ server: Server; port: number }> {
  return new Promise((resolve) => {
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      if (req.url === "/redirect") {
        res.writeHead(302, { Location: "http://other.example.test/steal" });
        res.end();
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            method: req.method,
            url: req.url,
            headers: req.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      });
    });

    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (addr && typeof addr === "object") {
        resolve({ server, port: addr.port });
      }
    });
  });
}

function sendRawConnect(port: number, target: string): Promise<string> {
  return new Promise((resolve) => {
    const socket = netConnect(port, "127.0.0.1", () => {
      socket.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`);
    });
    let data = "";
    socket.on("data", (chunk) => {
      data += chunk.toString();
      if (data.includes("\r\n\r\n")) {
        socket.destroy();
        resolve(data);
      }
    });
    socket.on("error", () => resolve(data));
    setTimeout(() => {
      socket.destroy();
      resolve(data);
    }, 2000);
  });
}

describe("createProxyServer", () => {
  const testKey = randomBytes(32).toString("hex");
  const injectedSecret = ["srv", "tok", randomBytes(8).toString("hex")].join("_");
  let auditEvents: ProxyAuditEvent[] = [];
  let shouldThrowAudit = false;

  const auditSink: AuditSink = {
    async emit(event: ProxyAuditEvent) {
      if (shouldThrowAudit) {
        throw new Error("sink down");
      }
      auditEvents.push(event);
    },
  };

  let proxyServer: Server;
  let proxyPort: number;
  let upstreamServer: Server;
  let upstreamPort: number;

  let strictProxyServer: Server;
  let strictProxyPort: number;

  beforeAll(async () => {
    const upstream = await createMockUpstream();
    upstreamServer = upstream.server;
    upstreamPort = upstream.port;

    // Proxy with allowLocalhost enabled solely to reach the loopback mock upstream.
    const localPolicy: NetworkPolicy = {
      allowedDomains: ["api.example.com"],
      denyAll: true,
      allowLocalhost: true,
    };

    const injector = createCredentialInjector(
      [
        {
          service: "mock-loopback",
          domain: "127.0.0.1",
          encryptedToken: encryptToken(
            injectedSecret,
            testKey,
            buildCredentialAad("mock-loopback", "127.0.0.1"),
          ),
          tokenType: "Bearer",
        },
        {
          service: "example-api",
          domain: "api.example.com",
          encryptedToken: encryptToken(
            "unused-in-loopback-test",
            testKey,
            buildCredentialAad("example-api", "api.example.com"),
          ),
          tokenType: "Bearer",
        },
      ],
      testKey,
    );

    proxyServer = createProxyServer({
      policy: localPolicy,
      credentialInjector: injector,
      auditSink,
    });

    await new Promise<void>((resolve) => {
      proxyServer.listen(0, "127.0.0.1", () => {
        const addr = proxyServer.address();
        if (addr && typeof addr === "object") proxyPort = addr.port;
        resolve();
      });
    });

    // Strict default proxy (allowLocalhost: false) for SSRF and loopback blocking tests.
    strictProxyServer = createProxyServer({
      policy: { allowedDomains: ["api.example.com"], denyAll: true },
      credentialInjector: injector,
      auditSink,
    });

    await new Promise<void>((resolve) => {
      strictProxyServer.listen(0, "127.0.0.1", () => {
        const addr = strictProxyServer.address();
        if (addr && typeof addr === "object") strictProxyPort = addr.port;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await Promise.all([
      new Promise<void>((r) => proxyServer.close(() => r())),
      new Promise<void>((r) => strictProxyServer.close(() => r())),
      new Promise<void>((r) => upstreamServer.close(() => r())),
    ]);
  });

  beforeEach(() => {
    auditEvents = [];
    shouldThrowAudit = false;
  });

  it("responds ok on /_health", async () => {
    const res = await fetch(`http://127.0.0.1:${proxyPort}/_health`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: "ok" });
  });

  it("forwards /_proxy/ requests and injects domain-scoped credentials", async () => {
    const targetUrl = `http://127.0.0.1:${upstreamPort}/v1/data`;
    const res = await fetch(`http://127.0.0.1:${proxyPort}/_proxy/${targetUrl}`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      url: string;
      headers: Record<string, string>;
    };
    expect(body.url).toBe("/v1/data");
    expect(body.headers["authorization"]).toBe(`Bearer ${injectedSecret}`);
  });

  it("does not leak credentials to non-matching loopback hostname alias", async () => {
    // 'localhost' is allowed by allowLocalhost, but credentials are scoped strictly to '127.0.0.1'.
    const targetUrl = `http://localhost:${upstreamPort}/no-cred`;
    const res = await fetch(`http://127.0.0.1:${proxyPort}/_proxy/${targetUrl}`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { headers: Record<string, string> };
    expect(body.headers["authorization"]).toBeUndefined();
  });

  it("does not follow redirects automatically so injected credentials cannot leak cross-domain", async () => {
    const targetUrl = `http://127.0.0.1:${upstreamPort}/redirect`;
    const res = await fetch(`http://127.0.0.1:${proxyPort}/_proxy/${targetUrl}`, {
      redirect: "manual",
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("http://other.example.test/steal");
  });

  it("preserves caller-supplied Authorization header", async () => {
    const callerHeader = ["Bearer", ["caller", randomBytes(4).toString("hex")].join("_")].join(" ");
    const targetUrl = `http://127.0.0.1:${upstreamPort}/with-auth`;
    const res = await fetch(`http://127.0.0.1:${proxyPort}/_proxy/${targetUrl}`, {
      headers: { Authorization: callerHeader },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { headers: Record<string, string> };
    expect(body.headers["authorization"]).toBe(callerHeader);
  });

  it("blocks disallowed domains and IMDS targets with HTTP 403", async () => {
    for (const target of [
      "http://evil.example.test/exfil",
      "http://169.254.169.254/latest/meta-data/",
      "http://metadata.google.internal/computeMetadata/v1/",
    ]) {
      const res = await fetch(`http://127.0.0.1:${proxyPort}/_proxy/${target}`);
      expect(res.status).toBe(403);
    }
  });

  it("rejects malformed URLs, non-http schemes, and embedded userinfo", async () => {
    const badTargets = [
      "not-a-url",
      "file:///etc/passwd",
      "http://api.example.com@evil.example.test/path",
    ];
    for (const target of badTargets) {
      const res = await fetch(`http://127.0.0.1:${proxyPort}/_proxy/${target}`);
      expect(res.status).toBe(400);
    }
  });

  it("emits audit events for allowed and blocked requests and survives sink errors", async () => {
    await fetch(`http://127.0.0.1:${proxyPort}/_proxy/http://127.0.0.1:${upstreamPort}/audit-ok`);
    await fetch(`http://127.0.0.1:${proxyPort}/_proxy/http://blocked.example.test/no`);
    await new Promise((r) => setTimeout(r, 30));

    expect(auditEvents.some((e) => e.allowed && e.url.includes("audit-ok"))).toBe(true);
    expect(auditEvents.some((e) => !e.allowed && e.domain === "blocked.example.test")).toBe(true);

    shouldThrowAudit = true;
    const res = await fetch(
      `http://127.0.0.1:${proxyPort}/_proxy/http://127.0.0.1:${upstreamPort}/still-works`,
    );
    expect(res.status).toBe(200);
  });

  describe("CONNECT tunneling", () => {
    it("allows CONNECT to permitted host:port", async () => {
      const resp = await sendRawConnect(proxyPort, `127.0.0.1:${upstreamPort}`);
      expect(resp).toContain("200 Connection Established");
    });

    it("blocks CONNECT to disallowed hosts, IMDS, and loopback when allowLocalhost is false", async () => {
      expect(await sendRawConnect(strictProxyPort, "evil.example.test:443")).toContain("403 Forbidden");
      expect(await sendRawConnect(strictProxyPort, "169.254.169.254:80")).toContain("403 Forbidden");
      expect(await sendRawConnect(strictProxyPort, "[::1]:443")).toContain("403 Forbidden");
      expect(await sendRawConnect(strictProxyPort, `127.0.0.1:${upstreamPort}`)).toContain(
        "403 Forbidden",
      );
      expect(await sendRawConnect(strictProxyPort, "api.example.com.attacker.test:443")).toContain(
        "403 Forbidden",
      );
    });

    it("rejects CONNECT with invalid port or malformed target", async () => {
      expect(await sendRawConnect(strictProxyPort, "api.example.com:99999")).toContain(
        "400 Bad Request",
      );
      expect(await sendRawConnect(strictProxyPort, "api.example.com@evil.test:443")).toContain(
        "400 Bad Request",
      );
    });

    it("blocks non-canonical IPv4 literals and DNS rebinding to private/IMDS IPs", async () => {
      for (const target of [
        "http://2852039166/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://127.1/",
      ]) {
        const res = await fetch(`http://127.0.0.1:${strictProxyPort}/_proxy/${target}`);
        expect(res.status).toBe(403);
      }

      const rebindingProxy = createProxyServer({
        policy: { allowedDomains: ["api.example.com"], denyAll: true },
        credentialInjector: createCredentialInjector([]),
        auditSink,
        lookupHost: async () => [
          { address: "93.184.216.34", family: 4 },
          { address: "169.254.169.254", family: 4 },
        ],
      });

      let rebindingPort = 0;
      await new Promise<void>((resolve) => {
        rebindingProxy.listen(0, "127.0.0.1", () => {
          const addr = rebindingProxy.address();
          if (addr && typeof addr === "object") rebindingPort = addr.port;
          resolve();
        });
      });

      try {
        const res = await fetch(`http://127.0.0.1:${rebindingPort}/_proxy/http://api.example.com/data`);
        expect(res.status).toBe(403);
        expect(await res.text()).toContain("blocked address");

        const connectResp = await sendRawConnect(rebindingPort, "api.example.com:443");
        expect(connectResp).toContain("403 Forbidden");
      } finally {
        await new Promise<void>((resolve) => rebindingProxy.close(() => resolve()));
      }
    });
  });
});
