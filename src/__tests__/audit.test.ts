import { describe, it, expect, afterEach } from "vitest";
import { createServer, type Server } from "node:http";
import {
  createJsonStdoutSink,
  createMultiSink,
  createOtelSink,
  createWebhookSink,
  type AuditSink,
  type ProxyAuditEvent,
} from "../audit.js";

const sampleEvent: ProxyAuditEvent = {
  url: "https://api.example.com/v1/items",
  method: "GET",
  domain: "api.example.com",
  allowed: true,
  status: 200,
  durationMs: 12,
  service: "example-api",
  reason: "domain matches allowed pattern: api.example.com",
};

describe("audit sinks", () => {
  const servers: Server[] = [];

  afterEach(async () => {
    await Promise.all(
      servers.splice(0).map(
        (s) =>
          new Promise<void>((resolve) => {
            s.close(() => resolve());
          }),
      ),
    );
  });

  function startCollector(
    handler: (body: string, headers: Record<string, string | string[] | undefined>) => number,
  ): Promise<string> {
    return new Promise((resolve) => {
      const server = createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const status = handler(Buffer.concat(chunks).toString("utf8"), req.headers);
          res.writeHead(status);
          res.end();
        });
      });
      servers.push(server);
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        if (addr && typeof addr === "object") {
          resolve(`http://127.0.0.1:${addr.port}`);
        }
      });
    });
  }

  it("createJsonStdoutSink writes single-line JSON with timestamp", async () => {
    const lines: string[] = [];
    const sink = createJsonStdoutSink({
      stream: {
        write(chunk: string | Uint8Array): boolean {
          lines.push(chunk.toString());
          return true;
        },
      },
    });

    await sink.emit(sampleEvent);
    expect(lines).toHaveLength(1);
    const parsed = JSON.parse(lines[0]!) as ProxyAuditEvent & { timestamp: string };
    expect(parsed.domain).toBe("api.example.com");
    expect(parsed.allowed).toBe(true);
    expect(parsed.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it("createWebhookSink posts JSON payload and custom headers", async () => {
    let receivedBody = "";
    let receivedHeader: string | string[] | undefined;
    const url = await startCollector((body, headers) => {
      receivedBody = body;
      receivedHeader = headers["x-audit-source"];
      return 202;
    });

    const sink = createWebhookSink({
      url: `${url}/events`,
      headers: { "X-Audit-Source": "egress-test" },
      timeoutMs: 2000,
    });
    await sink.emit(sampleEvent);

    expect(receivedHeader).toBe("egress-test");
    const parsed = JSON.parse(receivedBody) as ProxyAuditEvent;
    expect(parsed.url).toBe(sampleEvent.url);
    expect(parsed.service).toBe("example-api");
  });

  it("createOtelSink sends OTLP/HTTP JSON log record", async () => {
    let received: Record<string, unknown> = {};
    const url = await startCollector((body) => {
      received = JSON.parse(body) as Record<string, unknown>;
      return 200;
    });

    const sink = createOtelSink({
      endpoint: `${url}/v1/logs`,
      serviceName: "test-proxy",
      timeoutMs: 2000,
    });
    await sink.emit({ ...sampleEvent, allowed: false, status: undefined });

    const resourceLogs = received["resourceLogs"] as Array<Record<string, unknown>>;
    expect(resourceLogs).toHaveLength(1);
    const scopeLogs = resourceLogs[0]!["scopeLogs"] as Array<Record<string, unknown>>;
    const logRecords = scopeLogs[0]!["logRecords"] as Array<Record<string, unknown>>;
    expect(logRecords[0]!["severityText"]).toBe("WARN");
  });

  it("never throws when webhook or otel sinks fail", async () => {
    const webhook = createWebhookSink({ url: "http://127.0.0.1:1/unreachable", timeoutMs: 250 });
    const otel = createOtelSink({ endpoint: "http://127.0.0.1:1/v1/logs", timeoutMs: 250 });
    await expect(webhook.emit(sampleEvent)).resolves.toBeUndefined();
    await expect(otel.emit(sampleEvent)).resolves.toBeUndefined();
  });

  it("createMultiSink isolates failing sinks from healthy sinks", async () => {
    const delivered: ProxyAuditEvent[] = [];
    const failing: AuditSink = {
      async emit() {
        throw new Error("boom");
      },
    };
    const healthy: AuditSink = {
      async emit(event) {
        delivered.push(event);
      },
    };

    const multi = createMultiSink([failing, healthy]);
    await expect(multi.emit(sampleEvent)).resolves.toBeUndefined();
    expect(delivered).toHaveLength(1);
  });
});
