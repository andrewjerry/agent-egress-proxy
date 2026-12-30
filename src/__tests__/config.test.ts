import { describe, it, expect, afterEach } from "vitest";
import {
  ProxyConfigSchema,
  createAuditSinkFromConfig,
  loadConfigFromEnv,
  parseProxyConfig,
} from "../config.js";

describe("ProxyConfigSchema", () => {
  afterEach(() => {
    delete process.env.TEST_PROXY_CONFIG;
  });

  it("applies secure defaults", () => {
    const cfg = ProxyConfigSchema.parse({});
    expect(cfg.port).toBe(8443);
    expect(cfg.host).toBe("127.0.0.1");
    expect(cfg.policy.denyAll).toBe(true);
    expect(cfg.policy.allowLocalhost).toBe(false);
    expect(cfg.policy.allowPrivateNetworks).toBe(false);
    expect(cfg.credentials).toEqual([]);
    expect(cfg.audit).toEqual([{ type: "stdout" }]);
  });

  it("parses valid declarative config with env credential and multiple audit sinks", () => {
    const raw = JSON.stringify({
      port: 9000,
      policy: { allowedDomains: ["api.example.com"], denyAll: true },
      credentials: [
        {
          service: "example-api",
          domain: "api.example.com",
          envVar: "EXAMPLE_API_KEY",
          tokenType: "Bearer",
        },
      ],
      audit: [
        { type: "stdout" },
        { type: "webhook", url: "https://audit.example.com/ingest" },
        { type: "otel", endpoint: "https://otel.example.com/v1/logs", serviceName: "egress" },
      ],
    });

    const parsed = parseProxyConfig(raw);
    expect(parsed.port).toBe(9000);
    expect(parsed.audit).toHaveLength(3);
    const sink = createAuditSinkFromConfig(parsed.audit);
    expect(typeof sink.emit).toBe("function");
  });

  it("rejects invalid JSON and invalid port/URL values", () => {
    expect(() => parseProxyConfig("{bad")).toThrow("not valid JSON");
    expect(() => ProxyConfigSchema.parse({ port: 99999 })).toThrow();
    expect(() =>
      ProxyConfigSchema.parse({
        audit: [{ type: "webhook", url: "not-a-url" }],
      }),
    ).toThrow();
  });

  it("loads config from environment variable", () => {
    expect(() => loadConfigFromEnv("TEST_PROXY_CONFIG")).toThrow("TEST_PROXY_CONFIG");
    process.env.TEST_PROXY_CONFIG = JSON.stringify({ port: 0 });
    const cfg = loadConfigFromEnv("TEST_PROXY_CONFIG");
    expect(cfg.port).toBe(0);
    expect(cfg.policy.allowLocalhost).toBe(false);
  });
});
