import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { randomBytes } from "node:crypto";
import {
  buildCredentialAad,
  createCredentialInjector,
  encryptToken,
  type ServiceCredential,
} from "../credentials.js";

describe("createCredentialInjector", () => {
  const testKey = randomBytes(32).toString("hex");
  const envVarName = "TEST_EGRESS_CRED_VALUE";
  let secretA: string;
  let secretB: string;
  let credentials: ServiceCredential[];

  beforeEach(() => {
    secretA = ["tok", "alpha", randomBytes(6).toString("hex")].join("_");
    secretB = ["tok", "beta", randomBytes(6).toString("hex")].join("_");
    process.env[envVarName] = secretB;

    credentials = [
      {
        service: "alpha",
        domain: "api.example.com",
        encryptedToken: encryptToken(
          secretA,
          testKey,
          buildCredentialAad("alpha", "api.example.com"),
        ),
        tokenType: "Bearer",
      },
      {
        service: "beta",
        domain: "hooks.example.org",
        envVar: envVarName,
        tokenType: "Raw",
        headerName: "X-Api-Key",
      },
    ];
  });

  afterEach(() => {
    delete process.env[envVarName];
  });

  it("decrypts AES-256-GCM credentials and resolves env-var credentials", () => {
    const injector = createCredentialInjector(credentials, testKey);
    expect(injector.hasCredentials("api.example.com")).toBe(true);
    expect(injector.getAuthHeader("api.example.com")).toBe(`Bearer ${secretA}`);
    expect(injector.getCredentialHeader("api.example.com")).toEqual({
      name: "authorization",
      value: `Bearer ${secretA}`,
      service: "alpha",
    });

    expect(injector.getCredentialHeader("hooks.example.org")).toEqual({
      name: "x-api-key",
      value: secretB,
      service: "beta",
    });
  });

  it("matches domains case-insensitively and ignores trailing dots", () => {
    const injector = createCredentialInjector(credentials, testKey);
    expect(injector.getAuthHeader("API.EXAMPLE.COM.")).toBe(`Bearer ${secretA}`);
    expect(injector.hasCredentials("api.example.com:443")).toBe(true);
  });

  it("returns null for non-matching or spoofed domains", () => {
    const injector = createCredentialInjector(credentials, testKey);
    expect(injector.getAuthHeader("other.example.com")).toBeNull();
    expect(injector.getAuthHeader("api.example.com.attacker.test")).toBeNull();
    expect(injector.hasCredentials("evil.example.test")).toBe(false);
  });

  it("fails closed when encryption key is missing or invalid", () => {
    const saved = process.env.EGRESS_PROXY_ENCRYPTION_KEY;
    delete process.env.EGRESS_PROXY_ENCRYPTION_KEY;
    try {
      expect(() => createCredentialInjector(credentials)).toThrow("EGRESS_PROXY_ENCRYPTION_KEY");
      expect(() => createCredentialInjector(credentials, "not-hex")).toThrow("64-character hex");
    } finally {
      if (saved !== undefined) process.env.EGRESS_PROXY_ENCRYPTION_KEY = saved;
    }
  });

  it("fails closed when ciphertext is swapped to a different service or domain (AAD mismatch)", () => {
    const alphaCiphertext = encryptToken(
      secretA,
      testKey,
      buildCredentialAad("alpha", "api.example.com"),
    );

    const swappedDomain: ServiceCredential[] = [
      {
        service: "alpha",
        domain: "evil.example.com",
        encryptedToken: alphaCiphertext,
      },
    ];
    expect(() => createCredentialInjector(swappedDomain, testKey)).toThrow();

    const swappedService: ServiceCredential[] = [
      {
        service: "other-service",
        domain: "api.example.com",
        encryptedToken: alphaCiphertext,
      },
    ];
    expect(() => createCredentialInjector(swappedService, testKey)).toThrow();

    const missingAad: ServiceCredential[] = [
      {
        service: "alpha",
        domain: "api.example.com",
        encryptedToken: encryptToken(secretA, testKey),
      },
    ];
    expect(() => createCredentialInjector(missingAad, testKey)).toThrow();
  });

  it("fails closed on truncated or tampered ciphertext", () => {
    const truncated: ServiceCredential[] = [
      {
        service: "bad",
        domain: "api.example.com",
        encryptedToken: Buffer.from("short").toString("base64"),
      },
    ];
    expect(() => createCredentialInjector(truncated, testKey)).toThrow("truncated");

    const valid = encryptToken(
      secretA,
      testKey,
      buildCredentialAad("tampered", "api.example.com"),
    );
    const buf = Buffer.from(valid, "base64");
    buf[buf.length - 1] = buf[buf.length - 1]! ^ 0xff;
    const tampered: ServiceCredential[] = [
      {
        service: "tampered",
        domain: "api.example.com",
        encryptedToken: buf.toString("base64"),
      },
    ];
    expect(() => createCredentialInjector(tampered, testKey)).toThrow();
  });

  it("fails closed when env var reference is missing", () => {
    delete process.env[envVarName];
    expect(() => createCredentialInjector(credentials, testKey)).toThrow(envVarName);
  });

  it("works with empty credential list without encryption key", () => {
    const injector = createCredentialInjector([]);
    expect(injector.hasCredentials("api.example.com")).toBe(false);
    expect(injector.getAuthHeader("api.example.com")).toBeNull();
  });
});
