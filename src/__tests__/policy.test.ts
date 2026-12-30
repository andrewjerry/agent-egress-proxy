import { describe, it, expect } from "vitest";
import { checkDomain, normalizeHostname, type NetworkPolicy } from "../policy.js";

describe("normalizeHostname", () => {
  it("lowercases and strips ports and trailing dots", () => {
    expect(normalizeHostname("API.Example.COM.:443")).toBe("api.example.com");
    expect(normalizeHostname("api.example.com...")).toBe("api.example.com");
    expect(normalizeHostname("[::1]:8443")).toBe("::1");
    expect(normalizeHostname("[fd00:ec2::254]:80")).toBe("fd00:ec2::254");
    expect(normalizeHostname("fd00:ec2::254")).toBe("fd00:ec2::254");
  });

  it("rejects embedded @, whitespace, control characters, and empty values", () => {
    expect(normalizeHostname("")).toBeNull();
    expect(normalizeHostname(".")).toBeNull();
    expect(normalizeHostname("api.example.com@evil.example.test")).toBeNull();
    expect(normalizeHostname("api.example.com ")).toBeNull();
    expect(normalizeHostname("api.example.com\r\nHost: evil")).toBeNull();
    expect(normalizeHostname("api.example.com\x00.evil")).toBeNull();
    expect(normalizeHostname("api.example.com/path")).toBeNull();
  });
});

describe("checkDomain", () => {
  const strictPolicy: NetworkPolicy = {
    allowedDomains: ["api.example.com", "*.example.org"],
    denyAll: true,
  };

  const permissivePolicy: NetworkPolicy = {
    allowedDomains: ["*"],
    denyAll: false,
  };

  describe("default SSRF & loopback blocking", () => {
    const blockedByDefault = [
      "localhost",
      "localhost:8080",
      "sub.localhost",
      "127.0.0.1",
      "127.0.0.1:8443",
      "127.12.34.56",
      "::1",
      "[::1]:443",
      "::ffff:127.0.0.1",
      "0.0.0.0",
      "::",
      "169.254.169.254",
      "169.254.169.254:80",
      "169.254.170.2",
      "169.254.0.1",
      "::ffff:169.254.169.254",
      "fd00:ec2::254",
      "[fd00:ec2::254]:80",
      "metadata.google.internal",
      "metadata.google.internal.",
      "metadata.goog",
      "fe80::1",
    ];

    it.each(blockedByDefault)("blocks %s under strict policy by default", (target) => {
      expect(checkDomain(strictPolicy, target).allowed).toBe(false);
    });

    it.each(blockedByDefault)("blocks %s even when denyAll is false", (target) => {
      expect(checkDomain(permissivePolicy, target).allowed).toBe(false);
    });

    it("blocks IMDS even if explicitly listed in allowedDomains", () => {
      const badPolicy: NetworkPolicy = {
        allowedDomains: ["169.254.169.254", "metadata.google.internal", "127.0.0.1"],
        denyAll: true,
      };
      expect(checkDomain(badPolicy, "169.254.169.254").allowed).toBe(false);
      expect(checkDomain(badPolicy, "metadata.google.internal").allowed).toBe(false);
      expect(checkDomain(badPolicy, "127.0.0.1").allowed).toBe(false);
    });
  });

  describe("opt-in allowLocalhost and allowPrivateNetworks", () => {
    it("allows loopback when allowLocalhost is true, while still blocking IMDS", () => {
      const localPolicy: NetworkPolicy = {
        allowedDomains: [],
        denyAll: true,
        allowLocalhost: true,
      };
      expect(checkDomain(localPolicy, "localhost").allowed).toBe(true);
      expect(checkDomain(localPolicy, "127.0.0.1:8080").allowed).toBe(true);
      expect(checkDomain(localPolicy, "::1").allowed).toBe(true);
      expect(checkDomain(localPolicy, "169.254.169.254").allowed).toBe(false);
      expect(checkDomain(localPolicy, "metadata.google.internal").allowed).toBe(false);
      expect(checkDomain(localPolicy, "0.0.0.0").allowed).toBe(false);
    });

    it("allows private/IMDS targets only when allowPrivateNetworks is true", () => {
      const devPolicy: NetworkPolicy = {
        allowedDomains: ["169.254.169.254"],
        denyAll: true,
        allowPrivateNetworks: true,
      };
      expect(checkDomain(devPolicy, "127.0.0.1").allowed).toBe(true);
      expect(checkDomain(devPolicy, "169.254.169.254").allowed).toBe(true);
    });
  });

  describe("exact and wildcard matching", () => {
    it("allows exact domain match case-insensitively", () => {
      expect(checkDomain(strictPolicy, "api.example.com").allowed).toBe(true);
      expect(checkDomain(strictPolicy, "API.EXAMPLE.COM").allowed).toBe(true);
      expect(checkDomain(strictPolicy, "api.example.com:443").allowed).toBe(true);
    });

    it("normalizes trailing dot on FQDN", () => {
      expect(checkDomain(strictPolicy, "api.example.com.").allowed).toBe(true);
      expect(checkDomain(strictPolicy, "api.example.com.:443").allowed).toBe(true);
      expect(checkDomain(strictPolicy, "sub.example.org.").allowed).toBe(true);
    });

    it("matches wildcard subdomains but not bare domain", () => {
      expect(checkDomain(strictPolicy, "sub.example.org").allowed).toBe(true);
      expect(checkDomain(strictPolicy, "a.b.example.org:8443").allowed).toBe(true);
      expect(checkDomain(strictPolicy, "example.org").allowed).toBe(false);
    });

    it("defends against subdomain spoofing", () => {
      expect(checkDomain(strictPolicy, "evil-example.org").allowed).toBe(false);
      expect(checkDomain(strictPolicy, "example.org.attacker.test").allowed).toBe(false);
      expect(checkDomain(strictPolicy, "api.example.com.attacker.test").allowed).toBe(false);
      expect(checkDomain(strictPolicy, "fakeapi.example.com").allowed).toBe(false);
    });

    it("rejects malformed hostnames with embedded @ or control chars", () => {
      expect(checkDomain(permissivePolicy, "api.example.com@evil.test").allowed).toBe(false);
      expect(checkDomain(permissivePolicy, "api.example.com\n").allowed).toBe(false);
    });

    it("allows unlisted public domains when denyAll is false", () => {
      expect(checkDomain(permissivePolicy, "public.example.net").allowed).toBe(true);
    });
  });
});
