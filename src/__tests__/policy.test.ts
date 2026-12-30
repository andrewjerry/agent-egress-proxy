import { describe, it, expect } from "vitest";
import { checkDomain, checkResolvedIp, normalizeHostname, type NetworkPolicy } from "../policy.js";

describe("normalizeHostname", () => {
  it("lowercases and strips ports and trailing dots", () => {
    expect(normalizeHostname("API.Example.COM.:443")).toBe("api.example.com");
    expect(normalizeHostname("api.example.com...")).toBe("api.example.com");
    expect(normalizeHostname("[::1]:8443")).toBe("::1");
    expect(normalizeHostname("[fd00:ec2::254]:80")).toBe("fd00:ec2::254");
    expect(normalizeHostname("fd00:ec2::254")).toBe("fd00:ec2::254");
  });

  it("canonicalizes non-canonical IPv4 literals", () => {
    expect(normalizeHostname("2852039166")).toBe("169.254.169.254");
    expect(normalizeHostname("0xa9fea9fe")).toBe("169.254.169.254");
    expect(normalizeHostname("0251.0376.0251.0376")).toBe("169.254.169.254");
    expect(normalizeHostname("127.1")).toBe("127.0.0.1");
    expect(normalizeHostname("0177.0.0.1")).toBe("127.0.0.1");
    expect(normalizeHostname("0x7f000001")).toBe("127.0.0.1");
    expect(normalizeHostname("10.1")).toBe("10.0.0.1");
    expect(normalizeHostname("2852039166:80")).toBe("169.254.169.254");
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

  describe("default SSRF, private-network, and loopback blocking", () => {
    const blockedByDefault = [
      "localhost",
      "localhost:8080",
      "sub.localhost",
      "127.0.0.1",
      "127.0.0.1:8443",
      "127.12.34.56",
      "127.1",
      "0177.0.0.1",
      "0x7f000001",
      "2130706433",
      "::1",
      "[::1]:443",
      "::ffff:127.0.0.1",
      "0.0.0.0",
      "::",
      "10.0.0.1",
      "10.1",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.1",
      "100.64.0.1",
      "100.127.255.254",
      "169.254.169.254",
      "169.254.169.254:80",
      "2852039166",
      "0xa9fea9fe",
      "0251.0376.0251.0376",
      "169.254.170.2",
      "169.254.0.1",
      "::ffff:169.254.169.254",
      "::ffff:10.0.0.1",
      "::ffff:192.168.0.1",
      "fd00:ec2::254",
      "[fd00:ec2::254]:80",
      "fc00::1",
      "fd12:3456::1",
      "64:ff9b::127.0.0.1",
      "64:ff9b:1::1",
      "2002:7f00:1::1",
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

    it("blocks IMDS and private ranges even if explicitly listed in allowedDomains", () => {
      const badPolicy: NetworkPolicy = {
        allowedDomains: ["169.254.169.254", "metadata.google.internal", "127.0.0.1", "10.0.0.1"],
        denyAll: true,
      };
      expect(checkDomain(badPolicy, "169.254.169.254").allowed).toBe(false);
      expect(checkDomain(badPolicy, "metadata.google.internal").allowed).toBe(false);
      expect(checkDomain(badPolicy, "127.0.0.1").allowed).toBe(false);
      expect(checkDomain(badPolicy, "10.0.0.1").allowed).toBe(false);
    });
  });

  describe("checkResolvedIp", () => {
    it("blocks private, IMDS, special, and loopback IPs by default", () => {
      expect(checkResolvedIp(strictPolicy, "10.0.0.1").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "172.20.1.5").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "192.168.10.2").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "100.64.10.1").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "169.254.169.254").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "127.0.0.1").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "fc00::1").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "64:ff9b::169.254.169.254").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "64:ff9b:1::1").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "2002:a9fe:a9fe::1").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "::ffff:127.0.0.1").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "::").allowed).toBe(false);
      expect(checkResolvedIp(strictPolicy, "0.0.0.0").allowed).toBe(false);
    });

    it("allows public IPs and honors allowLocalhost / allowPrivateNetworks", () => {
      expect(checkResolvedIp(strictPolicy, "93.184.216.34").allowed).toBe(true);
      expect(checkResolvedIp({ ...strictPolicy, allowLocalhost: true }, "127.0.0.1").allowed).toBe(true);
      expect(checkResolvedIp({ ...strictPolicy, allowLocalhost: true }, "10.0.0.1").allowed).toBe(false);
      expect(checkResolvedIp({ ...strictPolicy, allowPrivateNetworks: true }, "10.0.0.1").allowed).toBe(true);
    });
  });

  describe("opt-in allowLocalhost and allowPrivateNetworks", () => {
    it("allows loopback when allowLocalhost is true, while still blocking IMDS and RFC 1918", () => {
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
      expect(checkDomain(localPolicy, "10.0.0.1").allowed).toBe(false);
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
