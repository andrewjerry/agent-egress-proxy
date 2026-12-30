import { isIP } from "node:net";

export interface NetworkPolicy {
  allowedDomains: string[];
  denyAll: boolean;
  /** Allow loopback targets (localhost, 127.0.0.0/8, ::1). Defaults to false. */
  allowLocalhost?: boolean;
  /** Allow RFC 1918, CGNAT, ULA, NAT64, 6to4, cloud metadata, link-local, unspecified, and loopback targets (tests/dev only). Defaults to false. */
  allowPrivateNetworks?: boolean;
}

export type PolicyDecision = { allowed: true; reason: string } | { allowed: false; reason: string };

const METADATA_HOSTNAMES = new Set(["metadata.google.internal", "metadata.goog"]);
const METADATA_IPS = new Set(["169.254.169.254", "169.254.170.2", "fd00:ec2::254"]);
// Disallow whitespace, ASCII control chars, and '@' (userinfo confusion).
// eslint-disable-next-line no-control-regex
const INVALID_HOST_CHARS = /[\s\x00-\x1f\x7f@]/;

function stripPortAndBrackets(raw: string): string {
  const trimmed = raw;

  if (trimmed.startsWith("[")) {
    const closeBracket = trimmed.indexOf("]");
    if (closeBracket === -1) return "";
    const afterBracket = trimmed.slice(closeBracket + 1);
    if (afterBracket.length > 0 && !/^:\d+$/.test(afterBracket)) {
      return "";
    }
    return trimmed.slice(1, closeBracket);
  }

  // Unbracketed IPv6 literal (contains multiple colons)
  const firstColon = trimmed.indexOf(":");
  const lastColon = trimmed.lastIndexOf(":");
  if (firstColon !== -1 && firstColon !== lastColon) {
    return trimmed;
  }

  if (lastColon !== -1) {
    const afterColon = trimmed.slice(lastColon + 1);
    if (/^\d+$/.test(afterColon)) {
      return trimmed.slice(0, lastColon);
    }
    // Single colon followed by non-digits is invalid for a hostname
    return "";
  }

  return trimmed;
}

/**
 * Parse a POSIX inet_aton-style IPv4 literal (decimal, hex 0x..., octal 0...,
 * or 1-4 part shorthand like 127.1 or 2852039166) into canonical dotted-quad form.
 * Returns null if the input is not a valid IPv4 numeric literal.
 */
function parseCanonicalIpv4(input: string): string | null {
  const parts = input.split(".");
  if (parts.length < 1 || parts.length > 4) return null;

  const values: number[] = [];
  for (const part of parts) {
    if (!part) return null;
    let num: number;
    if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
      num = Number.parseInt(part, 16);
    } else if (/^0[0-7]+$/.test(part)) {
      num = Number.parseInt(part, 8);
    } else if (/^(?:0|[1-9]\d*)$/.test(part)) {
      num = Number.parseInt(part, 10);
    } else {
      return null;
    }
    if (!Number.isSafeInteger(num) || num < 0) return null;
    values.push(num);
  }

  let ip: number;
  if (values.length === 1) {
    if (values[0]! > 0xffffffff) return null;
    ip = values[0]!;
  } else if (values.length === 2) {
    if (values[0]! > 0xff || values[1]! > 0xffffff) return null;
    ip = (values[0]! << 24) | values[1]!;
  } else if (values.length === 3) {
    if (values[0]! > 0xff || values[1]! > 0xff || values[2]! > 0xffff) return null;
    ip = (values[0]! << 24) | (values[1]! << 16) | values[2]!;
  } else {
    if (values.some((v) => v > 0xff)) return null;
    ip = (values[0]! << 24) | (values[1]! << 16) | (values[2]! << 8) | values[3]!;
  }

  const unsigned = ip >>> 0;
  return [
    (unsigned >>> 24) & 0xff,
    (unsigned >>> 16) & 0xff,
    (unsigned >>> 8) & 0xff,
    unsigned & 0xff,
  ].join(".");
}

/**
 * Normalize a hostname or CONNECT target into a lowercase host without port, brackets, or trailing dots.
 * Non-canonical IPv4 literals (decimal, hex, octal, shorthand) are canonicalized to dotted-quad form.
 * Returns null if the input contains unsafe characters or is structurally invalid.
 */
export function normalizeHostname(raw: string): string | null {
  if (!raw || INVALID_HOST_CHARS.test(raw)) {
    return null;
  }

  const stripped = stripPortAndBrackets(raw);
  if (!stripped) {
    return null;
  }

  // Strip trailing dots so FQDNs like "api.example.com." normalize to "api.example.com"
  const withoutTrailingDots = stripped.replace(/\.+$/, "").toLowerCase();
  if (!withoutTrailingDots) {
    return null;
  }

  // Reject characters that should never appear in a hostname or IP literal
  if (withoutTrailingDots.includes("/") || withoutTrailingDots.includes("\\")) {
    return null;
  }

  const canonicalIpv4 = parseCanonicalIpv4(withoutTrailingDots);
  if (canonicalIpv4) {
    return canonicalIpv4;
  }

  return withoutTrailingDots;
}

function parseIpv4Octets(address: string): [number, number, number, number] | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    octets.push(num);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function expandIpv6(address: string): number[] | null {
  const zoneIdx = address.indexOf("%");
  const clean = zoneIdx === -1 ? address : address.slice(0, zoneIdx);

  // Convert trailing dotted IPv4 (e.g. ::ffff:127.0.0.1) to two 16-bit hextets
  let normalized = clean;
  const lastColon = clean.lastIndexOf(":");
  if (lastColon !== -1 && clean.includes(".")) {
    const ipv4Part = clean.slice(lastColon + 1);
    const octets = parseIpv4Octets(ipv4Part);
    if (!octets) return null;
    const high = ((octets[0]! << 8) | octets[1]!).toString(16);
    const low = ((octets[2]! << 8) | octets[3]!).toString(16);
    normalized = `${clean.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const parts = side.split(":");
    const nums: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      nums.push(parseInt(part, 16));
    }
    return nums;
  };

  const left = parseSide(halves[0]!);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(halves[1]!);
  if (!right) return null;

  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;

  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * If an IPv6 address is IPv4-mapped (::ffff:0:0/96), return the embedded dotted-quad IPv4 string.
 */
function extractMappedIpv4(ipv6: string): string | null {
  const groups = expandIpv6(ipv6);
  if (!groups) return null;
  const isMapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;
  if (!isMapped) return null;
  const a = (groups[6]! >> 8) & 0xff;
  const b = groups[6]! & 0xff;
  const c = (groups[7]! >> 8) & 0xff;
  const d = groups[7]! & 0xff;
  return `${a}.${b}.${c}.${d}`;
}

function isMetadataTarget(host: string): boolean {
  if (METADATA_HOSTNAMES.has(host) || METADATA_IPS.has(host)) {
    return true;
  }
  if (isIP(host) === 6) {
    const groups = expandIpv6(host);
    // AWS IPv6 IMDS: fd00:ec2::254
    if (
      groups &&
      groups[0] === 0xfd00 &&
      groups[1] === 0x0ec2 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0 &&
      groups[6] === 0 &&
      groups[7] === 0x0254
    ) {
      return true;
    }
    const mapped = extractMappedIpv4(host);
    if (mapped && METADATA_IPS.has(mapped)) {
      return true;
    }
  }
  return false;
}

function isUnspecifiedOrLinkLocal(host: string): boolean {
  const ipVersion = isIP(host);
  if (ipVersion === 4) {
    const octets = parseIpv4Octets(host);
    if (!octets) return false;
    if (octets[0] === 0) return true; // 0.0.0.0/8 ("this host on this network")
    if (octets[0] === 169 && octets[1] === 254) return true; // 169.254.0.0/16 link-local
    return false;
  }
  if (ipVersion === 6) {
    const groups = expandIpv6(host);
    if (!groups) return false;
    if (groups.every((g) => g === 0)) return true; // ::
    if ((groups[0]! & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    const mapped = extractMappedIpv4(host);
    if (mapped) return isUnspecifiedOrLinkLocal(mapped);
  }
  return false;
}

function isPrivateOrSpecialIp(host: string): boolean {
  const ipVersion = isIP(host);
  if (ipVersion === 4) {
    const octets = parseIpv4Octets(host);
    if (!octets) return false;
    const [a, b] = octets;
    if (a === 10) return true; // 10.0.0.0/8 RFC 1918
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    return false;
  }
  if (ipVersion === 6) {
    const groups = expandIpv6(host);
    if (!groups) return false;
    // IPv6 ULA: fc00::/7
    if ((groups[0]! & 0xfe00) === 0xfc00) return true;
    // NAT64 well-known prefix: 64:ff9b::/96
    if (
      groups[0] === 0x0064 &&
      groups[1] === 0xff9b &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0
    ) {
      return true;
    }
    // NAT64 local-use prefix: 64:ff9b:1::/48
    if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001) {
      return true;
    }
    // 6to4: 2002::/16
    if (groups[0] === 0x2002) return true;
    const mapped = extractMappedIpv4(host);
    if (mapped) return isPrivateOrSpecialIp(mapped);
  }
  return false;
}

function isLoopbackTarget(host: string): boolean {
  if (host === "localhost" || host.endsWith(".localhost")) {
    return true;
  }
  const ipVersion = isIP(host);
  if (ipVersion === 4) {
    const octets = parseIpv4Octets(host);
    return octets !== null && octets[0] === 127;
  }
  if (ipVersion === 6) {
    const groups = expandIpv6(host);
    if (!groups) return false;
    if (
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0 &&
      groups[6] === 0 &&
      groups[7] === 1
    ) {
      return true;
    }
    const mapped = extractMappedIpv4(host);
    if (mapped) return isLoopbackTarget(mapped);
  }
  return false;
}

/**
 * Match a normalized domain against a pattern.
 * Supports exact match and left-hand wildcard prefix ("*.example.com").
 */
function matchesDomain(pattern: string, domain: string): boolean {
  const normalizedPattern = normalizeHostname(pattern);
  if (!normalizedPattern) return false;

  if (normalizedPattern === domain) return true;

  if (normalizedPattern.startsWith("*.")) {
    const suffix = normalizedPattern.slice(1); // e.g., ".example.com"
    return domain.endsWith(suffix) && domain.length > suffix.length;
  }

  return false;
}

/**
 * Validate a resolved IP address against the SSRF and private-network blocklist.
 * Used after DNS resolution to prevent DNS rebinding to internal addresses.
 */
export function checkResolvedIp(policy: NetworkPolicy, ip: string): PolicyDecision {
  const normalizedIp = normalizeHostname(ip);
  if (!normalizedIp || isIP(normalizedIp) === 0) {
    return { allowed: false, reason: `invalid resolved IP '${ip}'` };
  }

  const allowPrivateNetworks = policy.allowPrivateNetworks === true;
  const allowLocalhost = policy.allowLocalhost === true;

  if (!allowPrivateNetworks) {
    if (isMetadataTarget(normalizedIp)) {
      return { allowed: false, reason: `cloud metadata target blocked: ${normalizedIp}` };
    }
    if (isUnspecifiedOrLinkLocal(normalizedIp)) {
      return {
        allowed: false,
        reason: `link-local or unspecified address blocked: ${normalizedIp}`,
      };
    }
    if (isPrivateOrSpecialIp(normalizedIp)) {
      return {
        allowed: false,
        reason: `private or internal network address blocked: ${normalizedIp}`,
      };
    }
  }

  if (isLoopbackTarget(normalizedIp)) {
    if (!allowLocalhost && !allowPrivateNetworks) {
      return {
        allowed: false,
        reason: `loopback target blocked (allowLocalhost is false): ${normalizedIp}`,
      };
    }
  }

  return { allowed: true, reason: `resolved IP allowed: ${normalizedIp}` };
}

/**
 * Check if a domain or host:port target is allowed by the network policy.
 *
 * Security invariants:
 * - Malformed hostnames (embedded '@', whitespace, control chars) are always rejected.
 * - Non-canonical IPv4 literals (decimal, hex, octal, shorthand) are canonicalized before checks.
 * - Cloud metadata, link-local, unspecified, RFC 1918, CGNAT, ULA, NAT64, 6to4, and IPv4-mapped
 *   IPv6 addresses are blocked even when denyAll is false or wildcards are present, unless
 *   allowPrivateNetworks is true.
 * - Loopback addresses are blocked by default unless allowLocalhost or allowPrivateNetworks is true.
 * - Trailing dots on FQDNs are stripped before matching.
 */
export function checkDomain(policy: NetworkPolicy, domain: string): PolicyDecision {
  const normalizedDomain = normalizeHostname(domain);
  if (!normalizedDomain) {
    return { allowed: false, reason: `invalid hostname '${domain}'` };
  }

  const allowPrivateNetworks = policy.allowPrivateNetworks === true;
  const allowLocalhost = policy.allowLocalhost === true;

  if (!allowPrivateNetworks) {
    if (isMetadataTarget(normalizedDomain)) {
      return { allowed: false, reason: `cloud metadata target blocked: ${normalizedDomain}` };
    }
    if (isUnspecifiedOrLinkLocal(normalizedDomain)) {
      return {
        allowed: false,
        reason: `link-local or unspecified address blocked: ${normalizedDomain}`,
      };
    }
    if (isPrivateOrSpecialIp(normalizedDomain)) {
      return {
        allowed: false,
        reason: `private or internal network address blocked: ${normalizedDomain}`,
      };
    }
  }

  if (isLoopbackTarget(normalizedDomain)) {
    if (!allowLocalhost && !allowPrivateNetworks) {
      return {
        allowed: false,
        reason: `loopback target blocked (allowLocalhost is false): ${normalizedDomain}`,
      };
    }
    return { allowed: true, reason: `loopback allowed by policy: ${normalizedDomain}` };
  }

  if (!policy.denyAll) {
    return { allowed: true, reason: "denyAll is false (monitoring mode)" };
  }

  for (const pattern of policy.allowedDomains) {
    if (matchesDomain(pattern, normalizedDomain)) {
      return { allowed: true, reason: `domain matches allowed pattern: ${pattern}` };
    }
  }

  return { allowed: false, reason: `domain '${normalizedDomain}' not in allowedDomains` };
}
