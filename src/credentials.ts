import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { normalizeHostname } from "./policy.js";

const ALGORITHM = "aes-256-gcm";
const KEY_BYTES = 32;
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

export type TokenType = "Bearer" | "Bot" | "Basic" | "Raw";

export interface EncryptedServiceCredential {
  service: string;
  domain: string;
  encryptedToken: string;
  tokenType?: TokenType;
  headerName?: string;
}

export interface EnvServiceCredential {
  service: string;
  domain: string;
  envVar: string;
  tokenType?: TokenType;
  headerName?: string;
}

export type ServiceCredential = EncryptedServiceCredential | EnvServiceCredential;

export interface ResolvedCredentialHeader {
  name: string;
  value: string;
  service: string;
}

export interface CredentialInjector {
  /** Get the resolved header name/value for a domain, or null if no credential matches. */
  getCredentialHeader(domain: string): ResolvedCredentialHeader | null;
  /** Get the Authorization header value for a domain, or null if no credential matches. */
  getAuthHeader(domain: string): string | null;
  /** Check if a credential is configured for a domain. */
  hasCredentials(domain: string): boolean;
}

function parseHexKey(keyHex: string): Buffer {
  if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) {
    throw new Error("Encryption key must be a 64-character hex string (32 bytes)");
  }
  return Buffer.from(keyHex, "hex");
}

/**
 * Build canonical AES-256-GCM AAD binding a credential ciphertext to its service and domain.
 */
export function buildCredentialAad(service: string, domain: string): string {
  const normalizedDomain = normalizeHostname(domain) ?? domain.toLowerCase();
  return JSON.stringify([service, normalizedDomain]);
}

/**
 * Encrypt a plaintext token into packed base64 (12-byte IV + 16-byte GCM authTag + ciphertext).
 * Pass `aad` (e.g. `buildCredentialAad(service, domain)`) to bind the ciphertext to its service and domain.
 */
export function encryptToken(plaintext: string, keyHex: string, aad?: string | Buffer): string {
  const key = parseHexKey(keyHex);
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv(ALGORITHM, key, iv);
  if (aad !== undefined) {
    cipher.setAAD(typeof aad === "string" ? Buffer.from(aad, "utf8") : aad);
  }
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([iv, authTag, encrypted]).toString("base64");
}

/**
 * Decrypt a token from packed base64 (12-byte IV + 16-byte GCM authTag + ciphertext).
 * Throws if the payload is truncated, malformed, or fails GCM authentication (including AAD mismatch).
 */
export function decryptToken(packed: string, key: Buffer, aad?: string | Buffer): string {
  const buf = Buffer.from(packed, "base64");
  if (buf.length < IV_LENGTH + TAG_LENGTH) {
    throw new Error("Encrypted token payload is truncated or malformed");
  }

  const iv = buf.subarray(0, IV_LENGTH);
  const authTag = buf.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
  const ciphertext = buf.subarray(IV_LENGTH + TAG_LENGTH);

  const decipher = createDecipheriv(ALGORITHM, key, iv);
  if (aad !== undefined) {
    decipher.setAAD(typeof aad === "string" ? Buffer.from(aad, "utf8") : aad);
  }
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString("utf8");
}

function formatHeaderValue(token: string, tokenType: TokenType): string {
  return tokenType === "Raw" ? token : `${tokenType} ${token}`;
}

/**
 * Create an in-memory, domain-scoped credential injector.
 * Credentials are decrypted/resolved once at startup and never exposed to the caller on disk.
 * Encrypted tokens are verified with canonical AAD binding `[service, normalizedDomain]`.
 *
 * @param credentials - Domain-scoped credential definitions (AES-256-GCM encrypted or env-var ref)
 * @param encryptionKey - 64-char hex encryption key (falls back to EGRESS_PROXY_ENCRYPTION_KEY)
 */
export function createCredentialInjector(
  credentials: ServiceCredential[],
  encryptionKey?: string,
): CredentialInjector {
  const hasEncrypted = credentials.some((c) => "encryptedToken" in c);
  let key: Buffer | null = null;

  if (hasEncrypted) {
    const keyHex = encryptionKey ?? process.env.EGRESS_PROXY_ENCRYPTION_KEY;
    if (!keyHex) {
      throw new Error("EGRESS_PROXY_ENCRYPTION_KEY env var required (or pass encryptionKey)");
    }
    key = parseHexKey(keyHex);
    if (key.length !== KEY_BYTES) {
      throw new Error("Encryption key must be exactly 32 bytes");
    }
  }

  const resolvedMap = new Map<string, ResolvedCredentialHeader>();

  for (const cred of credentials) {
    const normalizedDomain = normalizeHostname(cred.domain);
    if (!normalizedDomain) {
      throw new Error(`Invalid credential domain: ${cred.domain}`);
    }

    let token: string;
    if ("encryptedToken" in cred) {
      const aad = buildCredentialAad(cred.service, normalizedDomain);
      token = decryptToken(cred.encryptedToken, key!, aad);
    } else {
      const envValue = process.env[cred.envVar];
      if (!envValue) {
        throw new Error(`Credential env var '${cred.envVar}' is not set or empty`);
      }
      token = envValue;
    }

    const tokenType: TokenType = cred.tokenType ?? "Bearer";
    const headerName = (cred.headerName ?? "authorization").toLowerCase();

    resolvedMap.set(normalizedDomain, {
      name: headerName,
      value: formatHeaderValue(token, tokenType),
      service: cred.service,
    });
  }

  return {
    getCredentialHeader(domain: string): ResolvedCredentialHeader | null {
      const normalized = normalizeHostname(domain);
      if (!normalized) return null;
      return resolvedMap.get(normalized) ?? null;
    },

    getAuthHeader(domain: string): string | null {
      const header = this.getCredentialHeader(domain);
      return header ? header.value : null;
    },

    hasCredentials(domain: string): boolean {
      const normalized = normalizeHostname(domain);
      if (!normalized) return false;
      return resolvedMap.has(normalized);
    },
  };
}
