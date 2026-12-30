import { z } from "zod";
import {
  createJsonStdoutSink,
  createMultiSink,
  createOtelSink,
  createWebhookSink,
  type AuditSink,
} from "./audit.js";

export const PolicyConfigSchema = z.object({
  allowedDomains: z.array(z.string()).default([]),
  denyAll: z.boolean().default(true),
  allowLocalhost: z.boolean().default(false),
  allowPrivateNetworks: z.boolean().default(false),
});

export const TokenTypeSchema = z.enum(["Bearer", "Bot", "Basic", "Raw"]);

export const EncryptedCredentialConfigSchema = z.object({
  service: z.string().min(1),
  domain: z.string().min(1),
  encryptedToken: z.string().min(1),
  tokenType: TokenTypeSchema.default("Bearer"),
  headerName: z.string().min(1).default("authorization"),
});

export const EnvCredentialConfigSchema = z.object({
  service: z.string().min(1),
  domain: z.string().min(1),
  envVar: z.string().min(1),
  tokenType: TokenTypeSchema.default("Bearer"),
  headerName: z.string().min(1).default("authorization"),
});

export const CredentialConfigSchema = z.union([
  EncryptedCredentialConfigSchema,
  EnvCredentialConfigSchema,
]);

export const AuditSinkConfigSchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("stdout") }),
  z.object({
    type: z.literal("webhook"),
    url: z.string().url(),
    headers: z.record(z.string(), z.string()).optional(),
    timeoutMs: z.number().int().positive().max(60_000).optional(),
  }),
  z.object({
    type: z.literal("otel"),
    endpoint: z.string().url(),
    headers: z.record(z.string(), z.string()).optional(),
    serviceName: z.string().min(1).optional(),
    timeoutMs: z.number().int().positive().max(60_000).optional(),
  }),
]);

export const ProxyConfigSchema = z.object({
  port: z.number().int().min(0).max(65_535).default(8443),
  host: z.string().min(1).default("127.0.0.1"),
  policy: PolicyConfigSchema.default({
    allowedDomains: [],
    denyAll: true,
    allowLocalhost: false,
    allowPrivateNetworks: false,
  }),
  credentials: z.array(CredentialConfigSchema).default([]),
  audit: z.array(AuditSinkConfigSchema).default([{ type: "stdout" }]),
});

export type ProxyConfig = z.infer<typeof ProxyConfigSchema>;
export type AuditSinkConfig = z.infer<typeof AuditSinkConfigSchema>;

/**
 * Parse and validate a JSON configuration string against ProxyConfigSchema.
 */
export function parseProxyConfig(rawJson: string): ProxyConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error("Proxy configuration is not valid JSON");
  }
  return ProxyConfigSchema.parse(parsed);
}

/**
 * Load and validate proxy configuration from an environment variable (defaults to PROXY_CONFIG).
 */
export function loadConfigFromEnv(envVarName = "PROXY_CONFIG"): ProxyConfig {
  const raw = process.env[envVarName];
  if (!raw) {
    throw new Error(`${envVarName} env var required (JSON)`);
  }
  return parseProxyConfig(raw);
}

/**
 * Instantiate an AuditSink from declarative audit sink configuration entries.
 */
export function createAuditSinkFromConfig(configs: AuditSinkConfig[]): AuditSink {
  const sinks: AuditSink[] = configs.map((cfg) => {
    switch (cfg.type) {
      case "stdout":
        return createJsonStdoutSink();
      case "webhook":
        return createWebhookSink({
          url: cfg.url,
          headers: cfg.headers,
          timeoutMs: cfg.timeoutMs,
        });
      case "otel":
        return createOtelSink({
          endpoint: cfg.endpoint,
          headers: cfg.headers,
          serviceName: cfg.serviceName,
          timeoutMs: cfg.timeoutMs,
        });
    }
  });

  if (sinks.length === 0) {
    return createJsonStdoutSink();
  }
  if (sinks.length === 1) {
    return sinks[0]!;
  }
  return createMultiSink(sinks);
}
