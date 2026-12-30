export { createProxyServer, type ProxyServerOptions } from "./server.js";
export {
  checkDomain,
  checkResolvedIp,
  normalizeHostname,
  type NetworkPolicy,
  type PolicyDecision,
} from "./policy.js";
export {
  buildCredentialAad,
  createCredentialInjector,
  decryptToken,
  encryptToken,
  type CredentialInjector,
  type EncryptedServiceCredential,
  type EnvServiceCredential,
  type ResolvedCredentialHeader,
  type ServiceCredential,
  type TokenType,
} from "./credentials.js";
export {
  createJsonStdoutSink,
  createMultiSink,
  createOtelSink,
  createWebhookSink,
  type AuditSink,
  type JsonStdoutSinkOptions,
  type OtelSinkOptions,
  type ProxyAuditEvent,
  type WebhookSinkOptions,
} from "./audit.js";
export {
  AuditSinkConfigSchema,
  CredentialConfigSchema,
  PolicyConfigSchema,
  ProxyConfigSchema,
  createAuditSinkFromConfig,
  loadConfigFromEnv,
  parseProxyConfig,
  type AuditSinkConfig,
  type ProxyConfig,
} from "./config.js";
