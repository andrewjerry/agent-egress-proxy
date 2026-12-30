#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { createProxyServer } from "./server.js";
import { createCredentialInjector } from "./credentials.js";
import {
  createAuditSinkFromConfig,
  loadConfigFromEnv,
  parseProxyConfig,
  type ProxyConfig,
} from "./config.js";

function readConfigFromArgs(argv: string[]): ProxyConfig {
  const configFlagIndex = argv.indexOf("--config");
  if (configFlagIndex !== -1) {
    const configPath = argv[configFlagIndex + 1];
    if (!configPath) {
      throw new Error("--config requires a file path");
    }
    const content = readFileSync(configPath, "utf8");
    return parseProxyConfig(content);
  }
  return loadConfigFromEnv("PROXY_CONFIG");
}

function main(): void {
  const config = readConfigFromArgs(process.argv.slice(2));
  const credentialInjector = createCredentialInjector(config.credentials);
  const auditSink = createAuditSinkFromConfig(config.audit);

  const server = createProxyServer({
    policy: config.policy,
    credentialInjector,
    auditSink,
  });

  server.listen(config.port, config.host, () => {
    const addr = server.address();
    const listenPort = addr && typeof addr === "object" ? addr.port : config.port;
    console.log(`[agent-egress-proxy] listening on ${config.host}:${listenPort}`);
    console.log(`[agent-egress-proxy] denyAll=${config.policy.denyAll}`);
    console.log(`[agent-egress-proxy] allowLocalhost=${config.policy.allowLocalhost}`);
    console.log(
      `[agent-egress-proxy] allowedDomains=${config.policy.allowedDomains.join(", ") || "none"}`,
    );
    console.log(
      `[agent-egress-proxy] credentials=${config.credentials.map((c) => c.service).join(", ") || "none"}`,
    );
  });

  const shutdown = (signal: string) => {
    console.log(`[agent-egress-proxy] received ${signal}, shutting down...`);
    server.close(() => {
      process.exit(0);
    });
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

main();
