# agent-egress-proxy

[![CI](https://github.com/andrewjerry/agent-egress-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/agent-egress-proxy/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/agent-egress-proxy)](https://github.com/andrewjerry/agent-egress-proxy/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/Node-22%2B-339933.svg)](https://nodejs.org)

Domain-allowlisted HTTP/HTTPS egress proxy with late-bound credential injection, pluggable audit sinks, and UID-scoped IPv4/IPv6 `iptables` isolation scripts for containerized AI agents.

## Quickstart

```bash
npm install agent-egress-proxy
```

```js
import { createCredentialInjector, createJsonStdoutSink, createProxyServer, encryptToken } from "agent-egress-proxy";

const server = createProxyServer({
  policy: { allowedDomains: ["api.example.com"], denyAll: true },
  credentialInjector: createCredentialInjector([{ service: "example", domain: "api.example.com", envVar: "EXAMPLE_API_TOKEN" }]),
  auditSink: createJsonStdoutSink(),
});
server.listen(8443, "127.0.0.1");
```

Run the self-contained loopback demo (`npm run build && npm run quickstart`):

```text
{"url":"http://127.0.0.1:57588/v1/hello","method":"GET","domain":"127.0.0.1","allowed":true,"status":200,"durationMs":26,"service":"demo-upstream","reason":"loopback allowed by policy: 127.0.0.1","timestamp":"2026-12-30T13:09:12.661Z"}
allowed: 200 { path: '/v1/hello', authInjected: true }
{"url":"http://blocked.example.test/exfil","method":"GET","domain":"blocked.example.test","allowed":false,"durationMs":1,"reason":"domain 'blocked.example.test' not in allowedDomains","timestamp":"2026-12-30T13:09:12.686Z"}
blocked: 403 Blocked by egress policy: domain 'blocked.example.test' not in allowedDomains
```

For container deployments, run the CLI with `PROXY_CONFIG` (or `--config path/to/config.json`) alongside the included `Dockerfile`, `docker-compose.yml`, and `scripts/entrypoint.sh`.

## Scope & Non-Goals

**Does**
- Enforces exact and wildcard domain allowlists across HTTP forward proxy, `CONNECT` tunnels, and `/_proxy/` requests, blocking loopback, link-local, unspecified, and cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`) by default.
- Resolves env-var references or decrypts AES-256-GCM tokens in memory once at startup and injects domain-scoped headers on `/_proxy/` requests without leaking them across non-matching domains or redirects.
- Emits structured audit events to pluggable sinks (`stdout`, `webhook`, `otel`, `multi`) with failure isolation, and ships UID-scoped IPv4/IPv6 `iptables` isolation scripts restricting direct agent egress and UDP/TCP 53 DNS.

**Does not**
- Does not perform TLS MITM interception or inspect encrypted `CONNECT` tunnel payloads; credential injection applies only to `/_proxy/`.
- Does not manage KMS integration, secret rotation, or key distribution; callers supply the decryption key or env-var references.
- Does not replace host or orchestrator firewall policies when `iptables` is unavailable or `CAP_NET_ADMIN` is not granted.

## Design Notes

- **SSRF defaults fail closed:** `allowLocalhost` and `allowPrivateNetworks` default to `false`. Cloud metadata, link-local, unspecified, and IPv4-mapped IPv6 variants (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) are blocked even when `denyAll: false` or wildcards are present. Hostnames are lowercased, trailing dots stripped, and inputs containing `@`, whitespace, or control characters are rejected.
- **Credential isolation:** Injected headers are scoped by exact normalized hostname, never overwrite caller-supplied headers, and are never auto-forwarded across `3xx` redirects because Node's `http.request`/`https.request` returns redirects directly to the caller.
- **Sidecar netns hygiene:** `scripts/entrypoint.sh` scopes `REJECT` rules to `AGENT_USER`'s UID on both IPv4 and IPv6, allows DNS (UDP and TCP 53) only for `PROXY_UID`, and optionally remounts `/proc` with `hidepid=2` before dropping privileges.

## Status

Active v0.x — APIs may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
