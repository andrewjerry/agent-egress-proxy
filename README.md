# agent-egress-proxy

[![CI](https://github.com/andrewjerry/agent-egress-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/agent-egress-proxy/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/agent-egress-proxy)](https://www.npmjs.com/package/agent-egress-proxy)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

HTTP/HTTPS egress proxy for containerized AI agents. It enforces domain allowlists, blocks SSRF and internal IP ranges, injects domain-scoped credentials on `/_proxy/`, writes structured audit logs, and ships UID-scoped IPv4/IPv6 `iptables` rules for sidecar deployments.

## Quickstart

```bash
npm install agent-egress-proxy
```

```js
import { createCredentialInjector, createJsonStdoutSink, createProxyServer } from "agent-egress-proxy";

const server = createProxyServer({
  policy: { allowedDomains: ["api.example.com"], denyAll: true },
  credentialInjector: createCredentialInjector([
    { service: "example", domain: "api.example.com", envVar: "EXAMPLE_API_TOKEN" },
  ]),
  auditSink: createJsonStdoutSink(),
});
server.listen(8443, "127.0.0.1");
```

Subpath exports are available at `agent-egress-proxy/policy`, `agent-egress-proxy/audit`, and `agent-egress-proxy/credentials` if you only need policy evaluation, audit sinks, or credential helpers.

From a repo checkout, run the loopback demo (`npm run build && npm run quickstart`):

```text
{"url":"http://127.0.0.1:57588/v1/hello","method":"GET","domain":"127.0.0.1","allowed":true,"status":200,"durationMs":26,"service":"demo-upstream","reason":"loopback allowed by policy: 127.0.0.1","timestamp":"2026-12-30T13:09:12.661Z"}
allowed: 200 { path: '/v1/hello', authInjected: true }
{"url":"http://blocked.example.test/exfil","method":"GET","domain":"blocked.example.test","allowed":false,"durationMs":1,"reason":"domain 'blocked.example.test' not in allowedDomains","timestamp":"2026-12-30T13:09:12.686Z"}
blocked: 403 Blocked by egress policy: domain 'blocked.example.test' not in allowedDomains
```

For container deployments, run the CLI with `PROXY_CONFIG` (or `--config path/to/config.json`) alongside the included `Dockerfile`, `docker-compose.yml`, and `scripts/entrypoint.sh`.

## Scope

What it handles:
- Exact and wildcard domain allowlists across HTTP forward proxy, `CONNECT` tunnels, and `/_proxy/` requests.
- Default-deny SSRF checks covering RFC 1918, CGNAT, loopback, unspecified, link-local, cloud metadata (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`), IPv6 ULA, NAT64, 6to4, IPv4-mapped IPv6, and non-canonical IPv4 literals (decimal, hex, octal, shorthand).
- DNS-once resolution before connecting (preserving `Host` and TLS SNI) so DNS rebinding cannot pivot to a blocked IP after the domain check passes.
- In-memory credential injection on `/_proxy/` using env-var references or AES-256-GCM tokens bound to `[service, domain]` via AAD (`buildCredentialAad`).
- Structured audit events sent to pluggable sinks (`stdout`, `webhook`, `otel`, `multi`) where sink failures never drop proxy traffic.
- UID-scoped IPv4/IPv6 `iptables` isolation scripts that fail closed unless `ALLOW_INSECURE_NO_IPTABLES=1` is set for local dev.

Out of scope:
- TLS MITM interception or inspection of encrypted `CONNECT` tunnel payloads. Credential injection only runs on `/_proxy/`.
- KMS integration, secret rotation, and key distribution. Callers supply the decryption key or env-var references.
- Host or orchestrator firewall management outside the container network namespace.

## Design Notes

- **SSRF defaults fail closed:** `allowLocalhost` and `allowPrivateNetworks` default to `false`. Private, link-local, unspecified, metadata, and non-canonical IPv4 forms are blocked even when `denyAll: false` or wildcards are present. Hostnames are lowercased, trailing dots stripped, and inputs containing `@`, whitespace, or control characters are rejected.
- **Credential isolation:** Injected headers match exact normalized hostnames, never overwrite caller-supplied headers, and are not forwarded across `3xx` redirects because Node's `http.request`/`https.request` returns redirects straight to the caller.
- **Sidecar netns hygiene:** `scripts/entrypoint.sh` defaults `PROXY_UID` to `10001` (matching the `Dockerfile`), validates that it is numeric, applies `REJECT` rules for `AGENT_USER` on both IPv4 and IPv6, allows UDP/TCP 53 DNS only for `PROXY_UID`, and exits non-zero if either `iptables` or `ip6tables` fails.

## Companion Stack

`agent-egress-proxy` is the network and credential plane of a 3-layer agent runtime stack:

```mermaid
flowchart LR
  A["1. Policy Plane: agent-ward"] --> B["2. Egress Plane: agent-egress-proxy"]
  B --> C["3. Runtime Verification: agent-sandbox-verify"]
```

- [`agent-ward`](https://github.com/andrewjerry/agent-ward) (`@ajerry/agent-ward`): Ed25519-signed capability policies, monotonic overrides, and `LoopGuard`.
- [`agent-egress-proxy`](https://github.com/andrewjerry/agent-egress-proxy): UID-scoped IPv4/IPv6 `iptables`, DNS-pinned egress allowlists, and late-bound `/_proxy/` credential injection.
- [`agent-sandbox-verify`](https://github.com/andrewjerry/agent-sandbox-verify): In-container runtime checks for filesystem confinement, env scrubbing, egress policy, and SARIF reporting.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
