# agent-egress-proxy

UID-scoped iptables network isolation and late-bound credential-injecting egress proxy for containerized AI agents.

**Target format:** TypeScript / Docker sidecar & reference architecture

## Planned Capabilities

- HTTP/HTTPS CONNECT proxy enforcing exact and wildcard domain allowlists
- AES-256-GCM in-memory credential decryption and late-bound injection via `/_proxy/`
- IPv4 and IPv6 `--uid-owner` iptables rules isolating agent egress and restricting UDP/53
- Pluggable structured audit sinks (JSON stdout, webhook, OpenTelemetry)

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
