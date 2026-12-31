# Changelog

## [0.1.3](https://github.com/andrewjerry/agent-egress-proxy/compare/v0.1.2...v0.1.3) (2026-12-31)


### Bug Fixes

* **docker:** strip unused package managers from runtime image ([be94621](https://github.com/andrewjerry/agent-egress-proxy/commit/be946211fd44df0755169ceea2693748c463e25e))
* **docker:** upgrade runtime OS packages and scan only-fixed CVEs ([0154853](https://github.com/andrewjerry/agent-egress-proxy/commit/0154853d781d69a81b56b191e94e7a6d4782057d))

## [0.1.2](https://github.com/andrewjerry/agent-egress-proxy/compare/v0.1.1...v0.1.2) (2026-12-31)


### Features

* **docker:** pin base image digests, add OCI labels, and publish signed GHCR image ([8cf01b5](https://github.com/andrewjerry/agent-egress-proxy/commit/8cf01b540c0f2b981e6258494c3c3d1e218bf22b))

## [0.1.1](https://github.com/andrewjerry/agent-egress-proxy/compare/v0.1.0...v0.1.1) (2026-12-31)


### Bug Fixes

* add Alpine agent Dockerfile for docker-compose iptables isolation ([eb09cad](https://github.com/andrewjerry/agent-egress-proxy/commit/eb09cadeb1470a4e801adb19c74d0635721f9055))

## 0.1.0 (2026-12-30)


### Features

* extract and harden agent-egress-proxy with SSRF blocks, pluggable audit sinks, and UID-scoped iptables ([65c6e9c](https://github.com/andrewjerry/agent-egress-proxy/commit/65c6e9c0dd61bf3671834be5dc533af57e1ca717))


### Bug Fixes

* harden SSRF blocking, DNS pinning, AAD binding, and fail-closed iptables ([a9e8e93](https://github.com/andrewjerry/agent-egress-proxy/commit/a9e8e93f509dbe223a53ea33b92eab81f56eaa07))
