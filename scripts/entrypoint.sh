#!/bin/bash
set -euo pipefail

# ─────────────────────────────────────────────────────────────
# UID-scoped network namespace isolation for containerized agents.
#
# When an agent container shares a network namespace with an egress
# proxy sidecar, iptables rules apply to every process in the netns.
# Scoping the REJECT rule to AGENT_USER's UID blocks direct outbound
# traffic (and direct DNS) from the agent while leaving PROXY_UID
# free to forward allowed requests.
#
# Environment variables:
#   AGENT_USER                  User running the untrusted agent process (default: agent)
#   PROXY_UID                   Numeric UID running the egress proxy sidecar (default: 10001)
#   PROXY_PORT                  Loopback port where the proxy listens (default: 8443)
#   ENABLE_HIDEPID              Remount /proc with hidepid=2 when supported (default: true)
#   ALLOW_INSECURE_NO_IPTABLES  Set to 1 to skip failing when iptables/ip6tables fails (dev only)
# ─────────────────────────────────────────────────────────────

AGENT_USER="${AGENT_USER:-agent}"
PROXY_UID="${PROXY_UID:-10001}"
PROXY_PORT="${PROXY_PORT:-8443}"
ENABLE_HIDEPID="${ENABLE_HIDEPID:-true}"
ALLOW_INSECURE_NO_IPTABLES="${ALLOW_INSECURE_NO_IPTABLES:-0}"

if ! [[ "$PROXY_UID" =~ ^[0-9]+$ ]]; then
  echo "[entrypoint] ERROR: PROXY_UID must be a numeric UID, got '${PROXY_UID}'" >&2
  exit 1
fi

echo "[entrypoint] Setting up network isolation for user '${AGENT_USER}' (proxy UID ${PROXY_UID}, port ${PROXY_PORT})..."

AGENT_UID="$(id -u "$AGENT_USER")"

apply_ipv4_rules() {
  if ! command -v iptables >/dev/null 2>&1; then
    return 1
  fi
  iptables -A OUTPUT -o lo -j ACCEPT
  iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  iptables -A OUTPUT -p udp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  iptables -A OUTPUT -p tcp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp-port-unreachable
}

apply_ipv6_rules() {
  if ! command -v ip6tables >/dev/null 2>&1; then
    return 1
  fi
  ip6tables -A OUTPUT -o lo -j ACCEPT
  ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || ip6tables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  ip6tables -A OUTPUT -p udp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  ip6tables -A OUTPUT -p tcp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  ip6tables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp6-port-unreachable
}

if apply_ipv4_rules && apply_ipv6_rules; then
  echo "[entrypoint] Network isolation active (agent UID ${AGENT_UID} direct egress blocked on IPv4 and IPv6)"
elif [ "$ALLOW_INSECURE_NO_IPTABLES" = "1" ]; then
  echo "[entrypoint] WARNING: ALLOW_INSECURE_NO_IPTABLES=1 set; continuing without full iptables/ip6tables isolation" >&2
else
  echo "[entrypoint] ERROR: failed to apply IPv4 iptables and/or IPv6 ip6tables rules (set ALLOW_INSECURE_NO_IPTABLES=1 only for local dev)" >&2
  exit 1
fi

# Hide other users' processes on shared kernels when permitted.
if [ "$ENABLE_HIDEPID" = "true" ]; then
  mount -o remount,hidepid=2 /proc 2>/dev/null || true
fi

if [ "$#" -eq 0 ]; then
  echo "[entrypoint] ERROR: no command specified to execute as '${AGENT_USER}'" >&2
  exit 1
fi

exec su -s /bin/bash "$AGENT_USER" -c 'exec "$@"' -- "$AGENT_USER" "$@"
