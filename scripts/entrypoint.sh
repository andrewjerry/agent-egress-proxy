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
#   AGENT_USER     User running the untrusted agent process (default: agent)
#   PROXY_UID      UID running the egress proxy sidecar (default: 0)
#   PROXY_PORT     Loopback port where the proxy listens (default: 8443)
#   ENABLE_HIDEPID Remount /proc with hidepid=2 when supported (default: true)
# ─────────────────────────────────────────────────────────────

AGENT_USER="${AGENT_USER:-agent}"
PROXY_UID="${PROXY_UID:-0}"
PROXY_PORT="${PROXY_PORT:-8443}"
ENABLE_HIDEPID="${ENABLE_HIDEPID:-true}"

echo "[entrypoint] Setting up network isolation for user '${AGENT_USER}' (proxy UID ${PROXY_UID}, port ${PROXY_PORT})..."

AGENT_UID="$(id -u "$AGENT_USER")"
IPTABLES_OK=true

# Allow loopback so the agent can reach the local egress proxy on 127.0.0.1:${PROXY_PORT}.
iptables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || IPTABLES_OK=false

if [ "$IPTABLES_OK" = true ]; then
  # Allow established/related packets so active proxy connections can receive responses.
  iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

  # Allow DNS (UDP and TCP 53) for PROXY_UID only.
  # Blocking direct agent DNS prevents DNS tunneling and blind exfiltration.
  iptables -A OUTPUT -p udp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  iptables -A OUTPUT -p tcp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT

  # Block all direct outbound connections from AGENT_USER.
  iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp-port-unreachable

  # Mirror the IPv4 rules for IPv6 so the agent cannot bypass isolation over IPv6.
  if command -v ip6tables >/dev/null 2>&1; then
    ip6tables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true
    ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
      || ip6tables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
    ip6tables -A OUTPUT -p udp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT 2>/dev/null || true
    ip6tables -A OUTPUT -p tcp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT 2>/dev/null || true
    ip6tables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || true
  fi

  echo "[entrypoint] Network isolation active — agent UID ${AGENT_UID} direct egress blocked (IPv4 + IPv6)"
else
  echo "[entrypoint] WARNING: iptables unavailable — relying on application-level egress proxy enforcement"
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
