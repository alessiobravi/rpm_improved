#!/bin/sh
# Restrict Docker-published ports to an allow-list.
#
# WHY THIS EXISTS: Docker publishes ports through PREROUTING DNAT and the
# FORWARD chain, jumping to DOCKER-USER and DOCKER-FORWARD *before* ufw's own
# forward chains. ufw filters INPUT, which that traffic never touches. Measured
# on this host: with ufw active and a tight allow-list, a published port was
# still reachable from any source address, and ufw's forward chains showed 0
# packets. DOCKER-USER is the only hook that governs published ports.
#
# AND WHY IT IS NOT ENOUGH ON ITS OWN: all of the above holds only while
# Docker routes published ports through NAT. With the userland proxy enabled
# -- the default, and what you get with no daemon.json -- a docker-proxy
# process OWNS the listening socket:
#
#   LISTEN 0 4096 0.0.0.0:8090 users:(("docker-proxy",pid=556394))
#
# An inbound connection then terminates at a LOCAL process, so it is filtered
# by INPUT and never reaches FORWARD, where this chain lives. Measured on this
# host: with a correct rule installed and the source outside the allow-list,
# the counter stayed at 0 and the port answered.
#
# So on a host with the userland proxy, restrict the port in INPUT as well
# (ufw does govern that path), or set "userland-proxy": false in
# /etc/docker/daemon.json so published ports go through NAT and this chain.
# Do not assume a rule here is protecting anything until its counter moves.
#
# Usage: rpm-docker-firewall.sh "<comma-separated CIDRs>" "<comma-separated ports>"
set -eu

ALLOW="${1:-${RPM_ALLOW_FROM:-}}"
PORTS="${2:-${RPM_PUBLIC_PORTS:-8080,8090}}"
WAN_IF="${RPM_WAN_IF:-$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')}"

if [ -z "$ALLOW" ]; then
  echo "rpm-firewall: refusing to run with an empty allow-list" >&2
  echo "  set RPM_ALLOW_FROM or pass CIDRs as the first argument" >&2
  exit 2
fi
[ -n "$WAN_IF" ] || { echo "rpm-firewall: cannot determine the WAN interface" >&2; exit 2; }

nft list chain ip filter DOCKER-USER >/dev/null 2>&1 || {
  echo "rpm-firewall: DOCKER-USER chain missing; is Docker running?" >&2; exit 1; }

# IPv6: a rule in `ip filter` does nothing for v6 traffic. If the host has a
# global v6 address and Docker has an ip6 DOCKER-USER chain, the same ports are
# reachable over v6 with no filter at all -- so refuse rather than fail open.
HAS_V6=$(ip -6 -o addr show scope global 2>/dev/null | head -1)
if [ -n "$HAS_V6" ] && ! nft list chain ip6 filter DOCKER-USER >/dev/null 2>&1; then
  echo "rpm-firewall: host has global IPv6 but no ip6 DOCKER-USER chain;" >&2
  echo "  published ports would be unfiltered over IPv6. Disable IPv6 publishing" >&2
  echo "  or enable ip6tables in the Docker daemon, then re-run." >&2
  exit 3
fi

# THE PORT TO MATCH IS THE ORIGINAL ONE. Docker DNATs in PREROUTING, so by
# the time a packet reaches DOCKER-USER in FORWARD its destination port is
# the CONTAINER's, not the one published on the host:
#
#   -A DOCKER ... --dport 8090 -j DNAT --to-destination 172.18.0.5:8081
#
# This script took its ports from the operator, who gives published ports,
# and matched them with `tcp dport`. That compares against 8081 and never
# fires. Measured: the rule sat in the chain with a counter of 0 while the
# admin interface answered from an address the allow-list excluded -- the
# protection was present, documented, and inert.
#
# `ct original proto-dst` matches the destination port as it arrived, before
# NAT, which is what the operator actually typed.
#
# Replace our rules only. Docker's own rules in this chain are left alone.
nft -a list chain ip filter DOCKER-USER 2>/dev/null \
  | awk '/comment "rpm-managed"/ {print $NF}' \
  | while read -r h; do nft delete rule ip filter DOCKER-USER handle "$h" 2>/dev/null || true; done

set -- $(echo "$ALLOW" | tr ',' ' ')
SRCSET=$(echo "$ALLOW" | tr ',' ', ')
PORTSET=$(echo "$PORTS" | tr ',' ', ')

# Order matters: allow replies, allow the allow-list, then drop the rest.
nft insert rule ip filter DOCKER-USER \
  iifname "$WAN_IF" ct original proto-dst "{ $PORTSET }" ip saddr != "{ $SRCSET }" \
  counter drop comment '"rpm-managed"'

if [ -n "$HAS_V6" ]; then
  nft -a list chain ip6 filter DOCKER-USER 2>/dev/null \
    | awk '/comment "rpm-managed"/ {print $NF}' \
    | while read -r h; do nft delete rule ip6 filter DOCKER-USER handle "$h" 2>/dev/null || true; done
  # No v6 allow-list is configured, so v6 reaches these ports not at all.
  nft insert rule ip6 filter DOCKER-USER \
    iifname "$WAN_IF" ct original proto-dst "{ $PORTSET }" counter drop comment '"rpm-managed"'
  echo "rpm-firewall: IPv6 access to { $PORTSET } dropped (no v6 allow-list configured)"
fi

echo "rpm-firewall: ports { $PORTSET } on $WAN_IF restricted to { $SRCSET }"
nft -a list chain ip filter DOCKER-USER | grep rpm-managed || true
