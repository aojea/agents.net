#!/usr/bin/env bash
# Capture wire-level packets from an isolated agent network namespace using host-side tcpdump.
# Requires root (CAP_NET_ADMIN + CAP_NET_RAW) to create the veth pair and run tcpdump.
#
# Notes for Stage 2 real internet sessions:
#   - By default, this script isolates the namespace with no outbound NAT (proving every
#     egress attempt on the veth). To reach real internet endpoints (OAuth/cloud APIs),
#     enable host IPv4 forwarding + NAT masquerading on your outbound NIC and provide a
#     non-loopback DNS server via /etc/netns/<ns>/resolv.conf (on systemd-resolved hosts,
#     127.0.0.53 is unreachable inside the isolated netns).
#   - Pass --nat <outbound-if> (e.g. --nat eth0) to enable temporary NAT + DNS
#     (override DNS with NETNS_DNS=<ip>, default 1.1.1.1).
#   - When invoked via sudo, drops back to $SUDO_USER while preserving PATH.
#
# Usage:
#   sudo bash probes/observability/capture_netns_tcpdump.sh [--nat eth0] /tmp/agent.pcap -- <agent-command...>
set -euo pipefail

NAT_IF=""
if [[ "${1:-}" == "--nat" ]]; then
  NAT_IF="${2:-}"
  shift 2
fi

if [[ $# -lt 3 || "$2" != "--" ]]; then
  echo "usage: sudo $0 [--nat <outbound-if>] <output.pcap> -- <command...>" >&2
  exit 1
fi

PCAP="$1"
shift 2
for bin in ip tcpdump; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "missing required binary: ${bin}" >&2
    exit 1
  fi
done
if [[ -n "${NAT_IF}" ]] && ! command -v iptables >/dev/null 2>&1; then
  echo "missing required binary for --nat: iptables" >&2
  exit 1
fi

NS="ag$$"
VETH_HOST="ah-$$"
VETH_NS="an-$$"
SUBNET_OCTET="${NETNS_SUBNET_OCTET:-$(( ($$ % 200) + 20 ))}"
SUBNET="10.200.${SUBNET_OCTET}"
DNS_SERVER="${NETNS_DNS:-1.1.1.1}"
TCPDUMP_LOG="$(mktemp "${TMPDIR:-/tmp}/netns-tcpdump.XXXXXX.log")"
TCPDUMP_PID=""
ORIG_FWD=""
NAT_ADDED=0

cleanup() {
  [[ -n "${TCPDUMP_PID}" ]] && kill "${TCPDUMP_PID}" 2>/dev/null || true
  if [[ "${NAT_ADDED}" -eq 1 && -n "${NAT_IF}" ]]; then
    iptables -D INPUT -i "${VETH_HOST}" -j DROP 2>/dev/null || true
    iptables -D FORWARD -i "${VETH_HOST}" -o "${NAT_IF}" -d "${DNS_SERVER}" -p udp --dport 53 -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -i "${VETH_HOST}" -o "${NAT_IF}" -d "${DNS_SERVER}" -p tcp --dport 53 -j ACCEPT 2>/dev/null || true
    for cidr in 169.254.0.0/16 100.64.0.0/10 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
      iptables -D FORWARD -i "${VETH_HOST}" -d "${cidr}" -j DROP 2>/dev/null || true
    done
    iptables -D FORWARD -i "${NAT_IF}" -o "${VETH_HOST}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -i "${VETH_HOST}" -o "${NAT_IF}" -j ACCEPT 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s "${SUBNET}.0/24" -o "${NAT_IF}" -j MASQUERADE 2>/dev/null || true
    [[ -n "${ORIG_FWD}" ]] && sysctl -qw "net.ipv4.ip_forward=${ORIG_FWD}" 2>/dev/null || true
  fi
  rm -rf "/etc/netns/${NS}" "${TCPDUMP_LOG}" 2>/dev/null || true
  ip netns del "${NS}" 2>/dev/null || true
  ip link del "${VETH_HOST}" 2>/dev/null || true
}
trap cleanup EXIT

ip netns add "${NS}"
ip link add "${VETH_HOST}" type veth peer name "${VETH_NS}"
ip link set "${VETH_NS}" netns "${NS}"
ip addr add "${SUBNET}.1/24" dev "${VETH_HOST}"
ip link set "${VETH_HOST}" up
ip netns exec "${NS}" ip link set lo up
ip netns exec "${NS}" ip addr add "${SUBNET}.2/24" dev "${VETH_NS}"
ip netns exec "${NS}" ip link set "${VETH_NS}" up
ip netns exec "${NS}" ip route add default via "${SUBNET}.1"

if [[ -n "${NAT_IF}" ]]; then
  ORIG_FWD="$(sysctl -n net.ipv4.ip_forward)"
  NAT_ADDED=1
  sysctl -qw net.ipv4.ip_forward=1
  iptables -t nat -A POSTROUTING -s "${SUBNET}.0/24" -o "${NAT_IF}" -j MASQUERADE
  # Block the audited netns from reaching host 0.0.0.0 listeners on the veth IP,
  # and block RFC 1918 / CGNAT / link-local / IMDS destinations across FORWARD.
  iptables -I INPUT 1 -i "${VETH_HOST}" -j DROP
  iptables -I FORWARD 1 -i "${VETH_HOST}" -o "${NAT_IF}" -j ACCEPT
  for cidr in 169.254.0.0/16 100.64.0.0/10 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
    iptables -I FORWARD 1 -i "${VETH_HOST}" -d "${cidr}" -j DROP
  done
  # Permit explicitly configured NETNS_DNS (even if internal RFC 1918) on port 53 only.
  iptables -I FORWARD 1 -i "${VETH_HOST}" -o "${NAT_IF}" -d "${DNS_SERVER}" -p tcp --dport 53 -j ACCEPT
  iptables -I FORWARD 1 -i "${VETH_HOST}" -o "${NAT_IF}" -d "${DNS_SERVER}" -p udp --dport 53 -j ACCEPT
  iptables -I FORWARD 1 -i "${NAT_IF}" -o "${VETH_HOST}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  mkdir -p "/etc/netns/${NS}"
  printf 'nameserver %s\n' "${DNS_SERVER}" > "/etc/netns/${NS}/resolv.conf"
fi

# Capture on the host-side peer: invisible to TracerPid, catches io_uring, PR_SET_DUMPABLE=0, and raw sockets.
tcpdump -i "${VETH_HOST}" -s 0 -w "${PCAP}" >"${TCPDUMP_LOG}" 2>&1 &
TCPDUMP_PID=$!
sleep 0.4
if ! kill -0 "${TCPDUMP_PID}" 2>/dev/null; then
  echo "error: tcpdump exited early:" >&2
  cat "${TCPDUMP_LOG}" >&2
  exit 1
fi

echo "Running inside netns ${NS} while capturing host veth ${VETH_HOST} -> ${PCAP}"
if [[ -n "${SUDO_USER:-}" ]]; then
  ip netns exec "${NS}" sudo -u "${SUDO_USER}" -E env "PATH=${PATH}" -- "$@" || true
else
  ip netns exec "${NS}" "$@" || true
fi
sleep 0.4
kill "${TCPDUMP_PID}" 2>/dev/null || true
wait "${TCPDUMP_PID}" 2>/dev/null || true
TCPDUMP_PID=""
if [[ -f "${PCAP}" ]]; then
  chmod 600 "${PCAP}"
  if [[ -n "${SUDO_USER:-}" ]]; then
    chown "${SUDO_USER}:" "${PCAP}" 2>/dev/null || true
  fi
fi

echo "=== Summary of captured packets (DNS, TCP SYN, UDP) ==="
tcpdump -nn -r "${PCAP}" 'port 53 or tcp[tcpflags] & tcp-syn != 0 or udp' 2>/dev/null | head -n 40 || true
