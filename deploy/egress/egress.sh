#!/bin/sh
# Permit outbound traffic only to the listed targets. Lantern shares the network
# of this container, and it has no permission to change these rules.
#
#   LANTERN_EGRESS_CIDRS  IP ranges of the targets
#   LANTERN_EGRESS_HOSTS  host names of the targets and of the LLM provider
set -eu

table="inet lantern_egress"
ready=/run/lantern-egress-ready
refresh="${LANTERN_EGRESS_REFRESH_S:-60}"
rm -f "$ready"

if [ -z "${LANTERN_EGRESS_CIDRS:-}${LANTERN_EGRESS_HOSTS:-}" ]; then
  echo "egress: set LANTERN_EGRESS_CIDRS or LANTERN_EGRESS_HOSTS" >&2
  exit 1
fi

# Keep the tables of Docker, because its DNS server needs them.
nft -f - <<RULES
table $table
delete table $table
table $table {
  set range4 { type ipv4_addr; flags interval; auto-merge; }
  set range6 { type ipv6_addr; flags interval; auto-merge; }
  set host4 { type ipv4_addr; flags timeout; }
  set host6 { type ipv6_addr; flags timeout; }
  set store4 { type ipv4_addr; flags timeout; }
  chain output {
    type filter hook output priority filter; policy drop;
    oifname "lo" accept
    ct state established,related accept
    ip daddr @store4 tcp dport 5432 accept
    ip daddr @range4 accept
    ip6 daddr @range6 accept
    ip daddr @host4 accept
    ip6 daddr @host6 accept
    counter reject with icmpx type admin-prohibited
  }
}
RULES

for cidr in ${LANTERN_EGRESS_CIDRS:-}; do
  case "$cidr" in
    *:*) nft add element "$table" range6 "{ $cidr }" ;;
    *) nft add element "$table" range4 "{ $cidr }" ;;
  esac
done

# allow_host SET4 SET6 NAME adds each address of NAME for 10 minutes.
allow_host() {
  addresses="$(getent ahosts "$3" | awk '{print $1}' | sort -u)" || addresses=""
  if [ -z "$addresses" ]; then
    echo "egress: cannot find the address of $3" >&2
    return 0
  fi
  for address in $addresses; do
    set_name="$1"
    case "$address" in *:*) set_name="$2" ;; esac
    [ -n "$set_name" ] || continue
    # An element keeps its first timeout, so replace it in one transaction.
    nft -f - <<RULES
add element $table $set_name { $address timeout 10m }
delete element $table $set_name { $address }
add element $table $set_name { $address timeout 10m }
RULES
  done
}

while true; do
  allow_host store4 "" postgres
  for host in ${LANTERN_EGRESS_HOSTS:-}; do
    allow_host host4 host6 "$host"
  done
  touch "$ready"
  sleep "$refresh"
done
