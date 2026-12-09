#!/bin/sh
# Forward between the networks this router joins and masquerade towards the ones behind
# it, so the targets answer the router (their only neighbour) and need no route of their
# own.
#
#   LAB_INTERNAL  the networks behind this router, masqueraded (space-separated CIDRs;
#                 default: the first lab's 10.66.2.0/24)
#   LAB_ROUTES    networks further away and the router in front of them, as
#                 "CIDR via ADDRESS" separated by commas (the Acme lab's second router)
set -eu
INTERNAL="${LAB_INTERNAL:-10.66.2.0/24}"
for net in $INTERNAL; do
  OUT="$(ip -o -4 route show "$net" | awk '{print $3}')"
  [ -n "$OUT" ] || { echo "router: no interface on $net" >&2; exit 1; }
  iptables -t nat -A POSTROUTING -o "$OUT" -j MASQUERADE
  echo "router: forwarding to $net via $OUT"
done
IFS=,
for route in ${LAB_ROUTES:-}; do
  unset IFS
  set -- $route   # CIDR via ADDRESS
  [ "$#" -eq 3 ] && [ "$2" = via ] || { echo "router: bad route '$route'" >&2; exit 1; }
  ip route replace "$1" via "$3"  # masqueraded already: the next router is behind us
  echo "router: $1 via $3"
  IFS=,
done
unset IFS
echo "router: ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"
exec sleep infinity
