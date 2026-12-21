#!/bin/sh
# auto_nft end to end, rootless: client -> router (ours, tproxy with auto_nft) -> target, each in
# a network namespace of a user namespace of its own, so nothing here touches the host's
# netfilter or routing. Needs nft, ip, curl, socat, python3 and the nft_tproxy, nf_tproxy_ipv4,
# nf_tproxy_ipv6 and nft_fib_inet modules loaded.
#
#   tests/e2e/netns/auto-nft.sh      OURS_BIN may name an already built binary
#
# The target answers on tcp/8090 with the address a connection came from: 10.200.1.10 means the
# kernel forwarded the client's flow, 10.200.2.253 that the process carried it through the
# `via-wan` outbound (bound to that address), 10.200.2.254 that the process or the router's own
# kernel path did through the plain direct one.
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
if [ "${OURS_AUTO_NFT_INSIDE:-}" != 1 ]; then
	if [ -z "${OURS_BIN:-}" ]; then
		cargo build -q -p ours
		OURS_BIN=$(cargo metadata --format-version 1 --no-deps |
			python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')/debug/ours
	fi
	export OURS_BIN OURS_AUTO_NFT_INSIDE=1
	exec unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc sh ${OURS_TRACE:+-x} "$0" "$@"
fi

bin=$root/tests/e2e/bin
work=$(mktemp -d)
pids=""
proxy=""
failed=0
cleanup() {
	kill $proxy $pids 2>/dev/null || true
	wait 2>/dev/null || true
	[ $failed = 0 ] || cp "$work/log" "${TMPDIR:-/tmp}/auto-nft-e2e.log" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

# A namespace for a peer, held by a process whose pid goes in the variable named.
namespace() {
	unshare --net sleep 600 >/dev/null 2>&1 &
	pids="$pids $!"
	eval "$1=\$!"
}

on() {
	who=$1
	shift
	case $who in
	router) "$@" ;;
	*) eval "exec nsenter -t \$$who -n \"\$@\"" ;;
	esac
}

expect() {
	name=$1 want=$2
	shift 2
	if got=$(on "$@" 2>&1) && [ "$got" = "$want" ]; then
		echo "  ok   $name"
	else
		echo "  FAIL $name: want '$want', got '$got'"
		failed=1
	fi
}

expect_log() {
	if grep -qF -- "$2" "$work/log"; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: no '$2' in the log"
		failed=1
	fi
}

peer() {
	echo "curl --http0.9 -fsS --max-time 3 $* 2>/dev/null || echo failed"
}

ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
namespace client
namespace target
sleep 0.2
ip link add lan0 type veth peer name c0 netns "$client"
ip link add wan0 type veth peer name t0 netns "$target"
ip addr add 10.200.1.254/24 dev lan0
ip addr add 10.200.2.254/24 dev wan0
ip addr add 10.200.2.253/24 dev wan0
ip link set lan0 up
ip link set wan0 up
ip route add 203.0.113.0/24 via 10.200.2.10
ip route add 198.51.100.0/24 via 10.200.2.10
# A router has a default route; the fake-ip pool has no route of its own.
ip route add default via 10.200.2.10
(on client sh -c 'ip link set lo up && ip link set c0 up && ip addr add 10.200.1.10/24 dev c0 && ip addr add 10.200.1.11/24 dev c0 && ip route add default via 10.200.1.254')
(on target sh -c 'ip link set lo up && ip link set t0 up && ip addr add 10.200.2.10/24 dev t0 && ip addr add 203.0.113.10/32 dev lo && ip addr add 198.51.100.10/32 dev lo && ip route add default via 10.200.2.254')
on target sh -c "exec socat TCP4-LISTEN:8090,reuseaddr,fork SYSTEM:'echo \$SOCAT_PEERADDR' >/dev/null 2>&1" &
pids="$pids $!"
on target python3 "$bin/dns.py" serve 203.0.113.10 &
pids="$pids $!"
# Its children outlive it while their connection does; idle ones go after a while.
on target socat -T 20 TCP4-LISTEN:7000,reuseaddr,fork EXEC:cat &
pids="$pids $!"
# Holds a connection open, then once the file it waits for appears says whether the flow still
# goes the way it went: an entry conntrack forgot makes its next packet a first one.
cat >"$work/held.py" <<'EOF'
import os, socket, sys, time
connection = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3)
connection.sendall(b"a\n")
connection.recv(64)
print("open", flush=True)
while not os.path.exists(sys.argv[3]):
    time.sleep(0.1)
try:
    connection.sendall(b"b\n")
    print("forwarded" if connection.recv(64) else "gone", flush=True)
except OSError:
    print("gone", flush=True)
EOF

echo '{"version": 3, "rules": [{"ip_cidr": "192.0.2.99/32"}]}' >"$work/extra.json"
config() {
	capture=$1 more=$2
	cat >"$work/config.yaml" <<EOF
log:
  level: info
inbounds:
  transparent:
    tproxy:
      listen: ":7895"
      auto_nft:
        interfaces: [lan0]
        capture: $capture
        router: true
        dns: true
        exclude: [10.200.1.11]
outbounds:
  direct:
    direct:
  via-wan:
    direct:
    dial:
      bind:
        inet4: 10.200.2.253
rule_sets:
  extra:
    file: $work/extra.json
dns:
  upstreams:
    target:
      udp: 203.0.113.10
  fakeip:
    inet4: 198.18.0.0/15
  listen: [":1053"]
  rules:
    - match:
        query_type: [A, AAAA]
      do: fakeip
  final:
    upstream: target
route:
  rules:
    - match:
        domain_suffix: proxied.example
      to:
        outbound: via-wan
    - match:
        ip_cidr: 198.51.100.10/32
      to:
        outbound: via-wan
    - match:
        rule_set: extra
      to:
        outbound: via-wan
$more
  final:
    outbound: direct
EOF
}
start() {
	: >"$work/log"
	"$OURS_BIN" run -c "${1:-$work/config.yaml}" >>"$work/log" 2>&1 &
	proxy=$!
	for _ in $(seq 50); do
		grep -q "ours started" "$work/log" && return 0
		sleep 0.1
	done
	echo "  FAIL the proxy did not start"
	cat "$work/log"
	failed=1
}
reload() {
	before=$(grep -c "reloaded" "$work/log" || true)
	kill -HUP "$proxy"
	for _ in $(seq 50); do
		[ "$(grep -c "reloaded" "$work/log" || true)" -gt "$before" ] && break
		sleep 0.1
	done
}
set_elements() {
	nft list set inet ours capture4 | tr -d '\n\t' | grep -o 'elements = {[^}]*}' | sed 's/elements = { *//; s/ *}//; s/  */ /g' || true
}
held() {
	for _ in $(seq 30); do
		[ "$(wc -l <"$work/held")" -ge "$1" ] && break
		sleep 0.1
	done
	tail -n 1 "$work/held"
}

echo "auto-nft (ours, rules)"
config rules ""
start
expect_log "the table is written" "auto_nft: table written"
expect "the set holds the fake-ip pool and the address rules" \
	"0.0.0.0/0 . 192.0.2.99 . tcp . 0-65535, 0.0.0.0/0 . 192.0.2.99 . udp . 0-65535, 0.0.0.0/0 . 198.18.0.0/15 . tcp . 0-65535, 0.0.0.0/0 . 198.18.0.0/15 . udp . 0-65535, 0.0.0.0/0 . 198.51.100.10 . tcp . 0-65535, 0.0.0.0/0 . 198.51.100.10 . udp . 0-65535" \
	router set_elements
expect "a destination outside the set is forwarded by the kernel" 10.200.1.10 client sh -c "$(peer 203.0.113.10:8090)"
expect "an address rule's destination reaches the process" 10.200.2.253 client sh -c "$(peer 198.51.100.10:8090)"
fake=$(on client python3 "$bin/dns.py" query 10.200.1.254 a.proxied.example)
case $fake in
198.18.*) echo "  ok   a domain routed to the process gets a fake address" ;;
*)
	echo "  FAIL a domain routed to the process gets a fake address: got '$fake'"
	failed=1
	;;
esac
expect "the fake address reaches the process" 10.200.2.253 client sh -c "$(peer "$fake:8090")"
expect "a domain the kernel carries gets its real address" 203.0.113.10 client python3 "$bin/dns.py" query 10.200.1.254 direct.example
expect "DNS to any server is redirected" 203.0.113.10 client python3 "$bin/dns.py" query 192.0.2.1 direct.example
expect "an excluded source is never captured" 10.200.1.11 client sh -c "$(peer --interface 10.200.1.11 198.51.100.10:8090)"
expect "the router's own flow to the set reaches the process" 10.200.2.253 router sh -c "$(peer 198.51.100.10:8090)"
expect "the router's own flow outside the set is its own" 10.200.2.254 router sh -c "$(peer 203.0.113.10:8090)"
router_fake=$(python3 "$bin/dns.py" query 127.0.0.1 b.proxied.example)
case $router_fake in
198.18.*) echo "  ok   the router's own DNS is redirected" ;;
*)
	echo "  FAIL the router's own DNS is redirected: got '$router_fake'"
	failed=1
	;;
esac
expect "the router's fake address reaches the process" 10.200.2.253 router sh -c "$(peer "$router_fake:8090")"

on client python3 "$work/held.py" 203.0.113.10 7000 "$work/reloaded" >"$work/held" 2>&1 &
pids="$pids $!"
expect "a forwarded flow is held" open router held 1
config rules "    - match:
        ip_cidr: 203.0.113.0/24
      to:
        outbound: via-wan"
reload
expect_log "a reload updates the set" "auto_nft: sets updated"
touch "$work/reloaded"
expect "the flow the set now takes is forgotten" gone router held 2
expect "the new destination reaches the process" 10.200.2.253 client sh -c "$(peer 203.0.113.10:8090)"
config rules ""
reload
expect "a narrower set leaves it to the kernel again" 10.200.1.10 client sh -c "$(peer 203.0.113.10:8090)"

echo '{"version": 3, "rules": [{"ip_cidr": "203.0.113.10/32"}]}' >"$work/extra.json.new"
mv "$work/extra.json.new" "$work/extra.json"
sleep 1.5
expect "a rule-set update reaches the set" 10.200.2.253 client sh -c "$(peer 203.0.113.10:8090)"
echo '{"version": 3, "rules": [{"ip_cidr": "192.0.2.99/32"}]}' >"$work/extra.json.new"
mv "$work/extra.json.new" "$work/extra.json"
sleep 1.5

echo "auto-nft (ours, all)"
config all ""
reload
# The table stays: only what the sets hold differs between the modes.
expect_log "another capture mode replaces the sets" "auto_nft: sets updated: 2 IPv4 and 2 IPv6 elements"
expect "with a domain rule everything reaches the process" 10.200.2.254 client sh -c "$(peer 203.0.113.10:8090)"
expect "an excluded source is still forwarded" 10.200.1.11 client sh -c "$(peer --interface 10.200.1.11 203.0.113.10:8090)"

echo "auto-nft (ours, lifecycle)"
config rules ""
kill -9 "$proxy"
wait "$proxy" 2>/dev/null || true
expect "a table outlives a crash" "table inet ours" router sh -c 'nft list tables | grep ours'
start
expect "a start replaces it" 10.200.2.253 client sh -c "$(peer 198.51.100.10:8090)"
kill "$proxy"
wait "$proxy" 2>/dev/null || true
expect "a stop removes the table" "" router sh -c 'nft list tables | grep ours || true'
expect "and the routing" "" router sh -c 'ip rule list | grep "lookup 100" || true'
expect "the kernel forwards everything again" 10.200.1.10 client sh -c "$(peer 198.51.100.10:8090)"
start
kill -9 "$proxy"
wait "$proxy" 2>/dev/null || true
"$OURS_BIN" auto-nft clean -c "$work/config.yaml"
expect "auto-nft clean removes what a crash left" "" router sh -c 'nft list tables | grep ours; ip rule list | grep "lookup 100"; true'
proxy=""

echo "auto-nft (ours, crash)"
config rules ""
start
kill -9 "$proxy"
wait "$proxy" 2>/dev/null || true
cat >"$work/plain.yaml" <<EOF
inbounds:
  transparent:
    tproxy:
      listen: ":7895"
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF
start "$work/plain.yaml"
expect "a start without auto_nft removes what a crash left" "" router sh -c 'nft list tables | grep ours; ip rule list | grep "lookup 100"; true'
expect "the kernel forwards the client again" 10.200.1.10 client sh -c "$(peer 198.51.100.10:8090)"
expect "ours clean refuses while an instance runs" refused router sh -c '"$OURS_BIN" clean >/dev/null 2>&1 && echo cleaned || echo refused'
kill "$proxy"
wait "$proxy" 2>/dev/null || true
python3 -c 'import socket, time; s = socket.socket(); s.bind(("127.0.0.1", 9099)); s.listen(); time.sleep(600)' &
holder=$!
sleep 0.2
"$OURS_BIN" run -c "$work/config.yaml" --dashboard 127.0.0.1:9099 >>"$work/log" 2>&1 || true
kill $holder
expect "a run that fails after the capture leaves nothing" "" router sh -c 'nft list tables | grep ours; ip rule list | grep "lookup 100"; true'
start
kill -9 "$proxy"
wait "$proxy" 2>/dev/null || true
"$OURS_BIN" clean -c "$work/config.yaml" >>"$work/log" 2>&1 || true
expect "ours clean removes what a crash left" "" router sh -c 'nft list tables | grep ours; ip rule list | grep "lookup 100"; true'
proxy=""
# Table 100 is a common choice for a tproxy route of the host's own, as the Docker stand has it.
ip route add local 0.0.0.0/0 dev lo table 100
start "$work/plain.yaml"
expect "a start leaves a route of table 100 it did not write" 1 router sh -c 'ip route show table 100 | grep -c "^local default dev lo"'
kill "$proxy"
wait "$proxy" 2>/dev/null || true
proxy=""
ip route del local 0.0.0.0/0 dev lo table 100

cleanup
trap - EXIT
exit $failed
