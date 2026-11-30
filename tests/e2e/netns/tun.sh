#!/bin/sh
# The tun inbound end to end, rootless: client -> router (the proxy, a tun inbound with
# auto_route, then auto_redirect; then the redirect inbound behind an nft redirect) -> target, each in a network namespace of a user namespace of
# its own. Needs nft, ip, curl, socat and python3.
#
#   tests/e2e/netns/tun.sh                     PROXY=ours; OURS_BIN may name a built binary
#   PROXY=sing-box SING_BOX_BIN=... tests/e2e/netns/tun.sh   the reference, sing-box 1.14
#
# The target answers on tcp/8090 and udp/9000 with the address a flow came from: 10.200.2.253
# ([fd00:0002:…:0253] as socat prints it) means the process carried it through the `via-wan` outbound, bound to that
# address; 10.200.2.254 that it went through the plain direct outbound.
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
PROXY=${PROXY:-ours}
if [ "${OURS_TUN_INSIDE:-}" != 1 ]; then
	case $PROXY in
	ours)
		if [ -z "${OURS_BIN:-}" ]; then
			cargo build -q -p ours
			OURS_BIN=${CARGO_TARGET_DIR:-$root/target}/debug/ours
		fi
		export OURS_BIN
		;;
	sing-box) [ -n "${SING_BOX_BIN:-}" ] || { echo "SING_BOX_BIN names the sing-box binary" >&2; exit 2; } ;;
	*) echo "unknown PROXY: $PROXY" >&2; exit 2 ;;
	esac
	export PROXY OURS_TUN_INSIDE=1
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
	[ $failed = 0 ] || cp "$work/log" "${TMPDIR:-/tmp}/tun-e2e-$PROXY.log" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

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

peer() {
	echo "curl --http0.9 -fsS --max-time 3 $* 2>/dev/null || echo failed"
}

udp_peer() {
	echo "python3 $work/udp_ask.py $1 $2"
}

ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv6.conf.all.forwarding=1
namespace client
namespace target
sleep 0.2
ip link add lan0 type veth peer name c0 netns "$client"
ip link add wan0 type veth peer name t0 netns "$target"
ip addr add 10.200.1.254/24 dev lan0
ip -6 addr add fd00:1::254/64 dev lan0 nodad
ip addr add 10.200.2.254/24 dev wan0
ip addr add 10.200.2.253/24 dev wan0
ip -6 addr add fd00:2::254/64 dev wan0 nodad
ip -6 addr add fd00:2::253/64 dev wan0 nodad
ip link set lan0 up
ip link set wan0 up
ip route add default via 10.200.2.10
ip -6 route add default via fd00:2::10
(on client sh -c 'ip link set lo up && ip link set c0 up && ip addr add 10.200.1.10/24 dev c0 && ip -6 addr add fd00:1::10/64 dev c0 nodad && ip route add default via 10.200.1.254 && ip -6 route add default via fd00:1::254')
(on target sh -c 'ip link set lo up && ip link set t0 up && ip addr add 10.200.2.10/24 dev t0 && ip -6 addr add fd00:2::10/64 dev t0 nodad && ip addr add 203.0.113.10/32 dev lo && ip addr add 198.51.100.10/32 dev lo && ip -6 addr add 2001:db8::10/128 dev lo && ip route add default via 10.200.2.254 && ip -6 route add default via fd00:2::254')
on target sh -c "exec socat TCP4-LISTEN:8090,reuseaddr,fork SYSTEM:'echo \$SOCAT_PEERADDR' >/dev/null 2>&1" &
pids="$pids $!"
on target sh -c "exec socat TCP6-LISTEN:8090,ipv6only=1,reuseaddr,fork SYSTEM:'echo \$SOCAT_PEERADDR' >/dev/null 2>&1" &
pids="$pids $!"
cat >"$work/udp_peer.py" <<'EOF'
import socket
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("0.0.0.0", 9000))
while True:
    _, peer = server.recvfrom(2048)
    server.sendto(peer[0].encode() + b"\n", peer)
EOF
cat >"$work/udp_ask.py" <<'EOF'
import socket, sys
client = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
client.settimeout(3)
client.sendto(b"ping", (sys.argv[1], int(sys.argv[2])))
try:
    print(client.recv(2048).decode().strip())
except OSError:
    print("failed")
EOF
on target python3 "$work/udp_peer.py" &
pids="$pids $!"
on target python3 "$bin/dns.py" serve 203.0.113.10 &
pids="$pids $!"
# The router's own service, which a connection to the loopback address reaches.
socat TCP4-LISTEN:8091,reuseaddr,fork SYSTEM:'echo $SOCAT_PEERADDR' >/dev/null 2>&1 &
pids="$pids $!"

config() {
	redirect=$1 mtu=${2:-9000}
	case $PROXY in
	ours)
		cat >"$work/config.yaml" <<EOF
log:
  level: info
inbounds:
  tun-in:
    tun:
      interface_name: tun0
      address: [172.19.0.1/30, "fdfe:dcba:9876::1/126"]
      auto_route: true
      auto_redirect: $redirect
      strict_route: true
      mtu: $mtu
      loopback_address: [10.7.0.1]
outbounds:
  direct:
    direct:
  via-wan:
    direct:
    dial:
      bind:
        inet4: 10.200.2.253
        inet6: "fd00:2::253"
dns:
  upstreams:
    target:
      udp: 203.0.113.10
  final:
    upstream: target
route:
  auto_detect_interface: true
  rules:
    - match:
        ip_cidr: [203.0.113.0/24, "2001:db8::/32"]
      to:
        outbound: via-wan
  final:
    outbound: direct
EOF
		;;
	sing-box)
		cat >"$work/config.json" <<EOF
{
  "log": { "level": "info" },
  "dns": { "servers": [{ "type": "udp", "tag": "target", "server": "203.0.113.10" }] },
  "inbounds": [
    { "type": "tun", "tag": "tun-in", "interface_name": "tun0", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
      "auto_route": true, "auto_redirect": $redirect, "strict_route": true, "mtu": $mtu,
      "loopback_address": ["10.7.0.1"] }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" },
    { "type": "direct", "tag": "via-wan", "inet4_bind_address": "10.200.2.253", "inet6_bind_address": "fd00:2::253" }
  ],
  "route": {
    "auto_detect_interface": true,
    "rules": [{ "ip_cidr": ["203.0.113.0/24", "2001:db8::/32"], "outbound": "via-wan" }],
    "final": "direct"
  }
}
EOF
		;;
	esac
}

redirect_config() {
	case $PROXY in
	ours)
		cat >"$work/config.yaml" <<EOF
log:
  level: info
inbounds:
  redirect-in:
    redirect:
      listen: ":7896"
outbounds:
  direct:
    direct:
  via-wan:
    direct:
    dial:
      bind:
        inet4: 10.200.2.253
        inet6: "fd00:2::253"
route:
  rules:
    - match:
        ip_cidr: [203.0.113.0/24, "2001:db8::/32"]
      to:
        outbound: via-wan
  final:
    outbound: direct
EOF
		;;
	sing-box)
		cat >"$work/config.json" <<EOF
{
  "log": { "level": "info" },
  "inbounds": [{ "type": "redirect", "tag": "redirect-in", "listen": "::", "listen_port": 7896 }],
  "outbounds": [
    { "type": "direct", "tag": "direct" },
    { "type": "direct", "tag": "via-wan", "inet4_bind_address": "10.200.2.253", "inet6_bind_address": "fd00:2::253" }
  ],
  "route": { "rules": [{ "ip_cidr": ["203.0.113.0/24", "2001:db8::/32"], "outbound": "via-wan" }], "final": "direct" }
}
EOF
		;;
	esac
}

start() {
	: >"$work/log"
	case $PROXY in
	ours) "$OURS_BIN" run -c "$work/config.yaml" >>"$work/log" 2>&1 & ;;
	sing-box) "$SING_BOX_BIN" run -c "$work/config.json" >>"$work/log" 2>&1 & ;;
	esac
	proxy=$!
	for _ in $(seq 50); do
		grep -q " started" "$work/log" && { [ "${1:-}" = notun ] || ip link show tun0 >/dev/null 2>&1; } && return 0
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
		[ "$(grep -c "reloaded" "$work/log" || true)" -gt "$before" ] && return 0
		sleep 0.1
	done
	echo "  FAIL the proxy did not reload"
	failed=1
}

stop() {
	kill "$proxy"
	wait "$proxy" 2>/dev/null || true
	proxy=""
}

checks() {
	expect "the router's own TCP goes through the tun" 10.200.2.253 router sh -c "$(peer 203.0.113.10:8090)"
	expect "a client's TCP goes through the tun" 10.200.2.253 client sh -c "$(peer 203.0.113.10:8090)"
	expect "a client's TCP outside the rules leaves by the default" 10.200.2.254 client sh -c "$(peer 198.51.100.10:8090)"
	expect "a client's UDP goes through the tun" 10.200.2.253 client sh -c "$(udp_peer 203.0.113.10 9000)"
	expect "the router's own UDP goes through the tun" 10.200.2.253 router sh -c "$(udp_peer 203.0.113.10 9000)"
	expect "a client's IPv6 TCP goes through the tun" "[fd00:0002:0000:0000:0000:0000:0000:0253]" client sh -c "$(peer -g "http://[2001:db8::10]:8090/")"
	expect "DNS to the tun's server is answered by the process" 203.0.113.10 client python3 "$bin/dns.py" query 172.19.0.2 a.example
	expect "DNS over TCP to the tun's server too" 203.0.113.10 client python3 "$bin/dns.py" query 172.19.0.2 a.example tcp
	expect "TCP to the loopback address connects back to the router" 10.7.0.1 router sh -c "$(peer 10.7.0.1:8091)"
}

echo "tun ($PROXY, auto_route)"
config false
start
checks
expect "the device's routes are in table 2022" "default dev tun0" router sh -c 'ip route show table 2022 | grep -o "^default.*dev tun0" | sed "s/ via [^ ]*//"'
if [ "$PROXY" = ours ]; then
	config false 8000
	reload
	expect "a reload that changes the inbound keeps the device" "mtu 8000" router sh -c 'ip link show tun0 | grep -o "mtu [0-9]*"'
	expect "and its routing" 10.200.2.253 client sh -c "$(peer 203.0.113.10:8090)"
	expect "and its rules" 1 router sh -c 'ip rule list | grep -c "not from all iif lo lookup 2022"'
fi
stop
expect "a stop removes the rules" "" router sh -c 'ip rule list | grep 2022 || true'

echo "tun ($PROXY, auto_redirect)"
config true
start
checks
expect "DNS to any server is redirected to the process" 203.0.113.10 client python3 "$bin/dns.py" query 192.0.2.53 a.example
if [ "$PROXY" = ours ]; then
	config true 8000
	reload
	expect "a reload that changes the inbound keeps the table" 10.200.2.253 router sh -c "$(peer 203.0.113.10:8090)"
	expect "and the redirect of the clients" 10.200.2.253 client sh -c "$(peer 203.0.113.10:8090)"
	expect "and one local route rule" 1 router sh -c 'ip rule list | grep -c "^1:"'
fi
stop
expect "a stop removes the table" "" router sh -c 'nft list tables'
expect "and the rules" "" router sh -c 'ip rule list | grep -E "2022|lookup [0-9]{4,}" || true'

if [ "$PROXY" = ours ]; then
	# sing-box leaves its tables after SIGKILL too; ours removes what a stopped process left.
	echo "tun (ours, crash)"
	config true
	start
	kill -9 "$proxy"
	wait "$proxy" 2>/dev/null || true
	proxy=""
	expect "a crash leaves the redirect table" "table inet ours-tun" router sh -c 'nft list tables'
	expect "and the router's TCP redirected to nothing" failed router sh -c "$(peer 203.0.113.10:8090)"
	config false
	start
	expect "a start without auto_redirect removes the table" "" router sh -c 'nft list tables'
	expect "and the local route rule" "" router sh -c 'ip rule list | grep "^1:" || true'
	expect "the router's own TCP goes through the tun again" 10.200.2.253 router sh -c "$(peer 203.0.113.10:8090)"
	expect "ours clean refuses while an instance runs" refused router sh -c '"$OURS_BIN" clean >/dev/null 2>&1 && echo cleaned || echo refused'
	stop
	config true
	start
	kill -9 "$proxy"
	wait "$proxy" 2>/dev/null || true
	proxy=""
	"$OURS_BIN" clean -c "$work/config.yaml" >>"$work/log" 2>&1 || true
	expect "ours clean removes what a crash left" "" router sh -c 'nft list tables; ip rule list | grep -E "2022|lookup [0-9]{4,}|^1:"; true'
	expect "the router's TCP leaves by the default again" 10.200.2.254 router sh -c "$(peer 203.0.113.10:8090)"
fi

echo "redirect ($PROXY)"
nft -f - <<'EOF'
table inet e2e-redirect {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "lan0" meta l4proto tcp redirect to :7896
	}
}
EOF
redirect_config
start notun
expect "a redirected connection reaches its original destination" 10.200.2.253 client sh -c "$(peer 203.0.113.10:8090)"
expect "an IPv6 one too" "[fd00:0002:0000:0000:0000:0000:0000:0253]" client sh -c "$(peer -g "http://[2001:db8::10]:8090/")"
expect "a direct one leaves by the default" 10.200.2.254 client sh -c "$(peer 198.51.100.10:8090)"
stop
nft delete table inet e2e-redirect

cleanup
trap - EXIT
exit $failed
