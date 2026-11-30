#!/bin/sh
# Inbounds that listen in another network namespace (`listener.netns`), rootless: the proxy runs
# in this namespace, its mixed, socks and direct inbounds listen in `client`, and the target is
# here, which `client` cannot reach on its own. TCP through mixed, UDP through a SOCKS associate
# and through direct, and nothing listening here. Then a WireGuard endpoint whose peer is reached
# only through another outbound (`dial.detour`, ours only): the detour is a SOCKS outbound to a
# socks inbound of the same process, so the handshake and the data are seen passing it.
#
#   tests/e2e/netns/inbound.sh [ours] [sing-box]
#
# OURS_BIN may name an already built binary; SING_BOX names sing-box 1.14 (skipped when unset).
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
if [ "${OURS_NETNS_INSIDE:-}" != 1 ]; then
	if [ -z "${OURS_BIN:-}" ]; then
		cargo build -q -p ours
		OURS_BIN=${CARGO_TARGET_DIR:-$root/target}/debug/ours
	fi
	export OURS_BIN OURS_NETNS_INSIDE=1
	exec unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc sh ${OURS_TRACE:+-x} "$0" "$@"
fi

work=$(mktemp -d)
pids=""
proxy=""
failed=0
cleanup() {
	kill $proxy $pids 2>/dev/null || true
	wait 2>/dev/null || true
	[ $failed = 0 ] || cp "$work"/*.log "${TMPDIR:-/tmp}/" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

expect() {
	name=$1 want=$2
	shift 2
	if got=$("$@" 2>&1) && [ "$got" = "$want" ]; then
		echo "  ok   $name"
	else
		echo "  FAIL $name: want '$want', got '$got'"
		failed=1
	fi
}
expect_log() {
	if grep -qF -- "$3" "$2"; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: no '$3' in $(basename "$2")"
		failed=1
	fi
}
# Waits for a TCP port to listen in the namespace of pid $1 (`self` for this one).
wait_port() {
	for _ in $(seq 50); do
		if [ "$1" = self ]; then ss -Hltn | grep -q ":$2 " && return 0; else nsenter -t "$1" -n ss -Hltn | grep -q ":$2 " && return 0; fi
		sleep 0.1
	done
	return 1
}

ip link set lo up
unshare --net sleep 3600 >/dev/null 2>&1 &
client=$!
pids="$pids $client"
sleep 0.2
on_client() { nsenter -t "$client" -n "$@"; }
on_client ip link set lo up
netns=/proc/$client/ns/net

mkdir -p "$work/www"
echo ok >"$work/www/index.html"
(cd "$work/www" && exec python3 -m http.server --bind 127.0.0.1 8080) >/dev/null 2>&1 &
pids="$pids $!"
socat -T 10 UDP4-LISTEN:9000,bind=127.0.0.1,reuseaddr,fork EXEC:cat >/dev/null 2>&1 &
pids="$pids $!"
wait_port self 8080

ours_config() {
	cat <<EOF
log:
  level: debug
inbounds:
  mixed-in:
    mixed:
      listen: 127.0.0.1:1080
    listener:
      netns: $netns
  socks-in:
    socks:
      listen: 127.0.0.1:1081
      users:
        - username: u
          password: p
    listener:
      netns: $netns
  direct-in:
    direct:
      listen: 127.0.0.1:5353
      override: 127.0.0.1:9000
    listener:
      netns: $netns
  direct-tcp:
    direct:
      listen: 127.0.0.1:5354
      override: 127.0.0.1:8080
      network: tcp
    listener:
      netns: $netns
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF
}

singbox_config() {
	cat <<EOF
{
  "log": {"level": "debug"},
  "inbounds": [
    {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1080, "netns": "$netns"},
    {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1081, "netns": "$netns", "users": [{"username": "u", "password": "p"}]},
    {"type": "direct", "tag": "direct-in", "listen": "127.0.0.1", "listen_port": 5353, "netns": "$netns", "override_address": "127.0.0.1", "override_port": 9000},
    {"type": "direct", "tag": "direct-tcp", "listen": "127.0.0.1", "listen_port": 5354, "netns": "$netns", "override_address": "127.0.0.1", "override_port": 8080, "network": "tcp"}
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
EOF
}

check_netns() {
	impl=$1
	wait_port "$client" 1080 || { echo "  FAIL $impl: nothing listens in the namespace"; failed=1; return; }
	expect "$impl: TCP through mixed in the namespace" ok on_client curl -fsS --max-time 5 --socks5 127.0.0.1:1080 http://127.0.0.1:8080/
	expect "$impl: UDP through a SOCKS associate in the namespace" echoed on_client python3 "$root/tests/e2e/bin/socks5udp.py" 127.0.0.1 1081 u p 127.0.0.1 9000 70696e67
	expect "$impl: UDP through direct in the namespace" ping on_client sh -c 'printf ping | socat -T2 - UDP4:127.0.0.1:5353'
	expect "$impl: TCP through direct in the namespace" ok on_client curl -fsS --max-time 5 http://127.0.0.1:5354/
	expect "$impl: nothing listens here" none sh -c 'ss -Hltnu | grep -E ":(1080|1081|5353|5354) " || echo none'
}

for impl in "${@:-ours sing-box}"; do
	for impl in $impl; do
		case $impl in
		ours)
			ours_config >"$work/ours.yaml"
			"$OURS_BIN" run -c "$work/ours.yaml" >"$work/ours.log" 2>&1 &
			;;
		sing-box)
			[ -x "${SING_BOX:-}" ] || { echo "  skip sing-box: SING_BOX is not set"; continue; }
			singbox_config >"$work/sing-box.json"
			"$SING_BOX" run -c "$work/sing-box.json" >"$work/sing-box.log" 2>&1 &
			;;
		*) echo "unknown implementation: $impl" >&2; exit 2 ;;
		esac
		proxy=$!
		check_netns "$impl"
		kill "$proxy"
		wait "$proxy" 2>/dev/null || true
		proxy=""
	done
done

# WireGuard through a detour: ours here, a WireGuard peer (ours too) in `peer`, which also holds
# the target. Only the detour's SOCKS hop knows the peer's address.
case " ${*:-ours} " in *" ours "*) ;; *) exit $failed ;; esac
unshare --net sleep 3600 >/dev/null 2>&1 &
peer=$!
pids="$pids $peer"
sleep 0.2
on_peer() { nsenter -t "$peer" -n "$@"; }
ip link add v0 type veth peer name v1 netns "$peer"
ip addr add 192.0.2.1/24 dev v0
ip link set v0 up
on_peer sh -c 'ip link set lo up && ip addr add 192.0.2.2/24 dev v1 && ip link set v1 up && ip addr add 203.0.113.20/32 dev lo'
on_peer sh -c "cd '$work/www' && exec python3 -m http.server --bind 203.0.113.20 8080" >/dev/null 2>&1 &
pids="$pids $!"
wait_port "$peer" 8080

key() { python3 -c 'import base64,os; print(base64.b64encode(os.urandom(32)).decode())'; }
public() { echo "$1" | wg pubkey; }
ours_key=$(key)
peer_key=$(key)

cat >"$work/wg.yaml" <<EOF
log:
  level: debug
inbounds:
  socks-in:
    socks:
      listen: 127.0.0.1:1090
  relay:
    socks:
      listen: 127.0.0.1:1091
endpoints:
  wg:
    wireguard:
      address: [10.91.0.1/24]
      private_key: $ours_key
      peers:
        - address: 192.0.2.2
          port: 51820
          public_key: $(public "$peer_key")
          allowed_ips: [10.91.0.2/32, 203.0.113.20/32]
    dial:
      detour: via
outbounds:
  via:
    socks:
      server: 127.0.0.1:1091
  direct:
    direct:
route:
  rules:
    - match:
        inbound: relay
      to:
        outbound: direct
  final:
    outbound: wg
EOF
cat >"$work/peer.yaml" <<EOF
log:
  level: debug
endpoints:
  wg:
    wireguard:
      address: [10.91.0.2/24]
      private_key: $peer_key
      listen_port: 51820
      listen: all
      peers:
        - public_key: $(public "$ours_key")
          allowed_ips: [10.91.0.1/32]
outbounds:
  direct:
    direct:
route:
  rules:
    - match:
        inbound: wg
      to:
        outbound: direct
  final:
    outbound: direct
EOF
mount -t tmpfs tmpfs /var/run 2>/dev/null || true
on_peer "$OURS_BIN" run -c "$work/peer.yaml" >"$work/peer.log" 2>&1 &
pids="$pids $!"
"$OURS_BIN" run -c "$work/wg.yaml" >"$work/wg.log" 2>&1 &
proxy=$!
wait_port self 1090
sleep 1
expect "ours: TCP through a WireGuard peer behind a detour" ok curl -fsS --max-time 10 --socks5 127.0.0.1:1090 http://203.0.113.20:8080/
expect_log "ours: the endpoint reaches its peers through the detour" "$work/wg.log" "endpoint/wireguard[wg]: peers through outbound via"
expect "ours: the datagrams went through the SOCKS hop" yes sh -c "grep 'inbound/socks\[relay\]: inbound packet connection from' '$work/wg.log' | grep -q 'to 192.0.2.2:51820' && echo yes"
expect "ours: the endpoint listens on no port of its own" none sh -c 'ss -Hlun | grep -E "(0.0.0.0|\*|\[::\]):51820 " || echo none'
exit $failed
