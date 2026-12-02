#!/bin/sh
# The wireguard endpoint against other WireGuard implementations, rootless: ours in this network
# namespace, the peer in another, each of a user namespace of its own. For every peer: a
# handshake, data both ways through a connection ours dials (socks inbound -> endpoint), the same
# for one the peer opens towards an address behind ours (endpoint -> direct), UDP both ways, and
# a new handshake after the peer restarts. The peer `ours` is ours in userspace mode.
#
#   tests/e2e/netns/wireguard.sh [kernel] [wireguard-go] [sing-box] [ours] [amneziawg-go]
#
# OURS_BIN may name an already built binary; WIREGUARD_GO, SING_BOX and AMNEZIAWG_GO name the
# peers' binaries (a peer whose binary is missing is skipped). `kernel` needs the wireguard
# module and `wg`. OURS_WG_MODE is the endpoint's mode (default userspace). In kernel mode the
# interface is checked, a reload changes its peers in place, and the interface, its nftables
# table and rules must be gone once ours stops; auto must log what it chose.
# OURS_WG_AWG gives both sides AmneziaWG parameters: `v1` (junk, S1-S2, H1-H4), `v2` (also S3-S4,
# H ranges, I1-I5) or `v3` (also header protection, content padding, random trailers, no
# cookies, timers and keepalive ranges; rekey after 20-30 s); `1` is `v1` with an H range. Ours
# then also restarts and opens first, so that it starts the handshake. The peer `ours` runs in
# OURS_WG_PEER_MODE, kernel by default with AWG (the amneziawg module), else userspace.
# OURS_WG_REKEY=1 also keeps a flow running past the rekey time (two minutes) of the session.
# OURS_WG_CIPHERS is ours' `ciphers` list (comma-separated), OURS_WG_PEER_CIPHERS the peer's:
# amneziawg-go then has to be janeblower's feat/aes-gcm build, and the peer `ours` runs in
# userspace. OURS_WG_CIPHER is the cipher the sessions must agree on, as ours logs it and the
# peer reports it: `A` both ways, `A/B` A when the peer initiates and B when ours does, or `none`
# when no handshake may succeed. Ours then also restarts and opens first, so that it initiates.
# OURS_WG_V6=1 gives the tunnel IPv6 addresses next to the IPv4 ones and checks TCP and UDP over
# IPv6 inside it both ways (the peers still talk over IPv4).
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
if [ "${OURS_WG_INSIDE:-}" != 1 ]; then
	if [ -z "${OURS_BIN:-}" ]; then
		cargo build -q -p ours
		OURS_BIN=${CARGO_TARGET_DIR:-$root/target}/debug/ours
	fi
	export OURS_BIN OURS_WG_INSIDE=1
	exec unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc sh ${OURS_TRACE:+-x} "$0" "$@"
fi

work=$(mktemp -d)
pids=""
ours=""
peer_pid=""
failed=0
cleanup() {
	kill $ours $peer_pid $pids 2>/dev/null || true
	wait 2>/dev/null || true
	[ $failed = 0 ] || cp "$work"/*.log "${TMPDIR:-/tmp}/" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
# wg talks to wireguard-go through a socket there.
mount -t tmpfs tmpfs /var/run 2>/dev/null || true
mkdir -p /var/run/wireguard

unshare --net sleep 3600 >/dev/null 2>&1 &
peer=$!
pids="$pids $peer"
sleep 0.2
on_peer() { nsenter -t "$peer" -n "$@"; }
# What peers open goes to a host behind ours, not to ours' own addresses, which a kernel
# interface delivers to the host itself.
unshare --net sleep 3600 >/dev/null 2>&1 &
far=$!
pids="$pids $far"
sleep 0.2
on_far() { nsenter -t "$far" -n "$@"; }
# Runs a peer in the background with its own pid, to stop it by.
spawn_peer() {
	log=$1
	shift
	nsenter -t "$peer" -n "$@" >"$log" 2>&1 &
	peer_pid=$!
}

ip link set lo up
ip link add v0 type veth peer name v1 netns "$peer"
ip addr add 192.0.2.1/24 dev v0
ip link set v0 up
ip link add v2 type veth peer name v3 netns "$far"
ip addr add 192.0.3.1/24 dev v2
ip link set v2 up
ip route add 203.0.113.0/24 via 192.0.3.2
on_far sh -c 'ip link set lo up && ip addr add 192.0.3.2/24 dev v3 && ip link set v3 up && ip addr add 203.0.113.10/32 dev lo && ip route add default via 192.0.3.1'
# sing-box looks for the default route's interface to dial from.
on_peer sh -c 'ip link set lo up && ip addr add 192.0.2.2/24 dev v1 && ip link set v1 up && ip addr add 198.51.100.10/32 dev lo && ip route add default via 192.0.2.1'
v6=${OURS_WG_V6:-}
# The tunnel's addresses and what each side routes into it: ours, the peer (comma-separated).
ours_addresses=10.90.0.1/24
peer_address6=""
ours_allowed=10.90.0.0/24,198.51.100.0/24,192.0.2.1/32
peer_allowed=10.90.0.1/32,203.0.113.0/24
if [ "$v6" = 1 ]; then
	ip addr add fd00:3::1/64 dev v2 nodad
	ip -6 route add 2001:db8:3::/64 via fd00:3::2
	on_far sh -c 'ip addr add fd00:3::2/64 dev v3 nodad && ip addr add 2001:db8:3::10/128 dev lo && ip -6 route add default via fd00:3::1'
	on_peer ip addr add 2001:db8:1::10/128 dev lo
	ours_addresses=$ours_addresses,fd90::1/64
	peer_address6=fd90::2/64
	ours_allowed=$ours_allowed,fd90::/64,2001:db8:1::/64
	peer_allowed=$peer_allowed,fd90::1/128,2001:db8:3::/64
fi
yaml() { echo "$1" | sed 's/,/, /g'; }
json() { echo "\"$1\"" | sed 's/,/", "/g'; }
# The peer's own interface: its IPv6 address and the route to what is behind ours.
peer_link6() { [ -z "$peer_address6" ] || echo " && ip addr replace $peer_address6 dev wg0 nodad && ip -6 route replace 2001:db8:3::/64 dev wg0"; }

# GET /blob is 20 MB of a fixed pattern; POST answers the SHA-256 of what it got.
cat >"$work/server.py" <<'EOF'
import hashlib, http.server, socket, sys
BLOB = bytes(range(256)) * (20 * 4096)
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", str(len(BLOB))); self.end_headers(); self.wfile.write(BLOB)
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        digest = hashlib.sha256(body).hexdigest().encode()
        self.send_response(200); self.send_header("Content-Length", str(len(digest))); self.end_headers(); self.wfile.write(digest)
    def log_message(self, *args): pass
class Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
Server((sys.argv[1], 8080), Handler).serve_forever()
EOF
python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256)) * (20 * 4096))' >"$work/blob"
blob_sha=$(sha256sum "$work/blob" | cut -d' ' -f1)
nsenter -t "$far" -n python3 -I "$work/server.py" 203.0.113.10 &
pids="$pids $!"
nsenter -t "$far" -n socat UDP4-RECVFROM:7001,bind=203.0.113.10,fork EXEC:cat &
pids="$pids $!"
# nsenter itself in the background, not a function's subshell: the pid is the server's.
nsenter -t "$peer" -n python3 -I "$work/server.py" 198.51.100.10 &
pids="$pids $!"
nsenter -t "$peer" -n socat UDP4-RECVFROM:7001,bind=198.51.100.10,fork EXEC:cat &
pids="$pids $!"
# A banner the server sends first, to a client that sends nothing.
for side in "$far=203.0.113.10" "$peer=198.51.100.10"; do
	nsenter -t "${side%%=*}" -n socat TCP4-LISTEN:2222,bind="${side#*=}",reuseaddr,fork SYSTEM:'echo banner' &
	pids="$pids $!"
done
# The same on ours' own host address, which the peer `ours` dials back to.
socat TCP4-LISTEN:2222,bind=192.0.2.1,reuseaddr,fork SYSTEM:'echo banner' &
pids="$pids $!"
if [ "$v6" = 1 ]; then
	for side in "$far=2001:db8:3::10" "$peer=2001:db8:1::10"; do
		nsenter -t "${side%%=*}" -n python3 -I "$work/server.py" "${side#*=}" &
		pids="$pids $!"
		nsenter -t "${side%%=*}" -n socat UDP6-RECVFROM:7001,bind="[${side#*=}]",fork EXEC:cat &
		pids="$pids $!"
	done
fi

key() { python3 -c 'import base64,os; print(base64.b64encode(os.urandom(32)).decode())'; }
public() { echo "$1" | wg pubkey; }
ours_key=$(key)
peer_key=$(key)
psk=$(key)
ours_pub=$(public "$ours_key")
peer_pub=$(public "$peer_key")

mode=${OURS_WG_MODE:-userspace}
want_kind=wireguard
peer_mode=userspace
awg=""
# What amneziawg-go is given over its UAPI for the same parameters; it knows no <c>.
awg_uapi=""
peer_keepalive=""
rekey_secs=140
hp_key=$(python3 -c 'import os; print(os.urandom(32).hex())')
case ${OURS_WG_AWG:-} in
"") ;;
1)
	awg="      awg: {jc: 3, jmin: 40, jmax: 70, s1: 15, s2: 18, h1: '1000-1100', h2: 2000, h3: 3000, h4: '4000-4100', i1: '<b 0xc0ffee><r 16>'}"
	awg_uapi="jc=3 jmin=40 jmax=70 s1=15 s2=18 h1=1000-1100 h2=2000 h3=3000 h4=4000-4100 i1=<b~0xc0ffee><r~16>"
	;;
v1)
	awg="      awg: {jc: 3, jmin: 40, jmax: 70, s1: 15, s2: 18, h1: 1001, h2: 2002, h3: 3003, h4: 4004}"
	awg_uapi="jc=3 jmin=40 jmax=70 s1=15 s2=18 h1=1001 h2=2002 h3=3003 h4=4004"
	;;
v2)
	awg="      awg: {jc: 4, jmin: 40, jmax: 90, s1: 15, s2: 18, s3: 20, s4: 23, h1: '1000-1100', h2: '2000-2100', h3: '3000-3100', h4: '4000-4100', i1: '<b 0xc0ffee><r 16>', i2: '<t><rc 10><rd 5>'}"
	awg_uapi="jc=4 jmin=40 jmax=90 s1=15 s2=18 s3=20 s4=23 h1=1000-1100 h2=2000-2100 h3=3000-3100 h4=4000-4100 i1=<b~0xc0ffee><r~16> i2=<t><rc~10><rd~5>"
	;;
v3)
	awg="      awg: {jc: 4, jmin: 40, jmax: 90, s1: 15, s2: 18, s3: 20, s4: 24, h1: '1000-1100', h2: '2000-2100', h3: '3000-3100', h4: '4000-4100', i1: '<b 0xc0ffee><r 16>', i2: '<t><rc 10><rd 5>', i3: '<c><b 0x0102>', header_protection_key: $hp_key, content_padding_addition: '0-64', random_trailers: true, disable_cookies: true, rekey_after_time: '20-30', keepalive_timeout: '8-12'}"
	awg_uapi="jc=4 jmin=40 jmax=90 s1=15 s2=18 s3=20 s4=24 h1=1000-1100 h2=2000-2100 h3=3000-3100 h4=4000-4100 i1=<b~0xc0ffee><r~16> i2=<t><rc~10><rd~5> header_protection_key=$hp_key content_padding_addition=0-64 random_trailers=true disable_cookies=true rekey_after_time=20-30 keepalive_timeout=8-12"
	peer_keepalive="          persistent_keepalive_interval: '20-25'"
	rekey_secs=70
	;;
*) echo "OURS_WG_AWG: v1, v2, v3 or 1" >&2; exit 2 ;;
esac
if [ -n "$awg" ]; then
	want_kind=amneziawg
	peer_mode=${OURS_WG_PEER_MODE:-kernel}
fi
yaml_list() { [ -z "$2" ] || echo "      ciphers: [$(echo "$2" | sed 's/,/, /g')]"; }
ciphers=$(yaml_list ours "${OURS_WG_CIPHERS:-}")
peer_ciphers=$(yaml_list peer "${OURS_WG_PEER_CIPHERS:-}")
want_cipher=${OURS_WG_CIPHER:-}
[ -z "${OURS_WG_PEER_CIPHERS:-}" ] || peer_mode=userspace
# Whether the list asks for more than the kernel modules speak.
negotiates() { [ -n "$1" ] && [ "$1" != chacha20-poly1305 ]; }
# $1: more of the peer, $2: more peers; for the reload.
ours_config() {
	cat <<EOF
log:
  level: debug
inbounds:
  socks-in:
    socks:
      listen: 127.0.0.1:1080
endpoints:
  wg:
    wireguard:
      mode: $mode
      address: [$(yaml $ours_addresses)]
      private_key: $ours_key
      listen_port: 51820
$awg
$ciphers
      peers:
        - address: 192.0.2.2
          port: 51820
          public_key: $peer_pub
          pre_shared_key: $psk
          allowed_ips: [$(yaml $ours_allowed)]
$peer_keepalive
$1
$2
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
    outbound: wg
EOF
}
ours_config "" "" >"$work/ours.yaml"

expect() {
	name=$1 want=$2
	shift 2
	if got=$("$@" 2>&1) && [ "$got" = "$want" ]; then
		echo "  ok   $name"
	else
		echo "  FAIL $name: want '$want', got '$(echo "$got" | tail -c 200)'"
		failed=1
	fi
}

download() { "$@" -fsS --max-time 20 http://"$target":8080/blob | sha256sum | cut -d' ' -f1; }
upload() { "$@" -fsS --max-time 20 --data-binary @"$work/blob" http://"$target":8080/; }
banner() { sleep 2 | "$@" -sS --max-time 3 telnet://"$target":2222; }
udp_echo() { echo "$2" | "$1" socat -T 3 - UDP4:"$target":7001${3:+,bind=$3}; }
udp6_echo() { echo "$2" | "$1" socat -T 3 - UDP6:"$target":7001${3:+,bind=[$3]}; }

# Each peer: start it in the peer namespace; `peer_curl` opens what the peer itself sends
# through the tunnel.
start_kernel() {
	echo "$peer_key" >"$work/peer.key"
	echo "$psk" >"$work/psk"
	on_peer sh -c "ip link add wg0 type wireguard && wg set wg0 private-key $work/peer.key listen-port 51820 peer $ours_pub preshared-key $work/psk allowed-ips $peer_allowed endpoint 192.0.2.1:51820 && ip addr add 10.90.0.2/24 dev wg0 && ip link set wg0 up && ip route add 203.0.113.0/24 dev wg0$(peer_link6)"
}
stop_kernel() { on_peer ip link del wg0; }
start_wireguard_go() {
	echo "$peer_key" >"$work/peer.key"
	echo "$psk" >"$work/psk"
	spawn_peer "$work/wireguard-go.log" env WG_PROCESS_FOREGROUND=1 "$WIREGUARD_GO" wg0
	sleep 0.5
	on_peer sh -c "wg set wg0 private-key $work/peer.key listen-port 51820 peer $ours_pub preshared-key $work/psk allowed-ips $peer_allowed endpoint 192.0.2.1:51820 && ip addr replace 10.90.0.2/24 dev wg0 && ip link set wg0 up && ip route replace 203.0.113.0/24 dev wg0$(peer_link6)"
}
stop_wireguard_go() {
	kill "$peer_pid"
	wait "$peer_pid" 2>/dev/null || true
	peer_pid=""
	on_peer ip link del wg0 2>/dev/null || true
}
start_sing_box() {
	cat >"$work/sing-box.json" <<EOF
{
  "log": {"level": "warn"},
  "inbounds": [{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1081}],
  "endpoints": [{
    "type": "wireguard", "tag": "wg", "address": [$(json 10.90.0.2/24${peer_address6:+,$peer_address6})], "private_key": "$peer_key", "listen_port": 51820,
    "peers": [{"address": "192.0.2.1", "port": 51820, "public_key": "$ours_pub", "pre_shared_key": "$psk",
               "allowed_ips": [$(json $peer_allowed)]}]
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"rules": [{"inbound": ["socks-in"], "outbound": "wg"}], "final": "direct"}
}
EOF
	spawn_peer "$work/sing-box.log" "$SING_BOX" run -c "$work/sing-box.json"
	sleep 1
}
stop_sing_box() { stop_wireguard_go; }
hex() { echo "$1" | base64 -d | od -An -tx1 -v | tr -d ' \n'; }
start_amneziawg_go() {
	mkdir -p /var/run/amneziawg
	spawn_peer "$work/amneziawg-go.log" env WG_PROCESS_FOREGROUND=1 LOG_LEVEL=verbose "$AMNEZIAWG_GO" wg0
	sleep 0.5
	{
		echo "set=1"
		echo "private_key=$(hex "$peer_key")"
		echo "listen_port=51820"
		for line in $awg_uapi; do echo "$line" | tr '~' ' '; done
		[ -z "${OURS_WG_PEER_CIPHERS:-}" ] || echo "ciphers=$OURS_WG_PEER_CIPHERS"
		echo "public_key=$(hex "$ours_pub")"
		echo "preshared_key=$(hex "$psk")"
		echo "endpoint=192.0.2.1:51820"
		echo "replace_allowed_ips=true"
		for prefix in $(echo "$peer_allowed" | tr , ' '); do echo "allowed_ip=$prefix"; done
		[ -z "$peer_keepalive" ] || echo "persistent_keepalive_interval=20-25"
		echo
	} | on_peer socat -t 2 - UNIX-CONNECT:/var/run/amneziawg/wg0.sock >"$work/uapi.out" || true
	if ! grep -q '^errno=0$' "$work/uapi.out"; then
		echo "  FAIL amneziawg-go: configuring it: $(cat "$work/uapi.out"; tail -3 "$work/amneziawg-go.log")"
		failed=1
	fi
	on_peer sh -c "ip addr replace 10.90.0.2/24 dev wg0 && ip link set wg0 up && ip route replace 203.0.113.0/24 dev wg0$(peer_link6)"
}
stop_amneziawg_go() { stop_wireguard_go; }
start_ours() {
	cat >"$work/peer.yaml" <<EOF
log:
  level: debug
endpoints:
  wg:
    wireguard:
      mode: $peer_mode
      address: [10.90.0.2/24${peer_address6:+, $peer_address6}]
      private_key: $peer_key
      listen_port: 51820
$awg
$peer_ciphers
      peers:
        - address: 192.0.2.1
          port: 51820
          public_key: $ours_pub
          pre_shared_key: $psk
          allowed_ips: [$(yaml $peer_allowed)]
$peer_keepalive
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF
	spawn_peer "$work/peer.log" "$OURS_BIN" run -c "$work/peer.yaml"
	sleep 1
}
stop_ours() {
	kill "$peer_pid"
	wait "$peer_pid" 2>/dev/null || true
	peer_pid=""
}

peer_curl() {
	case $1 in
	ours) echo "on_peer curl" ;;
	sing-box) echo "on_peer curl --socks5 127.0.0.1:1081" ;;
	*) echo "on_peer curl" ;;
	esac
}

"$OURS_BIN" run -c "$work/ours.yaml" >"$work/ours.log" 2>&1 &
ours=$!
sleep 1

expect_log() {
	name=$1 pattern=$2
	if grep -q -- "$pattern" "$work/ours.log"; then
		echo "  ok   $name"
	else
		echo "  FAIL $name: no '$pattern' in the log"
		failed=1
	fi
}
link_kind() { ip -d link show wg-wg 2>/dev/null | sed -n 's/^ *\(wireguard\|amneziawg\) .*/\1/p'; }
# What kernel mode leaves on the host: the interface, its table and its rules.
host_state() {
	{ ip link show wg-wg; nft list tables; ip rule; ip -6 rule; } 2>/dev/null | grep -c -e 'wg-wg' -e 'ours-wg' || true
}
link_index() { ip -o link show wg-wg | cut -d: -f1; }
peers_of() { wg show wg-wg peers | wc -l; }
keepalive_of() { wg show wg-wg persistent-keepalive | awk '{print $2}' | head -1; }
handshake_of() { wg show wg-wg latest-handshakes | awk '{print $2}' | head -1; }
if [ "$mode" = kernel ] && negotiates "${OURS_WG_CIPHERS:-}"; then
	expect "kernel mode refuses ciphers" stopped sh -c "kill -0 $ours 2>/dev/null || echo stopped"
	expect_log "kernel mode: why" "mode \`kernel\`: ciphers: the kernel modules speak only chacha20-poly1305"
	[ $failed = 0 ] || exit 1
	exit 0
fi
case $mode in
kernel)
	expect "kernel mode: a $want_kind interface" "$want_kind" link_kind
	expect_log "kernel mode: the module is logged" "module $want_kind"
	;;
auto)
	if negotiates "${OURS_WG_CIPHERS:-}"; then
		expect_log "auto: userspace for ciphers" "mode auto: userspace, ciphers:"
		mode=userspace
	elif ip link add probe0 type wireguard 2>/dev/null; then
		ip link del probe0
		expect_log "auto: kernel, the module is there" "mode auto: kernel, module wireguard"
		mode=kernel
	else
		expect_log "auto: userspace without the module" "mode auto: userspace"
	fi
	;;
esac

# Kernel mode: a reload that adds a peer keeps the interface and the session; one that sets a
# keepalive and drops the peer changes them in place, and one back clears the keepalive.
reload_to() {
	ours_config "$1" "$2" >"$work/ours.yaml"
	kill -HUP "$ours"
	sleep 1
}
reload() {
	index=$(link_index)
	handshake=$(handshake_of)
	reload_to "" "        - public_key: $(public "$(key)")
          allowed_ips: [10.91.0.0/24]"
	expect "reload: the same interface" "$index" link_index
	expect "reload: the peer added" 2 peers_of
	expect "reload: the session kept" "$handshake" handshake_of
	expect "reload: data after it" "$blob_sha" download curl --socks5 127.0.0.1:1080
	reload_to "          persistent_keepalive_interval: 25" ""
	expect "reload: the peer removed" 1 peers_of
	expect "reload: the keepalive set" 25 keepalive_of
	reload_to "" ""
	expect "reload: the keepalive cleared" off keepalive_of
	expect "reload: still the same interface" "$index" link_index
}
reloaded=""
# Datagrams between ours and the peer that look like plain WireGuard: an AWG wire has none.
plain_messages() {
	python3 -I - "$work/wire.pcap" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
at, plain, total = 24, 0, 0
while at + 16 <= len(data):
    incl = struct.unpack_from("<I", data, at + 8)[0]
    frame = data[at + 16:at + 16 + incl]
    at += 16 + incl
    if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[23] != 17:
        continue
    payload = frame[14 + (frame[14] & 15) * 4 + 8:]
    total += 1
    kind = payload[:4]
    if (kind, len(payload)) in ((b"\x01\0\0\0", 148), (b"\x02\0\0\0", 92), (b"\x03\0\0\0", 64)) or kind == b"\x04\0\0\0":
        plain += 1
print(plain if total else "nothing captured")
PY
}
restart_ours() {
	kill "$ours"
	wait "$ours" 2>/dev/null || true
	"$OURS_BIN" run -c "$work/ours.yaml" >>"$work/ours.log" 2>&1 &
	ours=$!
	sleep 1
}

# The ciphers of the sessions ours logged since line $1, or of those the peer reports.
sessions_since() { tail -n +"$1" "$work/ours.log" | sed -n 's/.*: session with \(.*\)/\1/p' | sort -u | tr '\n' ' ' | sed 's/ $//'; }
peer_cipher() {
	case $1 in
	ours) sed -n 's/.*: session with \(.*\)/\1/p' "$work/peer.log" | tail -1 ;;
	amneziawg-go) printf 'get=1\n\n' | on_peer socat -t 2 - UNIX-CONNECT:/var/run/amneziawg/wg0.sock | sed -n 's/^cipher=//p' ;;
	esac
}
# $3: who initiated, `peer` or `ours`.
check_ciphers() {
	impl=$1 since=$2
	[ -n "$want_cipher" ] || return 0
	case $3 in
	peer) want=${want_cipher%/*} ;;
	*) want=${want_cipher#*/} ;;
	esac
	expect "$impl: sessions $3 starts agree on $want" "$want" sessions_since "$since"
	case $impl in
	ours | amneziawg-go) [ -z "${OURS_WG_PEER_CIPHERS:-}" ] || expect "$impl: the peer agrees" "$want" peer_cipher "$impl" ;;
	esac
}
refused() {
	impl=$1
	target=203.0.113.10
	expect "$impl: no session without a common cipher" failed sh -c "$(peer_curl "$impl") -fsS --max-time 8 http://$target:8080/blob >/dev/null 2>&1 || echo failed"
	target=198.51.100.10
	expect "$impl: none ours opens either" failed sh -c "curl --socks5 127.0.0.1:1080 -fsS --max-time 8 http://$target:8080/blob >/dev/null 2>&1 || echo failed"
	expect "$impl: no session logged" "" sessions_since 1
}

check() {
	impl=$1 curl=$(peer_curl "$1")
	# The peer opens first: the session ours kept from the previous peer, which had the same
	# keys, is unknown to a new one until its handshake replaces it.
	target=203.0.113.10
	expect "$impl: download the peer opened" "$blob_sha" download $curl
	expect "$impl: upload the peer opened" "$blob_sha" upload $curl
	expect "$impl: the server speaks first to the peer" banner banner $curl
	if [ "$impl" != sing-box ]; then
		expect "$impl: UDP the peer opened" "pong" udp_echo on_peer pong
	fi
	target=198.51.100.10
	expect "$impl: download through the tunnel" "$blob_sha" download curl --socks5 127.0.0.1:1080
	expect "$impl: upload through the tunnel" "$blob_sha" upload curl --socks5 127.0.0.1:1080
	expect "$impl: the server speaks first through the tunnel" banner banner curl --socks5 127.0.0.1:1080
	if [ "$impl" != sing-box ]; then
		expect "$impl: UDP through the tunnel" "ping" udp_echo env ping 10.90.0.1
	fi
	if [ "$impl" = ours ]; then
		target=192.0.2.1
		expect "$impl: ours' own address through the tunnel" banner banner curl --socks5 127.0.0.1:1080
	fi
	[ "$v6" = 1 ] || return 0
	target=[2001:db8:3::10]
	expect "$impl: IPv6 download the peer opened" "$blob_sha" download $curl
	expect "$impl: IPv6 upload the peer opened" "$blob_sha" upload $curl
	if [ "$impl" != sing-box ]; then
		expect "$impl: IPv6 UDP the peer opened" "pong" udp6_echo on_peer pong
	fi
	target=[2001:db8:1::10]
	expect "$impl: IPv6 download through the tunnel" "$blob_sha" download curl --socks5 127.0.0.1:1080
	expect "$impl: IPv6 upload through the tunnel" "$blob_sha" upload curl --socks5 127.0.0.1:1080
	expect "$impl: IPv6 UDP through the tunnel" "ping" udp6_echo env ping fd90::1
}

for impl in "${@:-kernel wireguard-go sing-box ours amneziawg-go}"; do
	for impl in $impl; do
		case $impl in
		kernel) on_peer ip link add probe0 type wireguard 2>/dev/null && on_peer ip link del probe0 || { echo "  skip kernel: no wireguard module"; continue; } ;;
		wireguard-go) [ -x "${WIREGUARD_GO:-}" ] || { echo "  skip wireguard-go: WIREGUARD_GO is not set"; continue; } ;;
		amneziawg-go) [ -x "${AMNEZIAWG_GO:-}" ] || { echo "  skip amneziawg-go: AMNEZIAWG_GO is not set"; continue; } ;;
		sing-box) [ -x "${SING_BOX:-}" ] || { echo "  skip sing-box: SING_BOX is not set"; continue; } ;;
		ours) ;;
		esac
		start=start_$(echo "$impl" | tr - _)
		stop=stop_$(echo "$impl" | tr - _)
		if [ -n "$awg" ] && command -v tcpdump >/dev/null; then
			tcpdump -Z root -i v0 -U -s 96 -w "$work/wire.pcap" udp port 51820 2>/dev/null &
			capture=$!
			sleep 0.5
		fi
		$start
		if [ "$want_cipher" = none ]; then
			refused "$impl"
			$stop
			continue
		fi
		since=$(($(wc -l <"$work/ours.log") + 1))
		check "$impl"
		check_ciphers "$impl" "$since" peer
		if [ -n "${capture:-}" ]; then
			kill "$capture"
			wait "$capture" 2>/dev/null || true
			capture=""
			expect "$impl: no plain WireGuard on the wire" 0 plain_messages
		fi
		if [ "$mode" = kernel ] && [ -z "$reloaded" ] && [ -z "$awg" ]; then
			target=198.51.100.10
			reload
			reloaded=1
		fi
		$stop
		since=$(($(wc -l <"$work/ours.log") + 1))
		$start
		target=203.0.113.10
		expect "$impl: a new handshake after a restart" "$blob_sha" download $(peer_curl "$impl")
		check_ciphers "$impl" "$since" peer
		if [ -n "$awg" ] || [ -n "$want_cipher" ]; then
			since=$(($(wc -l <"$work/ours.log") + 1))
			restart_ours
			target=198.51.100.10
			expect "$impl: a handshake ours starts" "$blob_sha" download curl --socks5 127.0.0.1:1080
			target=203.0.113.10
			expect "$impl: then data the peer opens" "$blob_sha" download $(peer_curl "$impl")
			check_ciphers "$impl" "$since" ours
		fi
		if [ "${OURS_WG_REKEY:-}" = 1 ]; then
			target=198.51.100.10
			end=$(($(date +%s) + rekey_secs))
			while [ "$(date +%s)" -lt "$end" ]; do
				download curl --socks5 127.0.0.1:1080 >/dev/null || true
				sleep 5
			done
			expect "$impl: data after the rekey time" "$blob_sha" download curl --socks5 127.0.0.1:1080
			case $want_cipher in */*) ;; *) check_ciphers "$impl" 1 ours ;; esac
			if [ "$impl" = amneziawg-go ]; then
				expect "$impl: new sessions on the way" yes sh -c "[ \$(grep -c 'Received handshake \(initiation\|response\)' '$work/amneziawg-go.log') -ge 3 ] && echo yes"
			fi
		fi
		$stop
	done
done

if [ "$mode" = kernel ]; then
	kill "$ours"
	wait "$ours" 2>/dev/null || true
	ours=""
	expect "kernel mode: nothing left after a stop" 0 host_state
fi

if [ $failed != 0 ]; then
	echo "logs: ${TMPDIR:-/tmp}/ours.log"
	exit 1
fi
