#!/bin/sh
# What touches the kernel's tables outside a running process, rootless, each part in a network
# namespace of a user namespace of its own:
#   - a tproxy inbound drops a flow to its own listener (by the kernel's own source, so neither
#     ip_nonlocal_bind nor an AnyIP route fools it, and a remote address on the port passes);
#   - `ours clean` leaves the ip rules of others at the tun priorities alone, and removes the
#     tables even when OpenWrt's fw4 fails;
#   - what a killed process left (auto_nft's table and rules of another mark, a WireGuard
#     interface in kernel mode) is removed by `ours clean` or the next start, and a WireGuard
#     interface ours did not make is neither taken over nor removed;
#   - dist/install.sh checks a new binary against the existing configuration, with the
#     environment of the service its manager names and of no other process, before it replaces
#     anything, and writes a new configuration readable by its owner only;
#   - dist/openwrt/ours.init gives the service and `ours clean` the variables of the env file as
#     they are written, from a file only root can change; an update checks with them, neither
#     drops variables set in the init script nor loses the script, changes nothing when it is
#     refused, interrupted or out of space, says so when it is half done, and tells a service
#     that fails from one that failed once.
# Needs nft, ip, socat, python3 and curl, the nft_tproxy, nf_tproxy_ipv4, nf_tproxy_ipv6,
# nft_fib_inet modules and, for the WireGuard part, the wireguard module loaded.
#
#   tests/e2e/netns/leftovers.sh      OURS_BIN may name an already built binary
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
if [ "${OURS_LEFTOVERS_INSIDE:-}" != 1 ]; then
	if [ -z "${OURS_BIN:-}" ]; then
		cargo build -q -p ours
		OURS_BIN=${CARGO_TARGET_DIR:-$root/target}/debug/ours
	fi
	export OURS_BIN OURS_LEFTOVERS_INSIDE=1
	exec unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc sh ${OURS_TRACE:+-x} "$0" "$@"
fi

# An env file in a directory its group may write is refused.
umask 022
work=$(mktemp -d)
pids=""
proxy=""
failed=0
cleanup() {
	kill $proxy $pids 2>/dev/null || true
	wait 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

check() {
	if [ "$2" = "$3" ]; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: want '$2', got '$3'"
		failed=1
	fi
}

# start CONFIG: runs ours on CONFIG, its log in $work/log, until it says it started.
start() {
	: >"$work/log"
	"$OURS_BIN" run -c "$1" >>"$work/log" 2>&1 &
	proxy=$!
	for _ in $(seq 100); do
		grep -q "ours started" "$work/log" && return 0
		kill -0 "$proxy" 2>/dev/null || break
		sleep 0.1
	done
	echo "  FAIL ours did not start:"
	sed 's/^/    /' "$work/log"
	failed=1
	proxy=""
	return 1
}

stop() {
	[ -n "$proxy" ] || return 0
	kill "$1" "$proxy" 2>/dev/null || true
	wait "$proxy" 2>/dev/null || true
	proxy=""
}

ip link set lo up
sysctl -qw net.ipv4.ip_forward=1

echo "tproxy: a flow to the listener itself"
unshare --net sleep 600 >/dev/null 2>&1 &
client=$!
pids="$pids $client"
unshare --net sleep 600 >/dev/null 2>&1 &
target=$!
pids="$pids $target"
sleep 0.2
ip link add lan0 type veth peer name c0 netns "$client"
ip link add wan0 type veth peer name t0 netns "$target"
ip addr add 10.201.1.254/24 dev lan0
ip addr add 10.201.2.254/24 dev wan0
ip link set lan0 up
ip link set wan0 up
ip route add 192.0.2.0/24 via 10.201.2.10
nsenter -t "$client" -n sh -c 'ip link set lo up && ip link set c0 up && ip addr add 10.201.1.10/24 dev c0 && ip route add default via 10.201.1.254'
nsenter -t "$target" -n sh -c 'ip link set lo up && ip link set t0 up && ip addr add 10.201.2.10/24 dev t0 && ip addr add 192.0.2.1/32 dev lo && ip route add default via 10.201.2.254'
nsenter -t "$target" -n socat TCP4-LISTEN:7895,reuseaddr,fork SYSTEM:'echo remote' >/dev/null 2>&1 &
pids="$pids $!"
# Every flow from the LAN to port 7895 goes to the listener, as a tproxy setup sends it.
nft -f - <<'EOF'
table inet capture {
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname "lan0" meta l4proto tcp tcp dport 7895 tproxy ip to :7895 meta mark set 1
	}
}
EOF
ip rule add fwmark 1 lookup 100
ip route add local 0.0.0.0/0 dev lo table 100
cat >"$work/tproxy.yaml" <<'EOF'
log:
  level: debug
inbounds:
  tp:
    tproxy:
      listen: '[::]:7895'
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF
start "$work/tproxy.yaml"
dropped() { grep -c "dropped a connection to itself" "$work/log" || true; }
got=$(socat -T 2 - TCP4:127.0.0.1:7895 </dev/null 2>/dev/null || true)
check "a connection to the listener's own address is closed" "" "$got"
check "and logged as one to itself" 1 "$(dropped)"
sysctl -qw net.ipv4.ip_nonlocal_bind=1
got=$(nsenter -t "$client" -n socat -T 3 - TCP4:192.0.2.1:7895 </dev/null 2>/dev/null || true)
check "with ip_nonlocal_bind a remote address on the port still goes out" remote "$got"
sysctl -qw net.ipv4.ip_nonlocal_bind=0
# An AnyIP route makes the whole range local: a flow there would come back to the listener.
ip route add local 198.51.100.0/24 dev lo
got=$(nsenter -t "$client" -n socat -T 2 - TCP4:198.51.100.7:7895 </dev/null 2>/dev/null || true)
check "an address of an AnyIP route is the host's own" "" "$got"
check "and that flow is dropped too" 2 "$(dropped)"
stop -TERM
nft delete table inet capture

echo "clean: the rules of others"
ip rule add pref 9000 lookup 200
ip rule add pref 9005 lookup 201
ip -6 rule add pref 9001 lookup 202
ip rule add pref 32768 lookup 203
rules() { { ip rule; ip -6 rule; } | grep -cE '^(9000|9001|9005|32768):' || true; }
"$OURS_BIN" clean -c "$work/tproxy.yaml" >"$work/clean.log" 2>&1 || cat "$work/clean.log"
check "a configuration without tun leaves them" 4 "$(rules)"
ip rule del pref 9000
ip rule del pref 9005
ip -6 rule del pref 9001
ip rule del pref 32768

echo "clean: a failed fw4 reload"
# An OpenWrt host whose fw4 fails, over /etc of this mount namespace only.
mkdir -p "$work/fw4"
printf '#!/bin/sh\necho broken >&2\nexit 1\n' >"$work/fw4/fw4"
chmod 755 "$work/fw4/fw4"
mount -t tmpfs tmpfs /etc
mkdir /etc/nftables.d
: >/etc/nftables.d/0-ours-tun-auto-redirect.nft
nft add table inet ours-tun
PATH=$work/fw4:$PATH "$OURS_BIN" clean -c "$work/tproxy.yaml" >"$work/clean.log" 2>&1 && status=0 || status=$?
umount /etc
check "the table goes before fw4 fails" "0 1" "$(nft list tables | grep -c 'inet ours-tun$' || true) $(grep -c 'fw4 reload: broken' "$work/clean.log" || true)"
nft delete table inet ours-tun 2>/dev/null || true

echo "auto_nft: what a killed process left"
ip link add br-lan type dummy
ip addr add 10.201.9.1/24 dev br-lan
ip link set br-lan up
auto_nft() {
	cat <<EOF
inbounds:
  tp:
    tproxy:
      listen: '[::]:7896'
      auto_nft:
        interfaces: [br-lan]
        mark: '$1'
        route_table: $2
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF
}
auto_nft 0x10/0x30 110 >"$work/a.yaml"
auto_nft 0x40/0xc0 120 >"$work/b.yaml"
start "$work/a.yaml"
stop -KILL
check "the table outlives SIGKILL" 1 "$(nft list tables | grep -c 'inet ours$' || true)"
capture_rules() { ip rule | grep -cE '^10[45]:' || true; }
check "and so do its rules" 2 "$(capture_rules)"
# Started again with another mark, the dead process's rules go too.
start "$work/b.yaml"
check "a start with another mark leaves only its own rules" "2 0" "$(capture_rules) $(ip rule | grep -c 'lookup 110' || true)"
stop -KILL
"$OURS_BIN" clean -c "$work/b.yaml" >"$work/clean.log" 2>&1 || cat "$work/clean.log"
check "clean removes the table" 0 "$(nft list tables | grep -c 'inet ours$' || true)"
check "and the rules" 0 "$(capture_rules)"

echo "wireguard: an interface in kernel mode"
if ip link add wgprobe type wireguard 2>/dev/null; then
	ip link del wgprobe
	key() { head -c 32 /dev/urandom | base64; }
	wireguard() {
		cat <<EOF
inbounds:
  socks-in:
    socks:
      listen: 127.0.0.1:1080
endpoints:
  wg:
    wireguard:
      mode: kernel
      name: $1
      address: [10.91.0.1/24]
      private_key: $(key)
      listen_port: 51821
      peers:
        - address: 192.0.2.2
          port: 51820
          public_key: $(key)
          allowed_ips: [10.91.0.0/24]
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF
	}
	wireguard wgours >"$work/wg.yaml"
	start "$work/wg.yaml"
	stop -KILL
	check "the interface outlives SIGKILL" 1 "$(ip -o link show wgours 2>/dev/null | wc -l)"
	"$OURS_BIN" clean -c "$work/wg.yaml" >"$work/clean.log" 2>&1 || cat "$work/clean.log"
	check "clean removes it" 0 "$(ip -o link show wgours 2>/dev/null | wc -l)"
	check "with its table" 0 "$(nft list tables | grep -c 'ours-wg-wgours' || true)"
	check "and its rule" 0 "$(ip rule | grep -c '^103:' || true)"
	ip link add wgother type wireguard
	wireguard wgother >"$work/other.yaml"
	: >"$work/log"
	# A process that took the interface over would run on.
	timeout 10 "$OURS_BIN" run -c "$work/other.yaml" >"$work/log" 2>&1 && status=0 || status=$?
	check "an interface ours did not make is refused" 1 "$(grep -c 'is not one ours made' "$work/log" || true)"
	"$OURS_BIN" clean -c "$work/other.yaml" >"$work/clean.log" 2>&1 || cat "$work/clean.log"
	check "and left alone by clean" 1 "$(ip -o link show wgother 2>/dev/null | wc -l)"
	ip link del wgother 2>/dev/null || true
else
	echo "  skip no wireguard module"
fi

echo "install.sh: an update and a new configuration"
release=$work/release/download/v0
mkdir -p "$release" "$work/bin" "$work/etc"
cp "$OURS_BIN" "$release/ours-x86_64-linux"
cp "$root/dist/systemd/ours.service" "$root/dist/openwrt/ours.init" "$release/"
(cd "$release" && sha256sum ours-x86_64-linux ours.service ours.init >SHA256SUMS)
(cd "$work/release" && exec python3 -m http.server --bind 127.0.0.1 18741 >/dev/null 2>&1) &
pids="$pids $!"
sleep 0.5
run_installer() {
	PATH=$work/path:$PATH OURS_BASE_URL=http://127.0.0.1:18741 sh "$root/dist/install.sh" --yes --version v0 \
		--arch x86_64 --plain --no-service --bin "$work/bin/ours" --conf-dir "$work/etc" "$@" \
		>"$work/install.log" 2>&1
}
# The service manager, naming the PID in $work/mainpid; once only with $work/restarts.
mkdir "$work/path"
echo 0 >"$work/mainpid"
cat >"$work/path/systemctl" <<EOF
#!/bin/sh
cat "$work/mainpid"
[ ! -e "$work/restarts" ] || echo 0 >"$work/mainpid"
EOF
chmod 755 "$work/path/systemctl"
run_installer || cat "$work/install.log"
check "a new configuration is its owner's only" 600 "$(stat -c %a "$work/etc/config.yaml")"
check "and it says how to turn the dashboard on" 1 "$(grep -c "add admin.listen and admin.users to $work/etc/config.yaml" "$work/install.log" || true)"
printf 'admin:\n  listen: 127.0.0.1:9090\n' >>"$work/etc/config.yaml"
run_installer || cat "$work/install.log"
check "until the configuration has it" 0 "$(grep -c 'Dashboard is off' "$work/install.log" || true)"
# What comes from another file system is copied where mv cannot take it.
# shellcheck disable=SC2016 # expanded by the stand-ins
printf '#!/bin/sh\ncase $1 in *.new) exec /bin/mv "$@" ;; esac\nexit 1\n' >"$work/path/mv"
# shellcheck disable=SC2016
printf '#!/bin/sh\necho "$1" >"%s"\n' "$work/labelled" >"$work/path/restorecon"
chmod 755 "$work/path/mv" "$work/path/restorecon"
(umask 077 && run_installer) || cat "$work/install.log"
check "a binary is anyone's to run whatever the umask, and labelled for its place" "755 $work/bin/ours.new" \
	"$(stat -c %a "$work/bin/ours") $(cat "$work/labelled")"
rm "$work/path/mv" "$work/path/restorecon"
printf '#!/bin/sh\necho old\n' >"$work/bin/ours"
echo "nonsense: [" >"$work/etc/config.yaml"
run_installer && status=0 || status=$?
check "a binary that rejects the configuration is not installed" "1 old" "$status $("$work/bin/ours")"
run_installer --force || cat "$work/install.log"
check "unless forced" 0 "$("$work/bin/ours" version >/dev/null 2>&1; echo $?)"
# shellcheck disable=SC2016 # ${NAME} is for ours to read
cat >"$work/etc/config.yaml" <<'CONFIG'
outbounds:
  direct:
    direct:
  proxy:
    trojan:
      server: 192.0.2.1:443
      password: secret
      tls:
        certificate: ${OURS_E2E_CERTIFICATE}
route:
  final:
    outbound: ${OURS_E2E_FINAL}
CONFIG
printf '#!/bin/sh\necho old\n' >"$work/bin/ours"
run_installer && status=0 || status=$?
check "without the service its variables are missed, and it says so" "1 old 1" \
	"$status $("$work/bin/ours") $(grep -c 'the ours service is not running' "$work/install.log")"
certificate=$("$OURS_BIN" generate tls-keypair example.com | sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p')
# stand_in PATH [ENTRY...]: a process running PATH with exactly these entries for environment,
# those without = too; its PID in $stand_in.
cat >"$work/execve.py" <<'EOF'
import ctypes, sys
def strings(values):
    return (ctypes.c_char_p * (len(values) + 1))(*[value.encode() for value in values], None)
path, *environ = sys.argv[1:]
ctypes.CDLL(None).execve(path.encode(), strings([path, "600"]), strings(environ))
sys.exit("execve failed")
EOF
stand_in() {
	mkdir -p "${1%/*}"
	rm -f "$1"
	cp "$(command -v sleep)" "$1"
	python3 "$work/execve.py" "$@" 2>/dev/null &
	stand_in=$!
	pids="$pids $stand_in"
	for _ in $(seq 100); do
		[ "$(readlink "/proc/$stand_in/exe")" != "$1" ] || return 0
		sleep 0.1
	done
	echo "  FAIL $1 did not start"
	failed=1
}
stand_in "$work/bin/ours" OURS_E2E_FINAL=direct "OURS_E2E_CERTIFICATE=$certificate"
echo "$stand_in" >"$work/mainpid"
run_installer && status=0 || status=$?
check "the check takes the environment of the running service" 0 "$status"
check "after the update too" 0 "$(grep -c 'check failed' "$work/install.log" || true)"
kill "$stand_in"
stand_in "$work/versions/ours-1" OURS_E2E_FINAL=direct "OURS_E2E_CERTIFICATE=$certificate"
ln -sf "$work/versions/ours-1" "$work/bin/ours"
echo "$stand_in" >"$work/mainpid"
run_installer && status=0 || status=$?
check "the service is known through a link, after the update too" "0 0" \
	"$status $(grep -c 'check failed' "$work/install.log" || true)"
kill "$stand_in"

# A release whose binary only notes the environment it is checked in.
mkdir "$work/release/download/v1"
cat >"$work/release/download/v1/ours-x86_64-linux" <<EOF
#!/bin/sh
[ "\$1" != check ] || { echo RUN; env; } >>"$work/seen"
EOF
(cd "$work/release/download/v1" && sha256sum ours-x86_64-linux >SHA256SUMS)
printf '#!/bin/sh\n: >"%s"\n' "$work/evil-ran" >"$work/evil"
chmod 755 "$work/evil"
# seen: how often the binary was checked, with how many of the service's variables, how many for
# the loader or a shell, how many that only an interactive or tracing shell reads, and whether what
# the environment named as a command ran.
seen() {
	echo "$(grep -c '^RUN$' "$work/seen") $(grep -c '^OURS_E2E_BIG' "$work/seen")" \
		"$(grep -cE '^(LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|BASH_ENV|SHELLOPTS)=|^PATH=/evil' "$work/seen")" \
		"$(grep -cFx -e "ENV=$work/evil" -e "PS4=\$($work/evil)" "$work/seen")" \
		"$([ -e "$work/evil-ran" ] && echo ran || echo clean)"
	rm -f "$work/seen" "$work/evil-ran"
}
# 200 KB, more than xargs gives one command by default.
big=$(seq -f "OURS_E2E_BIG%g=$(printf '%01000d' 0)" 200)
for shell in bash dash busybox; do
	if ! command -v "$shell" >/dev/null 2>&1; then
		echo "  skip no $shell"
		continue
	fi
	tools='sh'
	[ "$shell" != busybox ] || tools="sh xargs env grep head readlink cat"
	for tool in $tools; do ln -sf "$(command -v "$shell")" "$work/path/$tool"; done
	# shellcheck disable=SC2086 # an entry a word
	set -- LD_PRELOAD=/evil.so LD_AUDIT=/evil.so LD_LIBRARY_PATH=/evil PATH=/evil \
		"BASH_ENV=$work/evil" "ENV=$work/evil" SHELLOPTS=xtrace "PS4=\$($work/evil)" $big "$work/evil"
	echo 0 >"$work/mainpid"
	stand_in "$work/other/ours" "$@"
	run_installer --version v1 || cat "$work/install.log"
	check "$shell: a process that only has the name is not the service" "2 0 0 0 clean" "$(seen)"
	echo "$stand_in" >"$work/mainpid"
	run_installer --version v1 || cat "$work/install.log"
	check "$shell: nor is one that does not run the binary" "2 0 0 0 clean" "$(seen)"
	kill "$stand_in"
	stand_in "$work/bin/ours" "$@"
	echo "$stand_in" >"$work/mainpid"
	: >"$work/restarts"
	run_installer --version v1 || cat "$work/install.log"
	rm "$work/restarts"
	check "$shell: nor one the service manager no longer names" "2 0 0 0 clean" "$(seen)"
	kill "$stand_in"
	stand_in "$work/bin/ours" "$@"
	echo "$stand_in" >"$work/mainpid"
	run_installer --version v1 || cat "$work/install.log"
	check "$shell: the service's variables pass whole, but the loader's and a command" "2 400 0 4 clean" "$(seen)"
	kill "$stand_in"
	for tool in $tools; do rm "$work/path/$tool"; done
done

echo "OpenWrt: the variables of the service"
# procd as far as the script and the installer ask it, over /etc of this mount namespace only.
cp -dR /etc/alternatives "$work/alternatives" 2>/dev/null || mkdir "$work/alternatives"
mount -t tmpfs tmpfs /etc
cp -dR "$work/alternatives" /etc/
mkdir /etc/init.d
: >/etc/openwrt_release
cat >/etc/rc.common <<EOF
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() {
	[ "\$1" = env ] || return 0
	shift
	printf '%s\n' "\$@" >"$work/given"
}
running() { return 1; }
logger() { echo "\$*" >>"$work/logged"; }
enable() { :; }
start() { start_service; }
restart() { service_stopped; start_service; cp "$work/next" "$work/mainpid"; }
. "\$1"
"\$2"
EOF
# A PID that is new each time is a service that fails and is started again; one that fell once has
# another only at first.
cat >"$work/path/jsonfilter" <<EOF
#!/bin/sh
cat >/dev/null
pid=\$(cat "$work/mainpid")
case \$pid in
failing) date +%N ;;
fallen)
	echo 1
	echo 2 >"$work/mainpid"
	;;
*) echo "\$pid" ;;
esac
EOF
printf '#!/bin/sh\n' >"$work/path/ubus"
chmod 755 "$work/path/jsonfilter" "$work/path/ubus"
mkdir "$work/release/download/v2"
cat >"$work/release/download/v2/ours-x86_64-linux" <<EOF
#!/bin/sh
case \$1 in
clean) env >"$work/cleaned" ;;
check)
	[ ! -s "$work/installer" ] || { kill -HUP "\$(cat "$work/installer")" && sleep 1; }
	[ "\${OURS_E2E_FINAL:-}" = direct ]
	;;
version) echo new ;;
esac
EOF
cp "$root/dist/openwrt/ours.init" "$work/release/download/v2/"
(cd "$work/release/download/v2" && sha256sum ours-x86_64-linux ours.init >SHA256SUMS)
rm -f "$work/bin/ours"
cp "$work/release/download/v2/ours-x86_64-linux" "$work/bin/ours"
chmod 755 "$work/bin/ours"
sed -e "s|^PROG=.*|PROG=$work/bin/ours|" -e "s|^CONF=.*|CONF=$work/etc/config.yaml|" \
	"$root/dist/openwrt/ours.init" >/etc/init.d/ours
# shellcheck disable=SC2016 # the text of the values
printf '%s\n' '# a comment' '' 'OURS_E2E_FINAL=direct' "OURS_E2E_TEXT= a  \"b\" 'c' \\d \$HOME \$(touch $work/evil-ran) # e=f " \
	'OURS_E2E_EMPTY=' 'no value' '1BAD=x' 'BAD-NAME=x' ' SPACE=x' >"$work/etc/env"
printf 'OURS_E2E_CRLF=a password\r\n\r\nOURS_E2E_LAST=no newline' >>"$work/etc/env"
chmod 600 "$work/etc/env"
grep '^OURS' "$work/etc/env" | tr -d '\r' | sort >"$work/wanted"
# env that notes being given anything: any user can see its arguments.
cat >"$work/path/env" <<EOF
#!/bin/sh
[ \$# = 0 ] || : >"$work/shown"
exec $(command -v env) "\$@"
EOF
chmod 755 "$work/path/env"
rc() { PATH=$work/path:$PATH sh /etc/rc.common /etc/init.d/ours "$1" 2>/dev/null; }
got() { grep '^OURS_E2E' "$1" | sort | diff "$work/wanted" - && echo same; }
for shell in bash dash busybox; do
	command -v "$shell" >/dev/null 2>&1 || continue
	ln -sf "$(command -v "$shell")" "$work/path/sh"
	rm -f "$work/given" "$work/cleaned" "$work/logged"
	rc start
	check "$shell: the service is given the env file's lines as written" same "$(got "$work/given")"
	check "$shell: the lines that are none are named, not shown" "4 0" \
		"$(grep -c 'is not NAME=value' "$work/logged" || true) $(grep -c '=x' "$work/logged" || true)"
	rc service_stopped
	check "$shell: and so is clean" same "$(got "$work/cleaned")"
	check "$shell: not through the arguments of env" hidden "$([ -e "$work/shown" ] && echo shown || echo hidden)"
	check "$shell: nothing in it runs" clean "$([ -e "$work/evil-ran" ] && echo ran || echo clean)"
	# unread: how many variables of the env file the service has, and whether that is said.
	unread() {
		rm -f "$work/logged"
		rc start
		echo "$(grep -c '^OURS_E2E' "$work/given") $(grep -c 'not read' "$work/logged" 2>/dev/null)"
	}
	chmod 620 "$work/etc/env"
	check "$shell: an env file others may write is not read" "0 1" "$(unread)"
	chmod 600 "$work/etc/env"
	chmod 777 "$work/etc"
	check "$shell: nor one in a directory they may write" "0 1" "$(unread)"
	chmod 755 "$work/etc"
	# Root's outside this user namespace, so no one's here.
	mount --bind /proc/version "$work/etc/env"
	check "$shell: nor one that is not root's" "0 1" "$(unread)"
	umount "$work/etc/env"
	mv "$work/etc/env" "$work/linked"
	ln -s "$work/linked" "$work/etc/env"
	check "$shell: nor a link" "0 1" "$(unread)"
	mv "$work/linked" "$work/etc/env"
	rm "$work/path/sh"
done
rm "$work/path/env"
wrt_installer() {
	PATH=$work/path:$PATH OURS_BASE_URL=http://127.0.0.1:18741 sh "$root/dist/install.sh" --yes --version v2 \
		--arch x86_64 --plain --bin "$work/bin/ours" --conf-dir "$work/etc" "$@" >"$work/install.log" 2>&1
}
done_said() { grep -c '^Done' "$work/install.log" || true; }
cp "$work/etc/env" "$work/env"
echo 1 >"$work/mainpid"
echo 1 >"$work/next"
printf '#!/bin/sh\necho old\n' >"$work/bin/ours"
mv "$work/etc/env" "$work/moved"
# old_script LINE: an init script of the user's own with LINE, of a service that runs or does not.
old_script() { printf 'start_service() {\n\t%s\n}\n' "$1" >/etc/init.d/ours; }
stand_in "$work/bin/service" OURS_E2E_FINAL=direct
# shellcheck disable=SC2016 # the text of the script
for line in 'procd_set_param env OURS_E2E_FINAL=direct' '[ -n "$x" ] && procd_append_param "env" OURS_E2E_FINAL=direct' \
	'procd_set_param command /usr/bin/env OURS_E2E_FINAL=direct /usr/bin/ours'; do
	old_script "$line"
	for state in running stopped; do
		[ "$state" = stopped ] && echo >"$work/mainpid" || echo "$stand_in" >"$work/mainpid"
		wrt_installer && status=0 || status=$?
		check "$state: an update does not drop '$line'" "1 old 1 1" \
			"$status $("$work/bin/ours") $(grep -c "move them to $work/etc/env" "$work/install.log") $(grep -c OURS_E2E_FINAL /etc/init.d/ours)"
	done
done
kill "$stand_in"
cp /etc/init.d/ours "$work/script"
wrt_installer --force && status=0 || status=$?
old=$(find "$work/etc" -name 'ours.old.*')
check "unless forced, and then keeps the script" "0 new 1 600 same 1" \
	"$status $("$work/bin/ours" version) $(done_said) $(stat -c %a "$old") $(cmp -s "$old" "$work/script" && echo same) $(grep -cF "$old" "$work/install.log")"
printf '#!/bin/sh\necho old\n' >"$work/bin/ours"
echo >"$work/mainpid"
wrt_installer && status=0 || status=$?
check "a stopped service without the env file is refused" "1 old 1" \
	"$status $("$work/bin/ours") $(grep -c 'were not seen' "$work/install.log")"
mv "$work/moved" "$work/etc/env"
chmod 666 "$work/etc/env"
wrt_installer && status=0 || status=$?
check "and with one others may write" "1 old" "$status $("$work/bin/ours")"
chmod 600 "$work/etc/env"
printf '# procd_set_param env A=b\nx() {\n\tprocd_set_param file "%s" "/etc/ours/env" # env\n}\n' "$work/etc/config.yaml" \
	>>/etc/init.d/ours
wrt_installer && status=0 || status=$?
check "with a good one it is updated, the file kept and a script without variables not" "0 1 same 1" \
	"$status $(done_said) $(cmp -s "$work/env" "$work/etc/env" && echo same) $(find "$work/etc" -name 'ours.old.*' | wc -l)"

rm "$work"/etc/ours.old.*
# A release whose init script does not read the env file.
cp -r "$work/release/download/v2" "$work/release/download/v3"
grep -v env "$root/dist/openwrt/ours.init" >"$work/release/download/v3/ours.init"
(cd "$work/release/download/v3" && sha256sum ours-x86_64-linux ours.init >SHA256SUMS)
# unchanged: what an installer that failed left: its status, the binary, whether the script is
# $work/script, and the files it did not remove.
unchanged() {
	echo "$status $("$work/bin/ours") $(cmp -s /etc/init.d/ours "$work/script" && echo same)" \
		"$(find "$work/etc" "$work/bin" "$work/tmp" /etc/init.d -name '*.new' -o -name '*.old.*' -o -name environ | wc -l)"
}
mkdir "$work/tmp"
printf '#!/bin/sh\necho old\n' >"$work/bin/ours"
cp /etc/init.d/ours "$work/script"
wrt_installer --version v3 && status=0 || status=$?
check "a release that does not read the env file is refused" "1 old same 0 1" \
	"$(unchanged) $(grep -c "v3 does not read $work/etc/env" "$work/install.log" || true)"
rm "$work/release/download/v3/ours.init"
wrt_installer --version v3 --no-service && status=0 || status=$?
check "without the service its script is not needed" "0 new same" \
	"$status $("$work/bin/ours" version) $(cmp -s /etc/init.d/ours "$work/script" && echo same)"
printf '#!/bin/sh\necho old\n' >"$work/bin/ours"
grep -v env "$root/dist/openwrt/ours.init" >/etc/init.d/ours
cp /etc/init.d/ours "$work/script"
wrt_installer --no-service && status=0 || status=$?
check "and the check is with what the installed one reads" "1 old same 0" "$(unchanged)"

stand_in "$work/bin/service" OURS_E2E_FINAL=direct
echo "$stand_in" >"$work/mainpid"
# service_environ wants the service to run $BIN.
mv "$work/bin/ours" "$work/old"
ln -s service "$work/bin/ours"
TMPDIR=$work/tmp PATH=$work/path:$PATH OURS_BASE_URL=http://127.0.0.1:18741 \
	sh -c 'echo $$ >"$0"; exec sh "$@"' "$work/installer" "$root/dist/install.sh" --yes --version v2 \
	--arch x86_64 --plain --bin "$work/bin/ours" --conf-dir "$work/etc" >"$work/install.log" 2>&1 && status=0 || status=$?
rm "$work/installer" "$work/bin/ours"
mv "$work/old" "$work/bin/ours"
check "a hangup changes nothing and leaves no environment" "1 old same 0 0" "$(unchanged) $(find "$work/tmp" -mindepth 1 | wc -l)"
kill "$stand_in"
echo >"$work/mainpid"

old_script 'procd_set_param env OURS_E2E_FINAL=direct'
cp /etc/init.d/ours "$work/script"
for full in "$work/etc" /etc/init.d; do
	cp -r "$full" "$work/full"
	mount -t tmpfs -o size=64k tmpfs "$full"
	cp -r "$work/full/." "$full/"
	cat /dev/zero >"$full/filler" 2>/dev/null || true
	wrt_installer --force && status=0 || status=1
	check "no space in ${full##*/}: nothing is changed" "1 old same 0 1" \
		"$(unchanged) $(grep -c 'nothing was installed' "$work/install.log" || true)"
	umount "$full"
	rm -r "$work/full"
done
mount --bind /etc/init.d/ours /etc/init.d/ours
wrt_installer --force && status=0 || status=$?
check "a script that cannot be replaced: the binary is, and it is said" "1 new same 0 1" \
	"$status $("$work/bin/ours" version) $(cmp -s /etc/init.d/ours "$work/script" && echo same) $(find /etc/init.d -name '*.new' | wc -l) $(grep -c 'half done.*Run the installer again' "$work/install.log" || true)"
umount /etc/init.d/ours
wrt_installer --force || cat "$work/install.log"
echo 1 >"$work/mainpid"
echo fallen >"$work/next"
wrt_installer && status=0 || status=$?
check "a service that fell once after the update is no error" "0 1" "$status $(done_said)"
for next in '' failing; do
	echo "$next" >"$work/next"
	wrt_installer && status=0 || status=$?
	check "a service ${next:-gone} after the update is an error" "1 0 1" \
		"$status $(done_said) $(grep -c 'does not keep running' "$work/install.log" || true)"
done
umount /etc

if [ $failed = 0 ]; then echo PASS; else echo FAIL; exit 1; fi
