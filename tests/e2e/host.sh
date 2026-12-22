#!/bin/sh
# Checks that need the real root of a disposable host, which a user namespace cannot give:
#   - the dashboard's save keeps the owner and mode of the configuration file (fchown);
#   - the time of an instance whose ntp service measured an offset does not move when the
#     system clock is stepped: the clock is stepped a year ahead and back;
#   - dist/systemd/ours.service, confined as it is, runs a tproxy inbound with auto_nft (in a
#     network namespace of its own) and its ExecStopPost removes what a SIGKILL left.
# Needs root, python3, socat, curl, nft and systemd; nothing of the host's own network is
# touched. Do not run it where the time matters.
#
#   sudo OURS_BIN=... tests/e2e/host.sh
set -eu

here=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
: "${OURS_BIN:?OURS_BIN names the binary}"

work=$(mktemp -d)
pids=""
failed=0
cleanup() {
	kill $pids 2>/dev/null || true
	wait 2>/dev/null || true
	systemctl stop ours-check.service 2>/dev/null || true
	rm -f /run/systemd/system/ours-check.service /usr/local/bin/ours-check
	systemctl daemon-reload 2>/dev/null || true
	ip netns del ours-check 2>/dev/null || true
	rm -rf "$work" /etc/ours-check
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

# started LOG PID: waits for ours to say it started; its dashboard token.
started() {
	for _ in $(seq 100); do
		grep -q "ours started" "$1" && break
		kill -0 "$2" 2>/dev/null || { cat "$1"; return 1; }
		sleep 0.1
	done
	sed -n 's/.*#token=\([0-9a-f]*\).*/\1/p' "$1" | head -n 1
}

# api PORT TOKEN PATH [BODY]
api() {
	if [ $# -gt 3 ]; then
		curl -fsS -H "Authorization: Bearer $2" -H 'Content-Type: application/json' -d "$4" "http://127.0.0.1:$1/api/v1/$3"
	else
		curl -fsS -H "Authorization: Bearer $2" "http://127.0.0.1:$1/api/v1/$3"
	fi
}
field() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }

echo "save keeps the owner and the mode"
config=$work/config.yaml
printf 'outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n' >"$config"
chown 4321:4321 "$config"
chmod 640 "$config"
env -u JOURNAL_STREAM "$OURS_BIN" run -c "$config" --dashboard 127.0.0.1:18751 >"$work/save.log" 2>&1 &
ours=$!
pids="$pids $ours"
token=$(started "$work/save.log" "$ours")
revision=$(api 18751 "$token" status | field revision)
changed='outbounds:\n  direct:\n    direct:\n  other:\n    direct:\nroute:\n  final:\n    outbound: other\n'
api 18751 "$token" apply "{\"revision\":\"$revision\",\"source\":\"$changed\"}" >/dev/null
revision=$(api 18751 "$token" status | field revision)
api 18751 "$token" save "{\"revision\":\"$revision\"}" >/dev/null
check "the file is written" 1 "$(grep -c 'outbound: other' "$config")"
check "with its owner and mode" "4321:4321 640" "$(stat -c '%u:%g %a' "$config")"
check "and no temporary file next to it" 1 "$(find "$work" -maxdepth 1 -name 'config.yaml*' | wc -l)"
kill "$ours"
wait "$ours" 2>/dev/null || true

echo "a step of the system clock"
python3 "$root/tests/e2e/scenarios/ntp-tls/ntp_server.py" 127.0.0.1 18752 &
pids="$pids $!"
socat TCP4-LISTEN:18753,reuseaddr,fork EXEC:cat >/dev/null 2>&1 &
pids="$pids $!"
cat >"$work/ntp.yaml" <<'EOF'
ntp:
  server: 127.0.0.1:18752
  interval: 1h
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:18754
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF
env -u JOURNAL_STREAM "$OURS_BIN" run -c "$work/ntp.yaml" --dashboard 127.0.0.1:18755 >"$work/ntp.log" 2>&1 &
ours=$!
pids="$pids $ours"
token=$(started "$work/ntp.log" "$ours")
for _ in $(seq 50); do grep -q "updated time" "$work/ntp.log" && break; sleep 0.1; done
# The year a connection started in, by the instance's clock.
year() {
	curl -s -m 2 -x socks5h://127.0.0.1:18754 http://127.0.0.1:18753/ >/dev/null 2>&1 || true
	api 18755 "$token" connections | python3 -c 'import json, sys, time
c = max(json.load(sys.stdin)["connections"], key=lambda c: int(c["id"]))
print(time.gmtime(c["started_ms"] / 1000).tm_year)'
}
check "the ntp offset moves the instance's time" 2030 "$(year)"
# A time service would step the clock back at once, and the check would see nothing.
synced=""
for unit in systemd-timesyncd chrony chronyd ntp ntpsec; do
	if systemctl is-active --quiet "$unit" 2>/dev/null; then
		systemctl stop "$unit"
		synced="$synced $unit"
	fi
done
seconds_up() { cut -d. -f1 /proc/uptime; }
before=$(date +%s) since=$(seconds_up)
year_now=$(date -u +%Y)
date -s "@$((before + 31536000))" >/dev/null
check "the system clock is a year ahead" "$((year_now + 1))" "$(date -u +%Y)"
stepped=$(year)
# Back to where it would be, by the monotonic time gone since.
date -s "@$((before + $(seconds_up) - since))" >/dev/null
for unit in $synced; do systemctl start "$unit"; done
check "a year's step of the system clock does not move it" 2030 "$stepped"
kill "$ours"
wait "$ours" 2>/dev/null || true

echo "the systemd unit, confined"
if [ -d /run/systemd/system ]; then
	ip netns add ours-check
	ip -n ours-check link set lo up
	ip -n ours-check link add br-lan type dummy
	ip -n ours-check link set br-lan up
	mkdir -p /etc/ours-check
	cp "$OURS_BIN" /usr/local/bin/ours-check
	cat >/etc/ours-check/config.yaml <<'EOF'
inbounds:
  tp:
    tproxy:
      listen: '[::]:7895'
      auto_nft:
        interfaces: [br-lan]
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF
	sed -e 's|/usr/local/bin/ours|/usr/local/bin/ours-check|g' -e 's|/etc/ours/config.yaml|/etc/ours-check/config.yaml|g' \
		-e 's|^ReadWritePaths=/etc/ours$|ReadWritePaths=/etc/ours-check|' \
		-e 's|^\[Service\]$|[Service]\nNetworkNamespacePath=/run/netns/ours-check|' \
		"$root/dist/systemd/ours.service" >/run/systemd/system/ours-check.service
	systemctl daemon-reload
	systemctl start ours-check.service
	check "it starts" active "$(systemctl is-active ours-check.service)"
	check "and writes its table" 1 "$(ip netns exec ours-check nft list tables | grep -c 'inet ours$' || true)"
	systemd-analyze security ours-check.service 2>/dev/null | tail -n 1 | sed 's/^/  /'
	systemctl kill -s KILL ours-check.service
	# Restart=always brings it back 2 s later; ExecStopPost has run before that.
	sleep 1
	check "ExecStopPost removes what SIGKILL left" 0 "$(ip netns exec ours-check nft list tables | grep -c 'inet ours$' || true)"
	systemctl stop ours-check.service
else
	echo "  skip no systemd"
fi

if [ $failed = 0 ]; then echo PASS; else echo FAIL; exit 1; fi
