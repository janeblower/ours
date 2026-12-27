#!/bin/sh
# Runs end-to-end scenarios in Docker.
#
#   tests/e2e/run.sh [--verbose] [scenario...]  default: every scenario
# Full output is kept in /tmp; --verbose also streams it to the terminal.
#
# PROXY selects the implementation in the proxy role: ours (default), sing-box (the reference)
# or xray.
# With PROXY=ours the binary is built for musl, as on OpenWrt, so it runs on the Alpine images.
# OURS_BIN may name an already built musl binary (e.g. a frozen benchmark baseline).
set -eu

# Re-enter through the shared reporter once, before any setup can fail.
if [ "${OURS_TEST_REPORT_ACTIVE:-}" != 1 ]; then
	runner_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
	if [ "${1:-}" = --verbose ]; then
		shift
		exec python3 "$runner_dir/../run.py" --verbose -- "$runner_dir/run.sh" "$@"
	fi
	exec python3 "$runner_dir/../run.py" -- "$runner_dir/run.sh" "$@"
fi

cd "$(dirname "$0")"
export PROXY=${PROXY:-ours}

# Docker would make a directory owned by root for each path of a scenario that is not there.
for SCENARIO; do
	if [ ! -f "scenarios/$SCENARIO/check.sh" ]; then
		echo "FAIL no scenario $SCENARIO in tests/e2e/scenarios" >&2
		exit 2
	fi
done

# Containers share the host kernel, so the modules have to be loaded here; sudo is asked for
# only when one is missing. OURS_SYS_MODULE stands in for /sys/module in the runner's tests.
missing=
for module in nft_tproxy nf_tproxy_ipv4 nf_tproxy_ipv6 nft_fib_inet; do
	[ -d "${OURS_SYS_MODULE:-/sys/module}/$module" ] || missing="$missing $module"
done
if [ -n "$missing" ]; then
	sudo modprobe -a $missing || {
		code=$?
		echo "FAIL the scenarios need the kernel modules$missing: run sudo modprobe -a$missing" >&2
		exit $code
	}
fi

if [ "$PROXY" = ours ] && [ -z "${OURS_BIN:-}" ]; then
	target=x86_64-unknown-linux-musl
	cargo build -q -p ours --target $target
	# The target directory may come from Cargo's configuration, not only CARGO_TARGET_DIR.
	target_dir=$(cargo metadata --format-version 1 --no-deps |
		python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
	export OURS_BIN=$target_dir/$target/debug/ours
fi
# Docker would mount a missing file as an empty directory owned by root.
if [ "$PROXY" = ours ] && [ ! -f "$OURS_BIN" ]; then
	echo "FAIL no binary at $OURS_BIN" >&2
	exit 1
fi

# Runs a command in a service: on <service> <command...>
on() {
	service=$1
	shift
	docker compose -p "$project" exec -T "$service" "$@"
}

# Checks that a command prints exactly the expected text: expect <name> <want> <service> <command...>
expect() {
	name=$1 want=$2
	shift 2
	if got=$(on "$@" 2>&1) && [ "$got" = "$want" ]; then
		echo "  ok   $name"
	# sing's udpnat2 can drop the first packet of a new flow: NewPacket queues it after
	# SetHandler has drained the queue. sing-box's trojan inbound takes its key with one Read, and
	# behind httpupgrade that may be the single byte net/http read ahead: "bad request size". The
	# references get one more try at either check.
	elif [ "$PROXY" != ours ] && case "$SCENARIO $*" in *UDP4:* | trojan-httpupgrade\ *) true ;; *) false ;; esac &&
		got=$(on "$@" 2>&1) && [ "$got" = "$want" ]; then
		echo "  ok   $name (second try: a known fault of $PROXY)"
	else
		echo "  FAIL $name: want '$want', got '$got'"
		failed=1
	fi
}

# Checks that a burst on new UDP flows all comes back: expect_udp_start <name>. ours queues what
# reaches a flow while its session opens; sing-box may drop it (docs/architecture/differences/protocols.md).
expect_udp_start() {
	if [ "$PROXY" = ours ]; then
		expect "$1" "first=8/8 burst=64/64" client python3 /e2e/bin/udp_batch.py start 203.0.113.10 9001
	else
		echo "  skip ($1: $PROXY may drop what reaches a new flow before its session opens)"
	fi
}

# The number of lines a service has logged so far, for expect_log --since: log_mark <service>
log_mark() {
	docker compose -p "$project" logs --no-log-prefix "$1" 2>&1 | wc -l
}

# Checks that a service logs a line containing the text within 5 s; with --since, a line after
# the first <mark> ones: expect_log [--since <mark>] <name> <service> <text>
expect_log() {
	skip=0
	if [ "$1" = --since ]; then
		skip=$2
		shift 2
	fi
	for _ in $(seq 50); do
		if docker compose -p "$project" logs --no-log-prefix "$2" 2>&1 | tail -n +"$((skip + 1))" | grep -qF -- "$3"; then
			echo "  ok   $1"
			return
		fi
		sleep 0.1
	done
	echo "  FAIL $1: no '$3' in $2 log"
	failed=1
}

# Waits until a command that makes the proxy reload has its success or its error logged:
# reloading <command...>
reloading() {
	before=$(reloads)
	"$@"
	for _ in $(seq 50); do
		[ "$(reloads)" -gt "$before" ] && return 0
		sleep 0.1
	done
	echo "  FAIL no reload logged after: $*"
	failed=1
}

reloads() {
	docker compose -p "$project" logs --no-log-prefix proxy 2>&1 | grep -cE 'reloaded \(|reload: ' || true
}

# Every project takes the same subnets, so two at once fail to start: runs take turns.
exec 9>"${TMPDIR:-/tmp}/ours-e2e.lock"
if ! flock -n 9; then
	echo "waiting for another e2e run to finish"
	flock 9
fi
# An interrupted run still takes its testbed down, or the next run finds the subnets taken.
project=
trap '[ -z "$project" ] || docker compose -p "$project" down -v -t 1 >/dev/null 2>&1' EXIT
trap 'exit 130' INT TERM

[ $# -gt 0 ] || set -- $(ls scenarios)
status=0
for SCENARIO; do
	export SCENARIO
	project=ours-e2e-$SCENARIO-$PROXY
	echo "$SCENARIO ($PROXY)"
	failed=0
	if up=$(docker compose -p "$project" up -d --build --wait --quiet-pull 2>&1); then
		. "scenarios/$SCENARIO/check.sh"
	else
		echo "  FAIL testbed did not start"
		echo "$up" | tail -n 20
		failed=1
	fi
	if [ $failed = 1 ]; then
		docker compose -p "$project" logs
		status=1
	fi
	docker compose -p "$project" down -v -t 1 >/dev/null 2>&1
	project=
done
exit $status
