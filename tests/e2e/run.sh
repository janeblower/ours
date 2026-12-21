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

# Containers share the host kernel, so the modules have to be loaded here; sudo is asked for
# only when one is missing.
missing=
for module in nft_tproxy nf_tproxy_ipv4 nf_tproxy_ipv6 nft_fib_inet; do
	[ -d /sys/module/$module ] || missing="$missing $module"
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
	# cargo may be building into a shared CARGO_TARGET_DIR, so take the binary from there
	# instead of assuming the checkout's own target/.
	export OURS_BIN=${CARGO_TARGET_DIR:-$(cd ../.. && pwd)/target}/$target/debug/ours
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
	# SetHandler has drained the queue. The references get one more try at a UDP check.
	elif [ "$PROXY" != ours ] && case "$*" in *UDP4:*) true ;; *) false ;; esac &&
		got=$(on "$@" 2>&1) && [ "$got" = "$want" ]; then
		echo "  ok   $name (second try: $PROXY lost the first packet)"
	else
		echo "  FAIL $name: want '$want', got '$got'"
		failed=1
	fi
}

# Checks that a service has logged a line containing the text: expect_log <name> <service> <text>
expect_log() {
	if docker compose -p "$project" logs --no-log-prefix "$2" 2>&1 | grep -qF -- "$3"; then
		echo "  ok   $1"
	else
		echo "  FAIL $1: no '$3' in $2 log"
		failed=1
	fi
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
