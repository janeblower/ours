#!/usr/bin/env bash
# Starts a built binary with a SOCKS inbound that goes direct and fetches a page through it: the
# release binaries (fat LTO, musl, UPX) run no other test, the tests and e2e use dev builds.
#
#   tests/release_smoke.sh <binary>
set -euo pipefail

bin=$(realpath "$1")
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

echo ok > "$work/index.html"
python3 -m http.server -d "$work" -b 127.0.0.1 18080 >/dev/null 2>&1 &
cat > "$work/config.yaml" <<EOF
inbounds:
  socks-in:
    socks:
      listen: 127.0.0.1:11080
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
EOF

"$bin" check -c "$work/config.yaml"
"$bin" run -c "$work/config.yaml" >"$work/log" 2>&1 &
got=
for _ in $(seq 50); do
	if got=$(curl -fsS --max-time 2 -x socks5h://127.0.0.1:11080 http://127.0.0.1:18080/index.html 2>&1); then
		break
	fi
	sleep 0.2
done
if [ "$got" != ok ]; then
	echo "FAIL $bin: a request through the socks inbound: want ok, got: $got" >&2
	cat "$work/log" >&2
	exit 1
fi
