#!/bin/sh
# Turns the proxy container into a tproxy gateway for lan0 and runs $PROXY with the scenario
# config, copied to /run/proxy with the files beside it so a scenario can replace them. The nft rules are written
# here, so the reference and ours run behind the same gateway. A scenario may restart the
# container: what is set up here is replaced, not added twice.
set -eu

nft -f - <<'EOF'
table inet e2e
delete table inet e2e
table inet e2e {
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname "lan0" fib daddr type local return
		iifname "lan0" meta l4proto { tcp, udp } tproxy ip to :7895 meta mark set 1 accept
	}
}
EOF
ip rule del fwmark 1 lookup 100 2>/dev/null || true
ip rule add fwmark 1 lookup 100
ip route replace local 0.0.0.0/0 dev lo table 100
ip route replace 203.0.113.0/24 via 10.200.2.10

mkdir -p /run/proxy
cp /scenario/* /run/proxy/

case $PROXY in
sing-box)
	cp /scenario/sing-box.json /run/proxy/config.json
	exec sing-box run -c /run/proxy/config.json
	;;
ours)
	cp /scenario/ours.yaml /run/proxy/config.yaml
	exec ours run -c /run/proxy/config.yaml
	;;
xray) exec xray run -c /scenario/xray.json ;;
*) echo "unknown PROXY: $PROXY" >&2; exit 1 ;;
esac
