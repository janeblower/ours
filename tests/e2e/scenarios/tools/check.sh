# `tools fetch` and `tools connect`, run in the proxy container next to the running proxy: they
# go through the socks outbound of their own configuration to the proxy's socks inbound, which
# logs the connection, and on to the target through direct.

case "$PROXY" in
ours) tools="ours tools -c /scenario/tools.yaml" ;;
*) tools="sing-box tools -c /scenario/tools.json" ;;
esac

expect "fetch through the outbound" ok proxy $tools fetch -o socks http://203.0.113.10:8080/
expect_log "the socks inbound took the fetch" proxy "inbound/socks[socks-in]: [u] inbound connection to 203.0.113.10:8080"
expect "fetch through route.final" ok proxy $tools fetch http://203.0.113.10:8080/
expect "an unknown outbound is refused" refused proxy sh -c "$tools fetch -o missing http://203.0.113.10:8080/ >/dev/null 2>&1 || echo refused"
expect "connect over tcp" ok proxy sh -c \
	"printf 'GET / HTTP/1.0\r\n\r\n' | $tools connect -o socks 203.0.113.10:8080 2>/dev/null | tail -n 1"
