# An inbound's detour: the shadowsocks outbound connects to a direct inbound, which hands each
# connection to the shadowsocks inbound instead of routing it; that one decodes the request and
# routes it to the target through direct. Only the shadowsocks inbound can make sense of what
# the client sends, so data that arrives intact went through it. Ours hands UDP flows over the
# same way; sing-box has no UDP injection, so its configuration sends UDP straight to direct.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect_log "the shadowsocks inbound took it from the direct one" proxy "inbound/shadowsocks[ss-in]: inbound connection to 203.0.113.10:8080"

if [ "$PROXY" = ours ]; then
	expect "udp through the detour (ours)" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
	expect_log "the shadowsocks inbound took the udp flow from the direct one (ours)" proxy "inbound/shadowsocks[ss-in]: inbound packet connection from 127.0.0.1:"
fi
