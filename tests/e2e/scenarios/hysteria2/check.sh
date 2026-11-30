# Hysteria2 server and client: the client's traffic is taken by tproxy, sent through the
# hysteria2 outbound over QUIC, under Salamander and at an agreed rate, to a hysteria2 inbound
# in the same process, and from there to the target through direct. The same configuration
# runs on sing-box, which loses a flow's only packet when the flow opens the connection, so UDP
# is checked by a flow of several.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "8 parallel downloads intact" 8 client sh -c \
	'sum=$(curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256); for i in 1 2 3 4 5 6 7 8; do (curl -fsS --max-time 30 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1) & done | grep -c "$sum"'
expect "udp flow of 3 packets" "one two three" client sh -c \
	'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'
expect_log "the hysteria2 inbound took it" proxy "inbound/hysteria2[hysteria2-in]: [user] inbound connection to 203.0.113.10:8080"
expect_log "udp went through it as well" proxy "inbound/hysteria2[hysteria2-in]: [user] inbound packet connection to 203.0.113.10:9000"
