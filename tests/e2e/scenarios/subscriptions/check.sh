# A subscription read from a file: its servers become outbounds of its group, which the route
# sends traffic to. One server of the file does not build; it is left out and the other is used.
# sing-box has no subscriptions, so this checks our implementation only.

if [ "$PROXY" != ours ]; then
	echo "  skip (subscriptions are ours)"
	return 0
fi

expect "tcp through the subscription's server" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
# The group logs the connection under its own name; the socks inbound behind the server is the
# proof that it went through the subscription's server rather than `direct`.
expect_log "the group took it" proxy "outbound/manual[work]: outbound connection to 203.0.113.10:8080"
expect_log "the subscription's server carried it" proxy "inbound/socks[socks-in]: [u] inbound connection to 203.0.113.10:8080"
expect_log "the server that does not build is left out" proxy "subscription \`work\`: \`work/broken\` is left out"
