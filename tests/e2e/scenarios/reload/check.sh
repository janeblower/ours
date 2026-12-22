# A live reload keeps what did not change running and closes the connections the reload policy
# says to. sing-box restarts everything on SIGHUP, so this checks our implementation only.

if [ "$PROXY" != ours ]; then
	echo "  skip (reload policies are ours)"
	return 0
fi

# Replaces the config and waits for the reload, which must succeed: reload <name>
reload() {
	mark=$(log_mark proxy)
	reloading on proxy /e2e/bin/ours-reload.sh "$1"
	expect_log --since "$mark" "$1 reloaded" proxy "reloaded ("
}

# Holds one connection to the target, recording "open" and later "closed": watch <name>
watch() {
	on client sh -c "python3 /e2e/bin/hold.py watch 203.0.113.10 7000 > /tmp/$1 2>&1 &"
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		on client grep -q open "/tmp/$1" && return
		sleep 0.1
	done
}

curl_ok='curl -fsS --max-time 3 http://203.0.113.10:8080/ 2>/dev/null || echo failed'

watch held
reload more-outbounds.yaml
expect "unchanged route keeps the connection" open client tail -n1 /tmp/held
expect "tcp after reload" ok client sh -c "$curl_ok"

reload blocked-keep.yaml
expect "keep leaves the rerouted connection" open client tail -n1 /tmp/held
expect "new connections take the new route" failed client sh -c "$curl_ok"

mark=$(log_mark proxy)
reloading on proxy sh -c 'echo "{" > /run/proxy/config.yaml && pkill -HUP -x ours'
expect_log --since "$mark" "a broken config is reported" proxy "reload: /run/proxy/config.yaml: "
expect "a broken config changes nothing" open client tail -n1 /tmp/held

reload blocked.yaml
expect "reroute_changed closes the rerouted connection" closed client tail -n1 /tmp/held

reload ours.yaml
expect "tcp after the route is back" ok client sh -c "$curl_ok"
expect "udp after reloads" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'

# The inbound is rebuilt while its address stays the same, and its successor takes the socket
# over: connections keep being accepted all through, and the one opened before goes on.
watch held2
on client sh -c 'i=0; while [ $i -lt 240 ]; do
	curl -fsS --max-time 2 http://203.0.113.10:8080/ >/dev/null || echo refused
	i=$((i + 1))
done > /tmp/probe 2>&1 &'
sleep 0.2
reload same-listen.yaml
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
	on client pgrep -f 'i=0; while' >/dev/null 2>&1 || break
	sleep 0.5
done
expect "no connection was refused while the inbound was replaced" "" client cat /tmp/probe
expect "the connection opened before the replacement is still up" open client tail -n1 /tmp/held2
