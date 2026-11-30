# The time of the `ntp` service is the one certificates are checked at. The certificates of
# this scenario are valid in 2030 only, and the NTP server on the target says it is June 2030:
# the trojan outbounds trust the trojan inbound of the same process only by that time, over
# uTLS for tcp/8080 and over the standard TLS client for the rest. The proxy is restarted once
# the time server runs, so that its first exchange finds it.

docker compose -p "$project" cp "scenarios/$SCENARIO/ntp_server.py" target:/tmp/ntp_server.py >/dev/null
docker compose -p "$project" exec -d -T target python3 /tmp/ntp_server.py 203.0.113.10 1123
sleep 0.5
docker compose -p "$project" restart -t 5 proxy >/dev/null 2>&1
for _ in $(seq 50); do
	docker compose -p "$project" logs --no-log-prefix proxy 2>&1 | grep -q "updated time: 2030-06-01" && break
	sleep 0.2
done
until on proxy sh -c 'ss -Hltn | grep -q :7895'; do sleep 0.2; done

expect_log "the clock is the time server's" proxy "updated time: 2030-06-01"
expect "uTLS trusts a 2030 certificate by NTP time" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "TLS trusts a 2030 certificate by NTP time" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect_log "tcp went through the uTLS outbound" proxy "outbound/trojan[utls]: outbound connection to 203.0.113.10:8080"
expect_log "udp went through the TLS outbound" proxy "outbound/trojan[proxy]: outbound packet connection to 203.0.113.10:9000"
