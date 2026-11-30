expect "tcp" ok client curl -fsS --max-time 10 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "udp" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 10 http://203.0.113.10:8080/big.sha256)" \
    client sh -c 'curl -fsS --max-time 30 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect_log "VLESS server took the stream" proxy "inbound/vless[vless-in]: [user] inbound connection to 203.0.113.10:8080"
