# XUDP framing over VLESS, with a transparent UDP frontend and direct server-side socket.
expect "XUDP burst boundaries, 1/8 clients" verified client python3 /e2e/bin/udp_batch.py client 203.0.113.10 9001
expect_udp_start "XUDP flow start, 8 clients"
expect "VLESS TCP regression" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
