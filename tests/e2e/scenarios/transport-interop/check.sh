# Ours as the client of Xray's and sing-box's servers and as the server of their clients, over
# XHTTP and gRPC. The peers run beside ours in the proxy container; each case is a SOCKS port
# on the proxy that routes through one pair of client and server.

if [ "$PROXY" != ours ]; then
	echo "  skip (interop of ours with Xray and sing-box)"
	return 0
fi

on proxy sh -c 'setsid xray run -c /scenario/xray-peer.json < /dev/null > /tmp/xray.log 2>&1 &'
on proxy sh -c 'setsid sing-box run -c /scenario/sing-box-peer.json < /dev/null > /tmp/sing-box.log 2>&1 &'
on proxy sh -c 'for i in $(seq 100); do ss -Hltn | grep -q ":31209 " && ss -Hltn | grep -q ":32201 " && exit 0; sleep 0.1; done; exit 1' ||
	echo "  FAIL peers did not start: $(on proxy tail -n 5 /tmp/xray.log /tmp/sing-box.log)"

want=$(on client curl -fsS --max-time 10 http://203.0.113.10:8080/big.sha256)
# Fetches the 8 MiB file through a SOCKS port of the proxy: through <name> <port>
through() {
	expect "$1" "$want" client sh -c "curl -fsS --max-time 30 --socks5-hostname 10.200.1.254:$2 http://203.0.113.10:8080/big | sha256sum | cut -d' ' -f1"
}

through "ours to Xray: XHTTP packet-up over HTTP/2" 31001
through "ours to Xray: XHTTP stream-up, obfuscated padding, PUT, session in a header" 31002
through "ours to Xray: XHTTP packets in headers by GET" 31003
through "ours to Xray: XHTTP over HTTP/3" 31004
through "ours to Xray: XHTTP stream-up over HTTP/3" 31007
through "ours to Xray: XHTTP download from another address" 31006
through "ours to Xray: gRPC" 31005
through "ours to sing-box: gRPC" 31008
through "Xray to ours: XHTTP packet-up over HTTP/2" 31201
through "Xray to ours: XHTTP stream-up, obfuscated padding, PUT, session in a header" 31202
through "Xray to ours: XHTTP over HTTP/3" 31203
through "Xray to ours: XHTTP stream-up over HTTP/3" 31209
through "Xray to ours: XHTTP packets by OPTIONS" 31204
through "Xray to ours: XHTTP stream-one" 31208
through "Xray to ours: XHTTP download from another address" 31207
through "Xray to ours: gRPC multiMode" 31205
through "Xray to ours: gRPC" 31206
through "sing-box to ours: gRPC" 32201
# A target that speaks first gets its banner to a client that sends nothing.
for case in "ours to Xray: XHTTP packet-up:31001" "ours to Xray: XHTTP stream-up:31002" "ours to Xray: XHTTP over HTTP/3:31004" \
	"Xray to ours: XHTTP packet-up:31201" "Xray to ours: XHTTP stream-one:31208"; do
	expect "${case%:*}, the server speaks first" banner client sh -c \
		"sleep 2 | curl -sS --max-time 3 --socks5-hostname 10.200.1.254:${case##*:} telnet://203.0.113.10:2222"
done
expect "ours downloaded from the other address" yes proxy sh -c 'ss -Htn state established dst 127.0.0.2:31101 | grep -q . && echo yes'
expect_log "ours took Xray's HTTP/3" proxy "inbound/vless[in-h3]: [user] inbound connection to 203.0.113.10:8080"

# An active prober gets from ours's XHTTP server what it gets from Xray's on the same path: Go's
# answers. The padding Xray adds past the path check is random, so only answers without it count.
for request in 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n' \
	'POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello' \
	'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' \
	'hello there\r\n\r\n' 'GET / HTTP/1.1\r\n\r\n'; do
	expect "XHTTP probe as Xray: ${request%%\\r*}" \
		"$(on client python3 /e2e/bin/http_probe.py 10.200.1.254 31101 example.com "$request")" \
		client python3 /e2e/bin/http_probe.py 10.200.1.254 31301 example.com "$request"
done
h2_head() {
	on client sh -c "curl -sk --http2 --max-time 3 -o /dev/null -D - https://10.200.1.254:$1/ | tr -d '\r' | sed 's/^date: .* GMT\$/date: <date>/' | paste -sd'|'"
}
expect "XHTTP probe as Xray over HTTP/2" "$(h2_head 31101)" client sh -c \
	"curl -sk --http2 --max-time 3 -o /dev/null -D - https://10.200.1.254:31301/ | tr -d '\r' | sed 's/^date: .* GMT\$/date: <date>/' | paste -sd'|'"
