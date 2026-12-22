# Shared protocol checks, including TCP, UDP, payload integrity and TLS refusal.
. scenarios/trojan/check.sh
. scenarios/trojan/probes.sh
probe "the path without an upgrade" "$not_found <open>" 'GET /trojan HTTP/1.1\r\nHost: example.com\r\n\r\n'
probe "an upgrade without a key" 'HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nDate: <date>\r\n\r\n <open>' \
	'GET /trojan HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'
probe "an upgrade to the path as an absolute target" 'HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nDate: <date>\r\n\r\n <open>' \
	'GET http://example.com/trojan HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'
# Without h2c the HTTP/2 preface is a request like another, answered and closed.
probe "the HTTP/2 preface" 'HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\nConnection: close\r\n\r\n <closed>' \
	'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
