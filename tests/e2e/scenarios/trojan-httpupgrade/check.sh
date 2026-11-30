# Shared protocol checks, including TCP, UDP, payload integrity and TLS refusal.
. scenarios/trojan/check.sh
. scenarios/trojan/probes.sh
probe "the path without an upgrade" "$not_found <open>" 'GET /trojan HTTP/1.1\r\nHost: example.com\r\n\r\n'
probe "an upgrade without a key" 'HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nDate: <date>\r\n\r\n <open>' \
	'GET /trojan HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'
