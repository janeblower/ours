# Shared protocol checks, including TCP, UDP, payload integrity and TLS refusal.
. scenarios/trojan/check.sh
. scenarios/trojan/probes.sh
# On the path, gobwas/ws refuses what is not an upgrade, and leaves the connection open.
probe "the path without an upgrade" \
	'HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 37\r\n\r\nhandshake error: bad "Upgrade" header <open>' \
	'GET /trojan HTTP/1.1\r\nHost: example.com\r\n\r\n'
probe "the path with another version" \
	'HTTP/1.1 426 Upgrade Required\r\nContent-Type: text/plain; charset=utf-8\r\nSec-WebSocket-Version: 13\r\nContent-Length: 51\r\n\r\nhandshake error: bad "Sec-WebSocket-Version" header <open>' \
	'GET /trojan HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n'
