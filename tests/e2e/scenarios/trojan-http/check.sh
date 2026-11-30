# Shared protocol checks, including TCP, UDP, payload integrity and TLS refusal.
. scenarios/trojan/check.sh
. scenarios/trojan/probes.sh
# On the path the tunnel opens with Go's head, which announces a chunked body it never sends.
probe "the path" 'HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nDate: <date>\r\nTransfer-Encoding: chunked\r\n\r\n <open>' \
	'GET /trojan HTTP/1.1\r\nHost: example.com\r\n\r\n'
