# An active prober's requests to the transport's port and what sing-box's Go server answers:
# a refusal keeps the connection, a request it cannot parse closes it. `Date` is shown as <date>.
# probe <name> <want> <request>
probe() {
	expect "probe: $1" "$2" client python3 /e2e/bin/http_probe.py 10.200.1.254 8443 example.com "$3"
}

not_found='HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n'
probe "another path" "$not_found <open>" 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'
probe "two requests on one connection" "$not_found$not_found <open>" \
	'GET / HTTP/1.1\r\nHost: example.com\r\n\r\nPOST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello'
probe "asked to close" 'HTTP/1.1 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\nConnection: close\r\n\r\n <closed>' \
	'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'
probe "HTTP/1.0" 'HTTP/1.0 404 Not Found\r\nDate: <date>\r\nContent-Length: 0\r\n\r\n <closed>' 'GET / HTTP/1.0\r\n\r\n'
probe "not HTTP" 'HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request <closed>' \
	'hello there\r\n\r\n'
probe "no Host" 'HTTP/1.1 400 Bad Request: missing required Host header\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request: missing required Host header <closed>' \
	'GET / HTTP/1.1\r\n\r\n'
