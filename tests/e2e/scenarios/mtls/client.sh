#!/bin/sh
# One request to the target through the HTTPS proxy, with a client certificate:
#
#   client.sh <1_2|1_3> <certificate> [<name>]
#
# `-` for no certificate. A session saved under the name before is offered; without one the
# session of this connection is saved. Prints three words: `ticket` when the ClientHello sent
# carried one, else `plain`; `resumed` or `full`; `ok` when the target answered, else `refused`.
cd "$(dirname "$0")"
version=$1 certificate=$2 session=${3:+/tmp/session-$1-$3}
out=$(mktemp)

set -- -tls"$version"
[ "$certificate" = - ] || set -- "$@" -cert "$certificate.pem" -key "$certificate.pem"
if [ -s "$session" ]; then
	set -- "$@" -sess_in "$session"
elif [ -n "$session" ]; then
	set -- "$@" -sess_out "$session"
fi
printf 'GET http://203.0.113.10:8080/ HTTP/1.1\r\nHost: 203.0.113.10:8080\r\nConnection: close\r\n\r\n' |
	timeout 5 openssl s_client -connect 10.200.1.254:7895 -servername example.com \
		-CAfile ca.pem -verify_return_error -ign_eof -trace "$@" >"$out" 2>&1

# TLS 1.3 sends the ticket as the identity of a pre-shared key, TLS 1.2 in an extension that is
# empty without one.
if sed -n '/ClientHello/,/^Received/p' "$out" |
	grep -qE 'extension_type=psk\(41\)|extension_type=session_ticket\(35\), length=[1-9]'; then
	offered=ticket
else
	offered=plain
fi
grep -q '^Reused, ' "$out" && handshake=resumed || handshake=full
grep -qx 'ok' "$out" && answer=ok || answer=refused
echo "$offered $handshake $answer"
