# ShadowTLS v2 in front of Shadowsocks 2022, wired as in the shadowtls scenario: tproxy, the
# shadowsocks outbound over the shadowtls one, a shadowtls inbound of the same process whose
# handshake server is a TLS inbound on loopback, the shadowsocks inbound, the target. TCP only.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "8 parallel downloads intact" 8 client sh -c \
	'sum=$(curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256); for i in 1 2 3 4 5 6 7 8; do (curl -fsS --max-time 30 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1) & done | grep -c "$sum"'
expect_log "the shadowsocks inbound took it from shadowtls" proxy "inbound/shadowsocks[ss-in]: inbound connection to 203.0.113.10:8080"

expect "a prober meets the handshake server" ok client python3 -c '
import socket, ssl
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
with context.wrap_socket(socket.create_connection(("10.200.1.254", 8443), timeout=5), server_hostname="example.com") as tls:
    print("ok" if b"example.com" in tls.getpeercert(binary_form=True) else "other certificate")
'

# A ClientHello of TLS 1.2 with no cipher suite the handshake server knows: that server answers
# with an alert and closes. The reference leaves such a client open until it sends something
# more (docs/architecture/differences/protocols.md).
if [ "$PROXY" = ours ]; then
	expect "the handshake server's close reaches the client" refused client python3 /e2e/bin/probe.py refused 10.200.1.254 8443 \
		160301002d010000290303000000000000000000000000000000000000000000000000000000000000000000000213ff0100
else
	echo "  skip ($PROXY does not pass on the handshake server's close)"
fi
