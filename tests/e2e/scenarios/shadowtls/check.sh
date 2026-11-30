# ShadowTLS v3 in front of Shadowsocks 2022: the client's traffic is taken by tproxy, sent
# through the shadowsocks outbound, whose detour is the shadowtls outbound, to a shadowtls
# inbound in the same process. The handshake server is a TLS 1.3 inbound of the same process on
# loopback. The shadowtls inbound hands the connection to the shadowsocks inbound, and from
# there it reaches the target through direct. TCP only: ShadowTLS carries no packets.

expect "tcp" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "tcp 8 MiB intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
	client sh -c 'curl -fsS --max-time 20 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "8 parallel downloads intact" 8 client sh -c \
	'sum=$(curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256); for i in 1 2 3 4 5 6 7 8; do (curl -fsS --max-time 30 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1) & done | grep -c "$sum"'
expect_log "the shadowsocks inbound took it from shadowtls" proxy "inbound/shadowsocks[ss-in]: inbound connection to 203.0.113.10:8080"

# A client that does not sign its ClientHello is a prober: it gets the handshake server's
# certificate, as the real site would answer.
expect "a prober meets the handshake server" ok client python3 -c '
import socket, ssl
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
with context.wrap_socket(socket.create_connection(("10.200.1.254", 8443), timeout=5), server_hostname="example.com") as tls:
    print("ok" if b"example.com" in tls.getpeercert(binary_form=True) else "other certificate")
'
