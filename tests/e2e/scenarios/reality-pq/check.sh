# VLESS over REALITY: the client's traffic is taken by tproxy and sent through a REALITY
# outbound to a REALITY inbound of the same process, whose handshake site is an HTTPS inbound on
# loopback with a chain as long as a real site's. Firefox (tcp/8080) and Chrome (the rest) both
# offer the X25519MLKEM768 share an Xray server requires. A prober of the REALITY port gets
# the site's certificate.

expect "tcp through firefox" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "server speaks first" banner client sh -c 'sleep 2 | socat -T3 - TCP4:203.0.113.10:2222'
expect "udp through chrome" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect_log "tcp went through the firefox outbound" proxy "outbound/vless[firefox]: outbound connection to 203.0.113.10:8080"
expect_log "udp went through the chrome outbound" proxy "outbound/vless[chrome]: outbound packet connection to 203.0.113.10:9000"
expect "a prober meets the site" ok client python3 -c '
import socket, ssl
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
with context.wrap_socket(socket.create_connection(("10.200.1.254", 8443), timeout=5), server_hostname="example.com") as tls:
    print("ok" if b"example.com" in tls.getpeercert(binary_form=True) else "other certificate")
'

# Ours only, as Xray: the server signs each handshake with ML-DSA-65 (`mldsa65_seed`), and a
# client that expects another key (`mldsa65_verify`) refuses it. sing-box has neither option.
if [ "$PROXY" = ours ]; then
	on client curl -sS --max-time 3 http://203.0.113.10:5201/ >/dev/null 2>&1 || true
	expect_log "a client expecting another ML-DSA-65 key refuses the server" proxy "outbound/vless[wrong-key]"
	expect_log "and it is the certificate it refuses" proxy "invalid peer certificate"
fi
