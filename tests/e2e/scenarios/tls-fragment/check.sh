# Each SOCKS listener selects one TLS option combination, independent of sniffing.

# sing-box 1.14.4's randomized fingerprint offers curves its Go TLS then refuses ("CurvePreferences
# includes unsupported curve"), so it fails every connection: randomized is checked on ours only.
reference_refuses() {
    case "$PROXY:$1" in
    ours:*) return 1 ;;
    *:randomized*) echo "  skip $1 (sing-box randomized offers curves its TLS refuses)"; return 0 ;;
    esac
    return 1
}
i=0
for name in go-packet go-record go-both chrome-packet chrome-record chrome-both randomized-packet randomized-record randomized-both tls12-record; do
    port=$((1080 + i))
    if reference_refuses "$name"; then i=$((i + 1)); continue; fi
    expect "$name TCP" ok client curl -fsS --max-time 15 --socks5-hostname "10.200.1.254:$port" http://203.0.113.10:8080/
    want=$(on client curl -fsS --max-time 10 http://203.0.113.10:8080/big.sha256)
    expect "$name 8 MiB intact" "$want" client sh -c "curl -fsS --max-time 30 --socks5-hostname 10.200.1.254:$port http://203.0.113.10:8080/big | sha256sum | cut -d' ' -f1"
    i=$((i + 1))
done
for name in go chrome randomized; do
    port=$((1080 + i))
    if reference_refuses "$name"; then i=$((i + 1)); continue; fi
    expect "$name rejects wrong certificate name" rejected client sh -c "if curl -fsS --max-time 10 --socks5-hostname 10.200.1.254:$port http://203.0.113.10:8080/ >/dev/null 2>&1; then echo accepted; else echo rejected; fi"
    i=$((i + 1))
done

# A VLESS server refusing bytes of no client answers as Caddy does, then close_notify and FIN.
# sing-box resets it: an intended difference.
if [ "$PROXY" = ours ]; then
	expect "vless: a line of garbage inside TLS" "HTTP/1.1 400 Bad Request close_notify fin" proxy python3 /e2e/bin/tls_close.py 127.0.0.1 8443 example.com line:100
else
	echo "  skip (a refused client answered as Caddy answers is ours; sing-box resets it)"
fi
