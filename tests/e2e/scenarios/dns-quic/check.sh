# DNS over QUIC and over HTTP/3 to a quinn endpoint on the target, which answers each with its
# own address, so a check sees which transport carried the query. The endpoint is a test example
# of this repository, built for musl and copied in, as neither image has one.

endpoint_target=x86_64-unknown-linux-musl
(cd ../.. && cargo build -q -p ours-mod-dns --example quic_endpoint --target $endpoint_target)
endpoint_bin=${CARGO_TARGET_DIR:-$(cd ../.. && pwd)/target}/$endpoint_target/debug/examples/quic_endpoint
docker compose -p "$project" cp "$endpoint_bin" target:/tmp/quic_endpoint >/dev/null
for file in server.pem server.key; do
	docker compose -p "$project" cp "../../modules/system/tls/tests/data/$file" target:/tmp/$file >/dev/null
done
on target sh -c '/tmp/quic_endpoint 203.0.113.10 /tmp/server.pem /tmp/server.key >/tmp/quic.log 2>&1 &'
on target sh -c 'for i in $(seq 50); do grep -q READY /tmp/quic.log && exit; sleep 0.1; done; cat /tmp/quic.log'

ask() {
	echo "python3 /e2e/bin/dns.py query 192.0.2.53 $*"
}

expect "DoQ" 198.51.100.53 client sh -c "$(ask www.doq.example)"
expect "DoQ again on the kept connection" 198.51.100.53 client sh -c "$(ask two.doq.example)"
expect "DoH3" 198.51.100.54 client sh -c "$(ask www.doh3.example)"
expect "DoH3 again" 198.51.100.54 client sh -c "$(ask two.doh3.example)"
# A failed exchange leaves the hijacked query unanswered in both implementations.
expect "a wrong certificate name fails" "failed: timed out" client sh -c "$(ask www.wrong.example)"
