#!/bin/sh
# Target services on 203.0.113.10: HTTP on tcp/8080 serving "ok", 8 MiB of random data with its
# sha256 and a rule-set, UDP echo on udp/9000, iperf3 on tcp/5201-5208, idle connections on
# tcp/7000, a banner the server sends first on tcp/2222 and DNS on port 53.
set -eu

ip addr add 203.0.113.10/32 dev lo

mkdir -p /www
echo ok > /www/index.html
head -c 8388608 /dev/urandom > /www/big
sha256sum < /www/big | cut -d" " -f1 > /www/big.sha256
echo '{"version": 3, "rules": [{"domain_suffix": "remote.example"}]}' > /www/rule-set.json
httpd -f -p 8080 -h /www &
for port in $(seq 5201 5208); do iperf3 -s -B 203.0.113.10 -p $port -D; done
python3 /e2e/bin/hold.py serve 203.0.113.10 7000 &
socat TCP4-LISTEN:2222,bind=203.0.113.10,reuseaddr,fork SYSTEM:'echo banner' &
python3 /e2e/bin/dns.py serve 203.0.113.10 &
python3 /e2e/bin/udp_batch.py echo 203.0.113.10 9001 &
# Not a forking socat: the empty datagram a socat client sends at its end of input may reach a
# second child, whose empty echo then overtakes the data and ends the client before it.
exec python3 /e2e/bin/udp_batch.py echo 203.0.113.10 9000
