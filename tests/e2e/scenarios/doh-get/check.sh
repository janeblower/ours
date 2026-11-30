# Endpoints start after the proxy; DNS transports open lazily on the first query.
on target sh -c 'cat > /tmp/encrypted.py' < "scenarios/$SCENARIO/endpoint.py"
on target sh -c 'cat > /tmp/dns-server.pem' < "scenarios/$SCENARIO/server.pem"
on target sh -c 'cat > /tmp/dns-server.key' < "scenarios/$SCENARIO/server.key"
on target sh -c 'cat > /tmp/doh.py' < bin/doh.py
KIND=doh
on target sh -c "python3 /tmp/encrypted.py $KIND >/tmp/encrypted.log 2>&1 &"
for attempt in $(seq 50); do
    if on target sh -c 'ss -Hltn | grep -qE ":(8443|8853) "'; then break; fi
    sleep 0.1
done
expect "encrypted upstream via UDP interception" 203.0.113.10 client python3 /e2e/bin/dns.py query 192.0.2.53 www.target.example
expect "encrypted upstream via TCP interception" 203.0.113.10 client python3 /e2e/bin/dns.py query 192.0.2.53 www.target.example tcp
expect "upstream NXDOMAIN" NXDOMAIN client python3 /e2e/bin/dns.py query 192.0.2.53 nx.example
expect "second uncached name" 203.0.113.10 client python3 /e2e/bin/dns.py query 192.0.2.53 second.target.example
