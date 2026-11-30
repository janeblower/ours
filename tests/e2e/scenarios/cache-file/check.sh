# The cache file: fake addresses given out before a restart still route by their domain after
# it, and giving out goes on where it stopped. The same configuration runs on sing-box.

ask() {
	echo "python3 /e2e/bin/dns.py query 192.0.2.53 $*"
}

expect "a fake address" 198.18.0.2 client sh -c "$(ask www.fake.example)"
# A restart keeps the container's files; `up` would make a new container without them.
docker compose -p "$project" restart -t 5 proxy >/dev/null 2>&1
for _ in $(seq 50); do
	on proxy sh -c 'ss -Hltn | grep -q :7895' && break
	sleep 0.1
done
expect "giving out goes on after a restart" 198.18.0.3 client sh -c "$(ask www2.fake.example)"
expect "the domain keeps its address" 198.18.0.2 client sh -c "$(ask www.fake.example)"
expect "the fake address routes by its domain" ok client sh -c "curl -fsS --max-time 3 http://198.18.0.2:8080/ || echo failed"
expect_log "the domain behind it" proxy "found fakeip domain: www.fake.example"
