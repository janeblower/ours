# Rule-sets of every kind: inline, a local source file, a local binary one and one downloaded
# from the target, then the local source file changed while running. The same configuration
# runs on sing-box, so both must decide alike.

# Requests the target with this Host: "ok", or "failed" when the connection is rejected.
host() {
	echo "curl -fsS --max-time 3 -H 'Host: $1' http://203.0.113.10:8080/ 2>/dev/null || echo failed"
}

expect "outside every rule-set" ok client sh -c "$(host www.ok.example)"
expect "inline" failed client sh -c "$(host www.inline.example)"
expect "local source" failed client sh -c "$(host www.local.example)"
expect "local binary" failed client sh -c "$(host www.binary.example)"
expect "remote" failed client sh -c "$(host www.remote.example)"

on proxy sh -c 'echo "{\"version\": 3, \"rules\": [{\"domain_suffix\": \"changed.example\"}]}" > /run/proxy/local.json'
sleep 1
expect "a changed local file applies" failed client sh -c "$(host www.changed.example)"
expect "what it no longer has passes" ok client sh -c "$(host www.local.example)"
