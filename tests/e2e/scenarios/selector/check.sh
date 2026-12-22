# The urltest group's first member is unavailable until its first asynchronous check.
for attempt in $(seq 50); do
    if on client curl -fsS --max-time 1 http://203.0.113.10:8080/ >/dev/null 2>&1; then break; fi
    sleep 0.1
done
expect "TCP selected member" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
expect "8 MiB through group intact" "$(on client curl -fsS --max-time 5 http://203.0.113.10:8080/big.sha256)" \
    client sh -c 'curl -fsS --max-time 30 http://203.0.113.10:8080/big | sha256sum | cut -d" " -f1'
expect "UDP selected member" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
expect "UDP multi packet flow" "one two three" client sh -c \
    'for word in one two three; do echo $word; sleep 0.2; done | socat -T1 - UDP4:203.0.113.10:9000 | paste -sd " "'

# Our diff/reload policy is checked here; Go restarts the process on SIGHUP.
if [ "$PROXY" = ours ]; then
    expect "diff rebuilds the changed selector" yes proxy sh -c \
        'ours check -c /scenario/ours.yaml --diff /scenario/changed.yaml | grep -F "rebuild  outbound[choice]  (its own options changed)" >/dev/null && echo yes'
    on client sh -c 'python3 /e2e/bin/hold.py watch 203.0.113.10 7000 > /tmp/group-held 2>&1 &'
    for attempt in $(seq 20); do
        on client grep -q open /tmp/group-held && break
        sleep 0.1
    done
    expect "held TCP is established" open client tail -n1 /tmp/group-held
    mark=$(log_mark proxy)
    reloading on proxy /e2e/bin/ours-reload.sh changed.yaml
    expect_log --since "$mark" "group reload committed" proxy "reloaded ("
    expect "held TCP survives selector replacement" open client tail -n1 /tmp/group-held
    expect "new TCP takes changed selection" failed client sh -c \
        'curl -fsS --max-time 3 http://203.0.113.10:8080/ 2>/dev/null || echo failed'
    mark=$(log_mark proxy)
    reloading on proxy /e2e/bin/ours-reload.sh ours.yaml
    expect_log --since "$mark" "restoring reload committed" proxy "reloaded ("
    expect "TCP after restoring selection" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
    expect "UDP after restoring selection" ping client sh -c 'printf ping | socat -T2 - UDP4:203.0.113.10:9000'
fi
