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
