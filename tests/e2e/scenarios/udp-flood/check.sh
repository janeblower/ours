# Separate echo destinations prevent the target's flood queue from delaying useful replies.
if report=$(on client python3 /e2e/bin/udp_pressure.py 203.0.113.10 3); then
    echo "  ok   useful UDP under flood: $report"
else
    echo "  FAIL useful UDP under flood: $report"
    failed=1
fi
expect "TCP after UDP flood" ok client curl -fsS --max-time 5 http://203.0.113.10:8080/
