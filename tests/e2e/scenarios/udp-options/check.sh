# Docker bridges use veth endpoints; lower both legs without touching host interfaces.
on proxy ip link set wan0 mtu 600
on proxy ip link set lan0 mtu 600
on client ip link set lan0 mtu 600
on target ip link set wan0 mtu 600
expect "udp_fragment=true preserves 4096-byte datagram" 203.0.113.10 client python3 /e2e/bin/udp_options.py 10.200.1.254 1080 203.0.113.10 4096
expect "udp_fragment=false permits small datagram" 203.0.113.10 client python3 /e2e/bin/udp_options.py 10.200.1.254 1081 203.0.113.10 128
expect "udp_fragment=false forbids oversized outbound" silent client python3 /e2e/bin/udp_options.py 10.200.1.254 1081 203.0.113.10 4096
expect "direct defaults to fragment allowed" 203.0.113.10 client python3 /e2e/bin/udp_options.py 10.200.1.254 1082 203.0.113.10 4096
expect "inbound udp_fragment=false permits small reply" 203.0.113.10 client python3 /e2e/bin/udp_options.py 10.200.1.254 1085 203.0.113.10 128
# Go 1.14.4's SOCKS UDP ASSOCIATE opens its ephemeral socket outside the listener's
# socket-option controls. Ours deliberately applies udp_fragment there as well.
if [ "$PROXY" = ours ]; then
    expect "SOCKS inbound fragment policy reaches associate socket (ours)" silent client python3 /e2e/bin/udp_options.py 10.200.1.254 1085 203.0.113.10 4096
fi
expect "udp_connect with domain unmapping disabled" 203.0.113.10 client python3 /e2e/bin/udp_options.py 10.200.1.254 1083 echo.example 128
expect "default domain unmapping restores original domain" echo.example client python3 /e2e/bin/udp_options.py 10.200.1.254 1084 echo.example 128
expect "connected UDP over SOCKS detour preserves large packet" 203.0.113.10 client python3 /e2e/bin/udp_options.py 10.200.1.254 1086 203.0.113.10 4096
expect "tproxy reply socket permits fragmentation" 203.0.113.10 client python3 /e2e/bin/udp_options.py raw 203.0.113.10 9001 4096
if [ "$PROXY" = ours ]; then
    mark=$(log_mark proxy)
    on proxy /e2e/bin/ours-reload.sh flipped.yaml
    expect_log --since "$mark" "socket policy reload committed" proxy "reloaded ("
    expect "SOCKS association takes new fragment policy after reload" 203.0.113.10 client python3 /e2e/bin/udp_options.py 10.200.1.254 1085 203.0.113.10 4096
    expect "tproxy new reply socket forbids fragmentation after reload" silent client python3 /e2e/bin/udp_options.py raw 203.0.113.10 9001 4096
    expect "tproxy small reply still works after reload" 203.0.113.10 client python3 /e2e/bin/udp_options.py raw 203.0.113.10 9001 128
fi
