# Process and neighbour conditions on a live kernel: the parsers are covered by unit tests over
# netlink and /proc fixtures; here the neighbour table and the lease file are the real ones.
#
# The client is a container on the `lan` network, so the proxy sees it as a neighbour, not as a
# local process: `find_process` has nothing to look up for its connections, as in sing-box.

# The lease names the client's MAC and hostname, and the rule on the hostname rejects its traffic.
expect "client blocked by its leased hostname" failed client sh -c 'curl -fsS --max-time 5 http://203.0.113.10:8080/ 2>/dev/null || echo failed'
expect_log "the neighbour was found" proxy "found neighbor: "
expect_log "the connection was refused" proxy "source_hostname=blocked-client => reject"
