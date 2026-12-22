# `ours client` on a file written by hand, with the list of peers in the column of its key and
# comments around and inside its items: what it adds and removes, what it leaves alone, and then
# ours started with the edited file, which lets the added client and a kept one through and the
# removed one not. The clients are sing-box, each behind a mixed inbound of its own.
# sing-box has no such command, so this checks our implementation only.

if [ "$PROXY" != ours ]; then
	echo "  skip (\`ours client\` is ours)"
	return 0
fi

edited=/run/proxy/clients.yaml
names="ours client list -c $edited | awk '/^  / { print \$1, \$3 }' | paste -sd,"

expect "the peers are listed" "laptop 10.8.0.2/32,tablet 10.8.0.3/32,phone 10.8.0.4/32" proxy sh -c "$names"
expect "a client is added" "" proxy sh -c \
	"ours client add wg --name new --format sing-box -c $edited >/run/proxy/new.json 2>/run/proxy/add.log || cat /run/proxy/add.log"
expect "a client is removed" "" proxy sh -c \
	"ours client remove wg tablet -c $edited >/run/proxy/remove.log 2>&1 || cat /run/proxy/remove.log"
expect "the peers after both" "laptop 10.8.0.2/32,phone 10.8.0.4/32,new 10.8.0.5/32" proxy sh -c "$names"
expect "only the removed peer's lines are gone" "$(sed -n '/# lost in a taxi/,/10.8.0.3/p' "scenarios/$SCENARIO/clients.yaml")" \
	proxy sh -c "diff /scenario/clients.yaml $edited | sed -n '/^---/d; s/^-//p'"

on proxy sh -c "mkdir -p /dev/net && mknod /dev/net/tun c 10 200 && ours run -c $edited >/run/proxy/edited.log 2>&1 &"
expect "ours starts with the edited file" started proxy sh -c \
	'for _ in $(seq 50); do grep -q "ours started" /run/proxy/edited.log && echo started && break; sleep 0.1; done'
on proxy python3 /scenario/peers.py
through="curl -fsS --max-time 5 --retry 5 --retry-connrefused --retry-delay 1 http://203.0.113.10:8080/"
expect "the added client gets through" ok proxy $through -x socks5://127.0.0.1:1081
expect "a kept client gets through" ok proxy $through -x socks5://127.0.0.1:1082
expect "the removed client does not" failed proxy sh -c \
	'curl -fsS --max-time 5 -x socks5://127.0.0.1:1083 http://203.0.113.10:8080/ 2>/dev/null || echo failed'
expect "both came by the endpoint" "10.8.0.2 10.8.0.5" proxy sh -c \
	"sed -n 's/.*inbound\/wireguard\[wg\]: inbound connection from \([0-9.]*\):.* to 203.0.113.10:8080$/\1/p' /run/proxy/edited.log | sort -u | paste -sd' '"
[ $failed = 0 ] || on proxy sh -c 'tail -n 20 /run/proxy/*.log'
