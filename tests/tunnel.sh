#!/usr/bin/env bash
# Tests cx-tuntap with a real TUN adapter and needs no root: it runs in a
# network namespace of its own, with a second one as the far network. It
# touches no network of the machine. It needs curl, darkhttpd, dnsmasq, dig and iproute2.
#   go build . && tests/tunnel.sh
set -u
cd "$(dirname "$0")/.."
if [ "${1:-}" != inside ]; then
	# Its own process namespace ends every helper with the test.
	exec timeout -k 5 60 unshare -Urnpf --mount-proc --kill-child "$0" inside
fi

work=$(mktemp -d)
failures=0
near_pids=()
finish() {
	kill "${near_pids[@]}" "$far" 2>/dev/null
	rm -rf "$work"
}
check() { # name, wanted, got
	if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: wanted '$2', got '$3'"; failures=$((failures + 1)); fi
}

# The far network has a web server at 198.51.100.7, and the proxy server at
# 192.0.2.2, which is the only address the near side reaches by itself.
ip link set lo up
unshare -n sleep 60 & far=$!
trap finish EXIT
sleep 0.3
ip link add near0 type veth peer name far0 netns "$far"
ip addr add 192.0.2.1/24 dev near0; ip link set near0 up
ip route add default via 192.0.2.2
in_far() { nsenter -t "$far" -n "$@"; }
in_far ip link set lo up; in_far ip addr add 198.51.100.7/32 dev lo
in_far ip addr add 192.0.2.2/24 dev far0; in_far ip link set far0 up
mkdir "$work/www"; echo "hello from far" >"$work/www/a.txt"; head -c 20000000 /dev/urandom >"$work/www/big"
in_far darkhttpd "$work/www" --addr 198.51.100.7 --port 80 >/dev/null 2>&1 & near_pids+=($!)
in_far dnsmasq --no-daemon --conf-file=/dev/null --no-resolv --no-hosts --user=root --bind-interfaces --listen-address=198.51.100.7 --address=/far.test/198.51.100.7 >/dev/null 2>&1 & near_pids+=($!)
sleep 0.5

tuntap() { ./cx-tuntap -capture "$@" >"$work/log" 2>&1 & tunnel=$!; sleep 1.5; }
tuntap_stop() { kill -INT "$tunnel" || failures=$((failures + 1)); wait "$tunnel"; }
get() { curl -s -m 5 "http://198.51.100.7$1"; }

tuntap -default accept
check "accept passes a connection on" "hello from far" "$(get /a.txt)"
curl -s -m 5 http://198.51.100.7:81/; check "a closed port is refused" 7 $?
curl -s -m 20 http://198.51.100.7/big | cmp - "$work/www/big"; check "20 MB arrive whole" 0 $?
tuntap_stop
check "no capture rule stays" 3 "$(ip rule | wc -l)"

tuntap -default accept -deny 198.51.100.0/24
curl -s -m 5 http://198.51.100.7/a.txt; check "deny blocks" 7 $?
tuntap_stop

in_far ${CX:-cx} --enable=net,cipher --output-mode=instant programs/proxy ++mode=server ++listen-host=192.0.2.2 ++listen-port=8388 ++password=secret >"$work/server" 2>&1 & near_pids+=($!)
${CX:-cx} --enable=net,cipher --output-mode=instant programs/proxy ++mode=client ++listen-port=1080 ++server-host=192.0.2.2 ++server-port=8388 ++password=secret >"$work/client" 2>&1 & near_pids+=($!)
tuntap -allow 192.0.2.2 programs/socks5-capture.cx 127.0.0.1 1080
check "a captured connection goes through the encrypted proxy" "hello from far" "$(get /a.txt)"
curl -s -m 20 http://198.51.100.7/big | cmp - "$work/www/big"; check "20 MB arrive whole through the proxy" 0 $?
curl -s -m 20 --limit-rate 1k http://198.51.100.7/big -o /dev/null & slow=$!; sleep 2
check "a stalled download holds up no other" "hello from far" "$(get /a.txt)"
kill "$slow"
check "the CX program decided" 1 "$(grep -c '198.51.100.7 80: socks5 127.0.0.1:1080 by program' "$work/log" | awk '{print ($1>=2)}')"
check "nothing else left the machine" 0 "$(grep ' tcp ' "$work/log" | grep -c '198.51.100.7.*accept')"
check "a name is looked up through the proxy" 198.51.100.7 "$(dig +short +time=5 +tries=1 @198.51.100.7 far.test)"
tuntap_stop
[ "$failures" = 0 ] || { cat "$work/log" "$work/server" "$work/client"; exit 1; }
