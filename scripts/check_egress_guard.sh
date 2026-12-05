#!/bin/sh
# Linux root smoke test: isolated LAN, router and WAN. The outer mount and
# network namespaces keep every route, named namespace and firewall private.
set -eu
if [ "${1:-}" != --isolated ]; then
    exec unshare --mount --net --propagation private -- "$0" --isolated
fi
cd "$(dirname "$0")/.."
export PYTHONPATH=$PWD
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
work=$(mktemp -d)
trap 'ip netns pids lan | xargs -r kill; ip netns pids wan | xargs -r kill; rm -rf "$work"' EXIT
ip link set lo up
for dev in lan wan; do
    ip netns add "$dev"
    ip link add "$dev" type veth peer name eth0 netns "$dev"
    ip link set "$dev" up
    ip -n "$dev" link set eth0 up
    ip -n "$dev" link set lo up
done
ip addr add 192.0.2.1/24 dev lan
ip -6 addr add 2001:db8:1::1/64 dev lan nodad
ip -n lan addr add 192.0.2.2/24 dev eth0
ip -n lan -6 addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n lan route add default via 192.0.2.1
ip -n lan -6 route add default via 2001:db8:1::1
ip addr add 198.51.100.1/24 dev wan
ip -6 addr add 2001:db8:2::1/64 dev wan nodad
ip -n wan addr add 198.51.100.2/24 dev eth0
ip -n wan addr add 198.51.100.3/32 dev eth0
ip -n wan -6 addr add 2001:db8:2::2/64 dev eth0 nodad
ip -n wan route add default via 198.51.100.1
ip -n wan -6 route add default via 2001:db8:2::1
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
# Counters at each destination see actual packets without a working egress,
# proxy server, DNS service, WAN NAT, external DNS or packet-capture tooling.
ip netns exec wan nft -f - <<'NFT'
table inet witness {
    counter blocked4 { }
    counter direct4 { }
    counter blocked6 { }
    chain input {
        type filter hook input priority -100; policy accept;
        ip daddr 198.51.100.2 udp dport 9999 counter name blocked4
        ip daddr 198.51.100.3 udp dport 9999 counter name direct4
        ip daddr 198.51.100.3 tcp dport 443 counter name direct4
        ip6 daddr 2001:db8:2::2 udp dport 9999 counter name blocked6
    }
}
NFT
nft -f - <<'NFT'
table inet witness {
    counter dns4 { }
    counter dns6 { }
    chain input {
        type filter hook input priority 10; policy accept;
        ip daddr 192.0.2.1 udp dport 53 counter name dns4
        ip6 daddr 2001:db8:1::1 udp dport 53 counter name dns6
    }
}
NFT
cat >"$work/send.py" <<'PY'
import socket, sys, time
for i in range(int(sys.argv[1])):
    for ip, port in [
        ("198.51.100.2", 9999), ("198.51.100.3", 9999),
        ("2001:db8:2::2", 9999), ("192.0.2.1", 53), ("2001:db8:1::1", 53),
    ]:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"probe", (ip, port))
    with socket.socket() as sock:
        sock.settimeout(.05)
        sock.connect_ex(("198.51.100.3", 443))
    if i == 0 and len(sys.argv) > 2:
        open(sys.argv[2], "w").close()
    time.sleep(.005)
PY
traffic() { ip netns exec lan python3 "$work/send.py" "$@"; }
count() {
    case "$1" in
        dns*) nft list counter inet witness "$1";;
        *) ip netns exec wan nft list counter inet witness "$1";;
    esac | awk '/packets /{print $2}'
}
# Allow veth neighbour discovery to converge before recording baselines.
for attempt in 1 2 3 4 5; do
    traffic 5
    [ "$(count blocked6)" -gt 0 ] && break
    sleep 1
done
for name in blocked4 direct4 blocked6 dns4 dns6; do test "$(count "$name")" -gt 0; done
python3 -c 'import asyncio; from kitewrt import egress_guard as g; assert asyncio.run(g.ensure(["wan"],["198.51.100.3"]))'
for name in blocked4 direct4 blocked6 dns4 dns6; do count "$name" >"$work/$name"; done
# Exercise both relevant reset operations under continuous traffic. The legacy
# and compat mangle tables are deliberately allowed to become completely empty.
traffic 100 "$work/sending" &
sender=$!
while [ ! -e "$work/sending" ]; do kill -0 "$sender"; sleep .01; done
for backend in iptables-legacy iptables-nft; do
    "$backend" -t mangle -A PREROUTING -i lan -p udp --dport 9999 -d 198.51.100.2 -j DROP
    "$backend" -t mangle -F
done
nft add table inet fw4
nft flush table inet fw4
nft delete table inet fw4
wait "$sender"
for name in blocked4 blocked6 dns4 dns6; do test "$(count "$name")" -eq "$(cat "$work/$name")"; done
# Both UDP and TCP make it to the explicitly bypassed endpoint on each iteration.
test "$(count direct4)" -ge "$(( $(cat "$work/direct4") + 200 ))"
# An outage closes the direct exception, captured traffic and local client
# DNS, and still allows the router's own node diagnostics and LAN UI.
nft -f - <<'NFT'
table inet outage_witness {
    counter captured { }
    counter admin { }
    chain input {
        type filter hook input priority 20; policy accept;
        udp dport 5204 counter name captured
        udp dport 5205 counter name admin
    }
}
NFT
iptables-legacy -t mangle -A PREROUTING -i lan -p udp --dport 5204 -j MARK --set-mark 0x2023
local_packets() {
    ip netns exec lan python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b"probe",("192.0.2.1",5204)); s.sendto(b"ui",("192.0.2.1",5205))'
}
local_count() { nft list counter inet outage_witness "$1" | awk '/packets /{print $2}'; }
local_packets
test "$(local_count captured)" -eq 1
test "$(local_count admin)" -eq 1
python3 -c 'import asyncio; from kitewrt import egress_guard as g; assert asyncio.run(g.block_lan()); assert asyncio.run(g.block_lan())'
direct_before=$(count direct4)
for name in blocked4 blocked6 dns4 dns6; do count "$name" >"$work/$name"; done
traffic 5
local_packets
test "$(local_count captured)" -eq 1
test "$(local_count admin)" -eq 2
for backend in iptables-legacy iptables-nft; do "$backend" -t mangle -F; done
nft add table inet fw4
nft delete table inet fw4
traffic 5
for name in blocked4 blocked6 dns4 dns6; do test "$(count "$name")" -eq "$(cat "$work/$name")"; done
test "$(count direct4)" -eq "$direct_before"
python3 -c 'import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"node-probe",("198.51.100.3",9999))'
test "$(count direct4)" -eq "$((direct_before + 1))"
python3 -c 'import asyncio; from kitewrt import egress_guard as g; assert asyncio.run(g.unblock_lan()); assert asyncio.run(g.unblock_lan())'
traffic 5
test "$(count direct4)" -gt "$((direct_before + 1))"
test "$(count blocked4)" -eq "$(cat "$work/blocked4")"
python3 -c 'import asyncio; from kitewrt import egress_guard as g; assert asyncio.run(g.block_lan())'
python3 -c 'import asyncio; from kitewrt import egress_guard as g; assert asyncio.run(g.release()); assert asyncio.run(g.release())'
traffic 5
for name in blocked4 blocked6 dns4 dns6; do test "$(count "$name")" -gt "$(cat "$work/$name")"; done
echo "PASS: zero unintended WAN/DNS packets across resets; outage closes bypass/marked input and preserves admin/output; healthy bypass and Off restored"
