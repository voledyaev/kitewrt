# Using the UI

What each control does, what the dashboard is actually claiming, and the
behaviours that surprise people once traffic is flowing. For how the pieces work
underneath, see [ARCHITECTURE.md](../ARCHITECTURE.md).

The UI lives on `http://<router-lan-ip>:8088/` and is reachable from the LAN
only — the WAN side is DROPped by a firewall rule on purpose.

## What each control does

| Action | What it does |
|---|---|
| **Select a server** | With VPN on, switches the running selector. With VPN off, remembers the server for the next start. |
| **VPN on / off** | On starts sing-box, selects the server and installs LAN capture. Off stops the managed service and removes its interception so clients can use the router’s ordinary forwarding and DNS policies. You can request Off while On is being applied. |
| **DNS → advanced** | Overrides the DoH endpoint and direct resolver used by KiteWrt while VPN is on. See [DNS](./openwrt-notes.md#dns). |
| **Add / refresh a subscription** | Imports a URL or inline server link. Background refresh checks subscription lists about every six hours. |
| **Test / fastest** | Both require VPN on. Test measures delay through each server and updates the tiles. Fastest also selects the reachable server with the lowest measured delay. |
| **Set / refresh / reset rules** | Imports and validates a [routing document](./rules-format.md). Reset removes its rules and bypass networks and restores KiteWrt's built-in policy. |

## Reading the dashboard

**Captured** means the watchdog observed the IPv4 LAN capture rules. Destinations
can still use direct routes and bypass networks according to policy.
**No capture** means the VPN was requested but the expected firewall hook is
missing. The firewall reading alone cannot tell whether a packet was dropped or
forwarded. **Unverified** means a fresh reading for the requested state is
unavailable. **Off unconfirmed** means capture is gone but KiteWrt reported an
error. Use **Retry VPN off** to release any remaining forwarding guards.

![Dashboard showing a missing LAN capture with the VPN requested](./images/dashboard-leaking-dark.png)

When a provider removes the selected server, **Server missing** means LAN internet
is blocked. Refresh the subscription to check for its return, select another server,
or turn the VPN off. Deleting the selected subscription also leaves the VPN setting
unchanged. **LAN blocked** indicates that KiteWrt could not verify the selected
server. Forwarding resumes after verification succeeds. The router can retry an
HTTPS subscription refresh directly if the proxy path fails, so the provider can
see the router’s WAN address for that request. This includes an unexpected
disconnect while opening TLS through the proxy. Certificate validation
failures and TLS alerts do not trigger a direct retry.

**Router reachability** checks external sites from the router. With VPN on it
uses the local proxy and its routing rules. With VPN off it tests the direct
route. A time in milliseconds means the site returned the expected HTTP status.
An unexpected status (such as HTTP 302), a timeout, and a connection failure
appear separately. The Cloudflare site probe uses its public robots.txt.
The selected server's last delay test and the public IP observed by the
router's IP check are shown separately. During a route change the dashboard
waits for new results.

Router CPU, memory, temperature and WAN throughput are available in either
mode. Active flows and source addresses come from sing-box and can include
direct connections handled by that process. Traffic bypassing sing-box is
absent from these lists.

## Settings

DNS overrides, imported rules, skipped rules and the count of explicitly
bypassed networks are shown together.

![Settings showing DNS mode, the active routing document and its bypass networks](./images/settings-dark.png)

## Behaviour worth knowing

**No router credentials stored.** The installer needs your SSH password for the
session it runs from your laptop, but does **not** write it to the router, and
the daemon makes no authenticated firmware calls at runtime. Your *subscription*
credentials are a different matter — they necessarily live in
`/etc/kitewrt/data/state.json` and in the generated `config.json`, because
sing-box has to dial with them.

**DNS follows the active rules.** A proxy-routed IPv4 address query can receive
a synthetic address from the FakeIP range. sing-box maps that address back to
the hostname for the outbound connection. Direct DNS rules use the configured
direct resolver, and local names such as `*.lan` use the router's resolver.

KiteWrt resolves VPN server hostnames separately. It tries DoH, can fall
back to the router's resolver, and remembers the last successful address.
FakeIP replies have TTL 0 so a client can request a real address when it switches
to the router's ordinary DNS after VPN off.

Nothing here needs setting. **Settings → DNS → advanced** takes two optional
overrides — an encrypted DoH endpoint (IP literal) and a direct resolver — for
an ISP whose DNS is broken or hijacked, or a specific regional resolver.
Full detail: [DNS](./openwrt-notes.md#dns).

**QUIC flows through the tunnel.** The capture TPROXYs UDP as well as TCP, and
sing-box relays the datagrams natively, so QUIC/HTTP3 (UDP/443) works end-to-end
— no reject rule pushing apps back to HTTP/2. What the capture *can't* carry is
everything that is neither TCP nor UDP: TPROXY has no target for ICMP, GRE, ESP,
6in4 or SCTP, so the chain ends in a `DROP` rather than let them leak in the
clear. Consequence: with the VPN on, pinging a proxied address fails, while
pinging a bypassed one still works.

**The router itself is not captured.** The capture hooks `PREROUTING`, so only
traffic *arriving* from the LAN is diverted; the router's own traffic (opkg,
ntpd, LuCI) takes `OUTPUT` and goes out the WAN untouched. The daemon is the
exception, on purpose: its HTTP client points at a loopback HTTP inbound
sing-box exposes (`127.0.0.1:7896`), so subscription and rules fetches can take
the tunnel when it's up.

**Devices with their own VPN.** Select Off to test a device-local VPN using
the normal router connection. While capture is active, configured server
addresses and explicit bypass networks can still take direct routes.

**IPv6.** KiteWrt's tunnel captures IPv4. With VPN on it guards IPv6 egress
and IPv6 DNS to the router. Turning VPN off releases those restrictions and
restores the router's ordinary IPv6 policy.

**Rules use sing-box's native route-rule JSON.** No proprietary DSL. The
validator accepts `{"route": {"rules": [...]}}`, the `{"rules": [...]}`
shorthand, or a bare `[...]` array, with `outbound` of `proxy`/`direct`/`block`.
Pasted-in xray rules are rejected with a pointer to the new shape. See
[docs/rules-format.md](./rules-format.md).

**Local trust model.** The web UI is unauthenticated and bound to the LAN.
Anyone on the LAN can flip the VPN. Intentional for home use — lock it down
before exposing to untrusted networks.
