# OpenWrt platform notes

Reference notes for running kitewrt on OpenWrt. Validated on a GL.iNet Flint 2
(GL-MT6000, MediaTek Filogic 830 / MT7986 quad-core Cortex-A53, OpenWrt 21.02
base / GL.iNet 4.x firmware, fw3 + iptables-legacy, ~6 GB overlay, 1 GB RAM),
and on the stock-OpenWrt targets in the table below. Updated 2026-08.

## Hardware / firmware compatibility

kitewrt is firmware-driven, not model-driven. It should work on any OpenWrt
router that satisfies:

- **CPU**: aarch64 / x86_64 / armv7. The installer detects via `uname -m` and
  fetches the matching sing-box release (one Go binary per arch). That binary is
  glibc-linked, so on a musl-only OpenWrt the installer adds a loader shim
  (symlink the musl loader to the glibc loader path the binary requests) — a
  no-op on GL.iNet firmware, which ships a glibc-compat layer.
- **OpenWrt 21.02+** (incl. GL.iNet firmware), with `opkg`, `fw3`, `uci`.
- **The iptables TPROXY target** (`iptables-mod-tproxy`, or built into the
  kernel). The installer probes it by adding a real rule, not by asking opkg —
  a module can be built in with no package, and a package can be installed
  whose module won't load. A missing target is a hard stop.
- **Full iproute2 (`ip-full`).** busybox's built-in `ip` applet caps route-table
  IDs at 255 and the capture needs table 2023, so this is a hard requirement,
  not a nicety. Probed the same way — by adding a real `ip rule … lookup 2023` —
  and a hard stop if it cannot be installed, because the install otherwise
  succeeds end to end and nothing is ever proxied. GL.iNet firmware already
  ships it, which is why this went unnoticed for months.
- **Optional: `ipset` + the `xt_set` match**, for `bypass_address`. Probed the
  same way. Absent, the capture works and the bypass just does nothing.
- **≥ 256 MB RAM** and **enough free overlay for python3 + the python deps +
  the sing-box binary** (~140 MB; the installer pre-flights this). sing-box +
  uvicorn run ~80 MB resident. Small-flash devices
  (8/16 MB) won't fit python3 — kitewrt targets routers with a roomy overlay
  (the Flint 2 has ~6 GB).

> **fw4/nftables (OpenWrt 22.03+):** kitewrt was built on 21.02's fw3 +
> iptables-legacy and **also runs on 22.03+ fw4/nftables**. Measured on a stock
> 22.03.6 x86-64 box with no iptables at all: install 140 s, exit 0; the
> pre-flight's `opkg install iptables` pulls `xtables-nft-multi`; the capture
> installs; and a LAN client got HTTP 200 through the tunnel via a fake IP, with
> the TPROXY counter moving and the exit node logging the connection. The three
> uci rules land in the nft ruleset.
>
> Three caveats this file used to state as verified were **measured false** on
> that box, and are corrected here rather than deleted, because they read as
> facts and were not:
>
> - The router-origin MSS clamp *does* apply. It is a `config include` script,
>   and firewall4 runs those — flushed and reloaded, the rule came straight back
>   into `mangle/POSTROUTING`.
> - `iptables-mod-tproxy` *does* exist in the 22.03 feed and is what the
>   pre-flight installs (`iptables-mod-tproxy - 1.8.7-7`).
> - A `firewall restart` does *not* take the capture with it. fw4 rebuilds only
>   `table inet fw4`; the capture lives in `table ip mangle`, and the chain, the
>   PREROUTING jump and the `ip rule` all survived.
>
> There is also no uci *zone* — `setup_firewall` deletes the tun-era
> `kitewrt_singbox` / `kitewrt_lan2singbox` sections on every install.
>
> **The real fw4 friction is timing.** On 22.03 the first apply failed twice
> over roughly three minutes (`sing-box is not listening on tproxy port 7895`)
> before settling, against ~15 s on 21.02. The watchdog carries it and the
> dashboard correctly reads "not captured" throughout — but expect a red
> dashboard for a few minutes after the first install on 22.03.

## What has actually been run, and on what

Every row was installed from scratch with the real installer and then checked
**end to end** — a LAN client reaching the internet through the tunnel, with the
TPROXY counters moving and the exit node logging the connection. That distinction
matters here more than usual: this project once passed pre-flight 6/6 green and
reported a healthy daemon on a router where nothing was ever proxied, because
busybox's `ip` caps route-table IDs at 255 and only GL.iNet firmware ships full
iproute2. "The daemon is healthy" is not evidence.

| target | kernel | firewall | python | install |
|---|---|---|---|---|
| GL.iNet Flint 2, 21.02 base, aarch64 | 5.4 | fw3 | 3.9 | daily driver |
| stock 21.02.7, x86-64 | 5.4 | fw3 | 3.9 | 137 s |
| stock 22.03.6, x86-64 | 5.10 | fw4 | 3.10 | 140 s |
| stock 23.05.5, aarch64 | 5.15 | fw4 | 3.11 | 64 s |
| stock 24.10.0, aarch64 | 6.6 | fw4 | 3.11 | 55 s |
| stock 24.10.0, x86-64 | 6.6 | fw4 | 3.11 | 143 s |
| stock 24.10.0, **armv7** | 6.6 | fw4 | 3.11 | 2 m 57 s (emulated) |

Untested: mips/mipsel (those routers have 8–16 MB of flash and are excluded by
the ~140 MB requirement anyway), and any firmware other than stock OpenWrt or
GL.iNet's. **No armv7 run has happened on real hardware** — that row is
emulated, which is also why its install time is three times the others.

### Facts that differ per architecture

- **The sing-box release is dynamically linked on x86-64 and static on armv7.**
  x86-64 asks for `/lib64/ld-linux-x86-64.so.2` and will not start on musl
  without `ensure_loader_shim`; the armv7 build has no `PT_INTERP` at all and
  runs with the shim symlink moved aside. Do not conclude either way from
  whichever arch you happen to have — the comment in `parsers.py` claimed both,
  at different times, and both were wrong as a general statement.
- **`uname -m` does not name the musl loader.** armv7 reports `armv7l` while the
  loader is `/lib/ld-musl-armhf.so.1`, so an exact-form check reports glibc on a
  musl box.
- **The musllinux wheel tag is `musllinux_1_1`, not `_1_2`.** `pydantic-core` is
  the only compiled dependency, and it publishes `_1_1` for x86_64, aarch64 and
  armv7l and nothing newer.

### Facts about the tools, which are not the tools you think

- **`tar` is busybox, and busybox tar rewrites hostile member names itself.**
  It strips a leading `/` and resolves `..`, landing the file inside the
  extraction directory — and `tar tzf` prints the *already-rewritten* name, so a
  name-based guard on its output can never fire. bsdtar does neither: it lists
  and extracts those names verbatim. A guard written against one is inert on the
  other, and `tar` is whatever the router ships.
- **What busybox tar does honour is a link member.** A symlink named as the
  file you are about to extract survives, and a following `chmod +x`
  dereferences it — as root, across filesystems, onto a path the archive chose.
  Verified on 21.02.7. Check member *type*, not member name.
- **busybox `ip` caps route-table IDs at 255**, and the capture needs 2023.
  `ip-full` (iproute2) is a hard requirement, not a nicety; on GL.iNet firmware
  it is already there, which is why this went unnoticed for months.
- **busybox `command -v` takes exactly one argument.** `command -v a b c`
  reports only `a`, silently, with rc=0.
- **`/bin/sh` is ash.** Bash-isms fail, and macOS `/bin/sh` is bash, so a
  script tested on the admin machine proves nothing about the router. Test
  shell changes under `dash` at minimum.

### Facts that differ per OpenWrt version

- **21.02 ships Python 3.9; 22.03 ships 3.10; 23.05 and 24.10 ship 3.11.**
  ARM64 and x86-64 use the firmware interpreter to bootstrap a separate
  Python 3.15 runtime for the daemon. ARMv7 requires firmware Python 3.11+.
  Use `--probe` to choose the Python version and CPU for offline wheels.
- **On 22.03+ `/sbin/fw3` is a symlink to fw4.** kitewrt takes its "fw3" path
  and it works, because fw4 accepts the fw3 UCI syntax — but any `command -v
  fw3` detection is a false positive there. (`--probe` resolves symlinks for
  exactly this reason, and prints `fw3: /sbin/fw3 -> fw4`.)
- **fw4 does run `config include` shell scripts** (the MSS clamp applies), and a
  `firewall restart` does **not** take the capture with it, because the capture
  lives in `table ip mangle` while fw4 rebuilds only `table inet fw4`. On fw3 a
  restart *does* flush it. Both measured.
- **`iptables-mod-tproxy` exists in the 22.03+ feeds** and is what the pre-flight
  installs, through the `iptables-nft` compat shim.
- **fw4 renders a UCI rule's `dest='wan'` as a jump into `drop_to_wan`**, a
  chain containing only the devices in the fw4 `wan` zone. When nothing is in
  that zone the chain is *empty* and the rule silently drops nothing — a stock
  armsr install ships exactly that. `dest='*'` renders as a flat rule in
  `forward`, ahead of the zone dispatch, and is the only form that does not
  depend on how the user assigned their interfaces. Config order is preserved,
  so an ACCEPT written before a DROP really does precede it.
- **The first apply after an install can take minutes on 22.03/24.10** (measured
  at ~80 s and ~3 min against ~15 s on 21.02) before the capture settles. The
  watchdog carries it and the dashboard correctly reads "not captured"
  throughout, but expect a red dashboard on first install.

## SSH access

OpenWrt SSH (dropbear) lands `root` in a normal POSIX shell with real exit
codes — no structured CLI, no `exec sh` wrapper. The installer (`installer/`,
run from your Mac) uses one persistent connection: `Router.run()` for commands,
and **raw bytes** over the command's stdin for file uploads (dropbear ships no
SFTP server by default). Not base64, which is what it used to be: that needs a
*decoder on the router*, and a stock OpenWrt x86 build has neither the busybox
`base64` applet nor `openssl`, so the install died at the first upload.

Enable SSH/root in the GL.iNet UI (Applications → … or LuCI) before installing.
At runtime the daemon needs **no** SSH or router API — it runs locally on the
router, generates `config.json`, and drives sing-box via the local Clash API
and the procd init script. SSH is install-time only.

## What the installer lays down

```
/usr/bin/sing-box              official sing-box binary, pinned version + pinned SHA-256
                               (dynamically glibc-linked on x86-64/aarch64 — the installer
                                shims the musl loader; the armv7 build is static)
/usr/lib/kitewrt/kitewrt/      the daemon package source
/usr/lib/kitewrt/vendor/       python deps (fastapi/uvicorn/httpx/pydantic/websockets)
/etc/kitewrt/data/             daemon state (state.json, metrics)
/etc/kitewrt/mss-clamp.sh      the fw3/fw4 `config include` script
/etc/sing-box/config.json      generated by kitewrt
/etc/kitewrt/data/singbox-cache.db  fakeip map + selector choice (kept across a sysupgrade; rule-sets live in /etc/kitewrt/data/rulesets)
/etc/init.d/singbox            procd init (data plane)
/etc/init.d/kitewrt            procd init (the daemon, :8088)
/lib/upgrade/keep.d/kitewrt    carries /etc/kitewrt across a sysupgrade
```

python3 comes from opkg. The deps are installed by a **pinned uv**, downloaded to
`/tmp` (SHA-256 verified) and deleted afterwards — it is a build tool, not
runtime. There is no pip: uv installs into `/usr/lib/kitewrt/vendor` (`--target`,
no venv), put on `PYTHONPATH` by the init script.

> **Blocked GitHub / PyPI from the router?** *Three* downloads happen on the
> router: sing-box and **uv** (both GitHub) and the wheels (PyPI). Pre-download
> them on a machine that can reach them and drop them into
> `installer/artifacts/` — the sing-box release tarball **and** the uv tarball,
> each named exactly as GitHub publishes it, plus optionally `wheels/*.whl`. The
> installer uses them instead of fetching. Pre-placing only sing-box is the
> common mistake: the install then fails at step `[2/6]` instead. See
> `installer/artifacts/README.md` for the exact filenames.

> The deps are **exact pins with hashes**, in the checked-in
> `installer/resources/requirements.txt` — the versions CI tested, not a range
> resolved on the router. Build offline wheels for the daemon runtime.
> If the wheel bundle is incompatible the installer falls back to PyPI.

> pydantic v2 pulls `pydantic-core` (a Rust wheel), the only compiled
> dependency. uv resolves the `musllinux_1_1_*` build for the router's arch — it
> publishes `_1_1` for x86_64, aarch64 and armv7l and nothing newer. An arch with
> no musllinux wheel would have to build from source (no toolchain on the
> router); the install-time import smoke-test catches that there rather than at
> first boot.

## Capture: a hand-managed TPROXY divert

The data plane is one sing-box process with a `tproxy` inbound, plus a
loopback HTTP-proxy inbound for the daemon's own egress:

```jsonc
{ "type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895 }
{ "type": "http",   "tag": "local-proxy-in", "listen": "127.0.0.1", "listen_port": 7896 }
```

`kitewrt/divert.py` owns the netfilter side: a `mangle/PREROUTING` chain that
escapes loopback, the uplinks, the reserved ranges and (optionally) an ipset of
bypassed destinations, then TPROXYs everything else to `:7895` under fwmark
`0x2023` — with an `ip rule` and a `local default` route in table 2023 to make
that mark deliverable, and an `INPUT` accept at position 1 so fw3's `syn_flood`
and zone dispatch don't eat it first. See ARCHITECTURE.md for the ordering and
why each line is there.

**This replaced a tun inbound, for throughput.** Measured on this same VM
kernel (iperf3, client→router→server): plain forwarding 5.98 Gb/s, tun
`stack: mixed` 185 Mb/s, tun `stack: gvisor` + mtu 9000 1.10 Gb/s, tproxy
3.54 Gb/s. A tun hands up raw IP packets so the proxy runs TCP in userspace;
TPROXY hands over an established socket. (The tun actually in place at the time
of the migration was the gvisor one, so the honest like-for-like is ~3x, not the
~19x against the original mixed stack.)

**On fw3 the capture does NOT survive a firewall *restart*.** This is the
opposite of the tun era and worth being explicit about. `auto_route`/`strict_route`
were policy routing — `ip rule`s in iproute2, a different subsystem from
netfilter — so `firewall reload` and even `firewall restart` left them alone. Our
chain lives in the mangle table, which fw3's `/etc/init.d/firewall restart`
rebuilds from scratch. A plain **reload** (WAN flap, PPPoE reconnect, DHCP renew,
`uci commit firewall`, LuCI "Save & Apply" — all reloads) leaves us alone; a
**restart** takes the chain with it.

**On fw4 (22.03+) neither does.** Measured: fw4 rebuilds only `table inet fw4`,
and the capture lives in `table ip mangle`, so the chain, the PREROUTING jump and
the `ip rule` all survived a restart. The failure below is therefore an fw3
problem in practice.

The independent On-mode nftables guard remains in place while the watchdog
rebuilds the missing capture. Forwarding to explicitly bypassed destinations
remains possible; other IPv4 egress through the forwarding hook is blocked.

**A dead listener is fail-closed**, which is the other half. TPROXY with no
socket behind it does not fall through — it black-holes TCP while ICMP keeps
working. That is why the rules go in only after sing-box is confirmed
listening, come out before it stops, and deliberately *stay* installed across
a reload (making the reload window fail-closed for free). It is also why
capture cleanup runs at daemon startup: a SIGKILL'd daemon otherwise leaves
the LAN dark behind a chain pointing at nothing. With VPN on, a boot guard
is installed before this cleanup.

**IPv4-only interception.** In On mode, a separate nftables table also
blocks external IPv6 forwarding and IPv6 DNS to the router. Explicit Off
releases this policy along with the capture and managed listener.

**Guard coverage.** The independent table survives ordinary fw3/fw4 reloads
and restarts. A router-wide `fw4 flush` explicitly deletes third-party tables
too. Vendor fast paths may also carry an already accelerated connection from
before On until its binding expires. On loss of the selected exit KiteWrt closes
both forwarded and intercepted LAN traffic and evicts connections marked by
Linux flow offload. On a GL-MT6000 with the vendor mtkhnat driver, KiteWrt
also flushes each active hardware flow table after installing the deny rules.
On firmware 4.11.2 a Wi-Fi download on a direct exception continued through
an upstream outage with the Linux guard alone. After hardware eviction the
same test delivered zero more bytes, new connections failed, and the router
could refresh a subscription. Firmware acceleration settings were preserved.
Other vendor fast paths require target-specific verification. The router's own outbound connections remain
available for recovery. The isolated Linux packet check in
`scripts/check_egress_guard.sh` exercises both iptables backends, fw4 table
replacement, client DNS, explicit endpoint bypass and IPv4/IPv6 after Off.
Hardware flow offload requires a separate target-device test.

A node switch can use the live Clash selector. Off stops the process; On
starts it again with the current settings. The
route-independent boot kill-switch (`FORWARD` DROP, comment
`kitewrt-boot-killswitch`) covers startup until a fresh successful apply,
the intended selector, capture and an HTTPS test through the named outbound are confirmed. Router-origin NTP/DNS and
the UI remain available. VPN off releases it; VPN-on cancellation retains it
for the independent guard to supervise.

procd supervises sing-box with `respawn` (crash recovery), using the guarded
`guard.sh --launch-singbox` command before every exec. Paired INPUT guards hold
captured and local-proxy traffic until fresh selector/capture readiness, including
a cached-direct restore. The launcher uses managed Python where available and
firmware Python >=3.11 otherwise. Readiness cleanup shares a file lock with the
launcher. kitewrt's watchdog additionally catches a *wedged* sing-box (process up
but Clash API dead) and restarts it. Explicit Off stops the process and releases retained protection. Daemon shutdown with VPN on arms the FORWARD
guard before capture teardown.

## DNS

DNS lives entirely inside the sing-box config (`kitewrt/singbox/dns.py`) — five
resolvers: four mirroring the routing split, plus a bootstrap for the proxy
servers' own hostnames.

* `dns-fake` returns a synthetic IPv4 address for proxy-routed A queries.
  sing-box maps it back to the domain when routing. The proxy exit performs
  the real lookup. LAN clients receive no AAAA address under `ipv4_only`.
* `dns-proxy` carries other proxy-routed queries, such as HTTPS and TXT,
  over the selected VPN using DoH.
* `dns-direct` uses the router's resolver by default or the configured UDP
  resolver for direct destinations.
* `dns-bootstrap` uses the same DoH endpoint over the router's WAN socket
  for VPN server names without a pinned address. The DoH URL needs a numeric
  host to avoid a circular lookup. Omit the detour here. An explicit
  `detour: "direct"` passes `sing-box check` but fails at service startup.
* `dns-local` — the router's own resolver (`type: local` → dnsmasq) for `*.lan`
  and `localhost`, so LAN hosts reachable by name aren't fake-IP'd and proxied
  (the proxy can't resolve a private name).

**Direct connections use the router's resolver by default.** The direct outbound
explicitly uses `dns-direct` for names received through HTTP CONNECT or sniffing,
just as the DNS rules do for direct-routed client queries. This also applies
when a custom direct DNS server is configured.
Under the tun this was a hard deadlock: sing-box's `hijack-dns` rule pulled
dnsmasq's upstream queries back into sing-box, and it 0-byte'd the VPN on first
deploy. Under TPROXY the capture hooks PREROUTING only and dnsmasq's upstream is
router-origin (OUTPUT), so there is nothing to loop. **Measured on the live
Flint 2 (2026-10-07)** with `type: local`: 30/30 uncached regional domains
resolved (~40 ms), steady 3–7 ms afterwards, no sing-box or dnsmasq errors. So
an empty `direct_dns` — the default since state v4 — means the ISP's resolver
via dnsmasq, which is also the one that picks the right regional CDN.

**Server hostnames are pinned by the daemon** (`kitewrt/endpoints.py`).
`dns-bootstrap` resolved them per connection through a single DoH endpoint
(`disable_cache`), so that endpoint was a single point of failure: with it
unreachable, every dial through a domain-addressed node failed (measured). The
daemon now resolves each server hostname — the user's DoH, then
`1.1.1.1`/`1.0.0.1`/`8.8.8.8`/`8.8.4.4` (RFC 8484 GET over HTTP/1.1; Quad9 needs
HTTP/2 and is left out), then the router's resolver. Within each source,
KiteWrt prefers public IPv4. If there is no usable A record and the WAN has
an IPv6 route with a public source address, it also checks AAAA. A local
UDP socket lookup checks the route to each IPv6 candidate without sending
data. The delay test checks actual connectivity.

The daemon keeps a public unicast address in `state.json` and writes it into
the outbound's `server` (TLS `server_name` stays the hostname). Round-robin
changes within the chosen family keep the current address while it remains
in the answer. If the WAN route disappears, KiteWrt omits the unavailable
IPv6 address from the running configuration but retains the cached address
for recovery. Restoring a backup skips IPv6 pins without a local route.
A local route check runs every 30 seconds for the selected name when it
depends on IPv6. A route change triggers an apply and DNS refresh, including
when IPv6 comes up after boot. A failed connection alone does not select
another address. Unpinned names, including gRPC authorities, use
`dns-bootstrap` with `prefer_ipv4` when the router has an IPv6 route at
configuration time and `ipv4_only` otherwise.

Only the router uses this IPv6 transport. IPv6 server addresses never enter
the LAN hosts map, IPv4 direct routes or kernel bypass set. LAN DNS and the
direct outbound keep their IPv4-only strategy. The forwarding guard still
blocks public IPv6 until the user switches the VPN off.

The resolver refreshes the cache every 30 minutes. While the VPN is on,
a change to the selected host requests an apply immediately. Other changes
wait for a test or selection that needs the new address, a real configuration
reload or the next start. An unchanged scheduled subscription refresh only
updates its timestamp. Manual refresh still requests an apply for the selected
subscription. A delay test whose target changed cannot authorize a switch.

Until a reload, LAN DNS and both direct-routing exceptions use the same
addresses as the running proxy. A separate LAN client may therefore see a
previous address for an idle node. If that IP now belongs to a known shared
edge, KiteWrt requests an immediate update. Otherwise the first obsolete
dedicated /32 starts a shared timer. The first successful refresh tick after
23½ hours requests an apply, normally within a day. Further rotations and
live selections do not extend the timer. It clears if all exempt addresses
return. DNS failure alone keeps the last good address. With the VPN off,
refreshes update only the cache.

## QUIC

QUIC/HTTP3 (UDP/443) flows through the tunnel. The capture TPROXYs UDP as well
as TCP (`_chain_rules` emits a tcp *and* a udp rule at each of its two TPROXY
points) and sing-box relays the datagrams natively, so no tun stack is involved
at all. Earlier builds — on the old `system` tun stack, which did not relay UDP —
blocked UDP/443 with a `{network: udp, port: 443, action: reject}` route rule and
fell apps back to HTTP/2 over TCP. **That reject rule is no longer needed; remove
it from any rules preset that still carries it.**

What the capture cannot carry is everything that is neither TCP nor UDP: TPROXY
has no target for ICMP, GRE, ESP, 6in4 or SCTP, so the chain ends in a `DROP`
rather than let them egress in the clear. Fragmented UDP is fine —
`nf_defrag_ipv4` reassembles before the chain, and a 3000-byte datagram matched
the UDP TPROXY rule as one packet.

## Congestion control (BBR)

The proxy uplink is a long-RTT, sometimes-lossy path. The kernel default `cubic`
treats loss as congestion and collapses the window on it; **BBR** models the
path's bandwidth/RTT and ignores non-congestion loss, holding throughput where
cubic dips. The installer enables it (`ensure_bbr`: `kmod-tcp-bbr` +
`net.ipv4.tcp_congestion_control=bbr`, persisted in `/etc/sysctl.d/` +
`/etc/modules.d/`). Best-effort — a kernel without a matching kmod keeps cubic.
It applies to TCP-carrier nodes (vless/trojan) and direct TCP; hysteria2 carries
its own (Brutal) congestion control over QUIC and doesn't depend on this.

## Security notes

1. **kitewrt web UI is unauthenticated**, bound on the LAN. Anyone on the LAN
   can flip the VPN. Intentional for home use; lock down before exposing. The
   installer adds a fw3 rule dropping WAN→:8088 as defense-in-depth (on top of
   OpenWrt's default WAN-input REJECT).
2. **sing-box binary fetched over HTTPS** from GitHub releases, version-pinned
   **and SHA256-verified** — the install fails closed on a mismatch, on an arch
   with no pinned hash, *and* when `sha256sum` cannot produce one. None of those
   degrade to a warning any more: it runs as root and is the whole data plane.
   The same applies to the uv tarball. Both tarballs are also refused if any
   member is a link or a non-plain file, or if any member name traverses — a
   name check alone cannot see a link member, and busybox `tar` rewrites hostile
   *names* itself while honouring a symlink that a following `chmod +x`
   dereferences as root.
3. The OpenWrt `lan` zone has `input ACCEPT`, so the UI on :8088 is reachable
   from the LAN without an extra firewall rule.
4. **IPv6 policy follows VPN intent.** Capture uses IPv4. While VPN is on,
   the separate `inet kitewrt_guard` table blocks forwarded public IPv6 and
   rejects IPv6 DNS queries to the router. Explicit VPN off removes the table,
   restoring the firmware's IPv6 routing and DNS policy.
5. **SSRF guard on fetched URLs.** Subscription / rules / rule-set URLs are
   refused if they point at a non-public address — both IP-literals and
   hostnames that resolve to loopback / link-local (cloud metadata) / reserved.
   Private LAN addresses are allowed so you can self-host. Subscription/rules
   URLs also need an `http(s)://` scheme.
6. **NTP boot gate.** After a power-loss reboot a router with no RTC starts with
   an unset clock; the daemon waits (bounded) for the clock to look sane before
   bringing a TLS-validating proxy up, so a "cert not yet valid" rejection
   doesn't keep the LAN dark until NTP lands.
7. **Subscription size cap.** At most a few hundred servers are taken from one
   subscription, bounding the config size a malicious/oversized provider can
   produce on a low-RAM router.

## References

- [sing-box documentation](https://sing-box.sagernet.org/)
- [OpenWrt firewall (fw3) — includes](https://openwrt.org/docs/guide-user/firewall/firewall_configuration)
- [OpenWrt procd init scripts](https://openwrt.org/docs/guide-developer/procd-init-scripts)
