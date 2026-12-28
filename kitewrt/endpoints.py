"""Remembered IP addresses for the VPN servers' own hostnames.

A server addressed by name (`ams.example.net`) used to be resolved by sing-box
itself, through `dns-bootstrap`: DoH to one IP-literal endpoint, dialed off the
tunnel, with `disable_cache` so every new connection resolved again. That made
one DoH endpoint a single point of failure for the whole VPN. Measured on the
live router with the bootstrap endpoint unreachable: every connection through
a domain-addressed node failed with `lookup …: dial tcp …:443` — and DoH is
precisely what Russian ISPs have started blocking.

So the daemon resolves server hostnames itself, from several sources in turn —
the user's own DoH if they set one, a short built-in list of public DoH
endpoints, and finally the router's resolver — and writes the answer into the
generated config. The last good address is kept in `state.json` across DNS
failures. Ignore cached IPv6 addresses while their route is down. A server's
transport may use IPv6 even though LAN capture and bypass remain IPv4-only.

The order matters. Encrypted DNS first, because the reason `dns-bootstrap`
existed at all was a plain-UDP ISP resolver returning a stale answer for a
server whose address had just moved. The router's resolver is the fallback, not
the default; an answer from it is still only accepted if it is a public unicast
address. That catches a sinkhole (0.0.0.0, 127.x, a private block-page
address) — not an ISP block page served from a public IP, which looks like any
other answer; DoH coming first is what guards against that.

A changed dial address costs a sing-box restart. Keep an address while it is
among the answers, and defer changes to idle nodes until they are needed.
The persisted cache can therefore be newer than the running configuration.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import socket
import struct
from collections.abc import Iterable
from time import monotonic
from typing import Any

import httpx

from kitewrt.http import request_bytes
from kitewrt.state import Data, ResolvedEndpoint, active_host, now_iso, server_for_ref

logger = logging.getLogger(__name__)

# RFC 8484 endpoints that answer a binary GET over HTTP/1.1, measured from the
# router's WAN (2026-10-07). Two providers, two addresses each. Quad9 needs
# HTTP/2 (505 over 1.1); AdGuard and Yandex did not answer at all.
BUILTIN_DOH = (
    "https://1.1.1.1/dns-query",
    "https://1.0.0.1/dns-query",
    "https://8.8.8.8/dns-query",
    "https://8.8.4.4/dns-query",
)

REFRESH_INTERVAL_S = 1800
# Leave one polling interval within a day for retiring stale /32 exemptions.
MAX_STALE_BYPASS_S = 24 * 3600 - REFRESH_INTERVAL_S
_TIMEOUT_S = 5.0


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def server_hostnames(snap: Data) -> set[str]:
    """Every server host across all subscriptions that is a name, not an IP."""
    return {srv.host for sub in snap.subscriptions for srv in sub.servers if not is_ip(srv.host)}


# Transports that are routinely fronted by a CDN: the address such a node dials
# is a shared edge (Cloudflare anycast), not the operator's machine.
_CDN_TRANSPORTS = frozenset({"ws", "grpc", "httpupgrade", "h2", "http", "xhttp", "splithttp"})


def server_addresses(snap: Data) -> list[str]:
    """The VPN servers' own IPv4 addresses as /32s: IP-literal hosts plus the
    remembered addresses of named ones.

    These go into the capture's bypass set. A LAN device that connects to one
    of them is (almost always) running its own client to that same server —
    Shadowrocket on a laptop, say. Captured, its tunnel rode inside ours: two
    layers of encryption for nothing, and every sing-box restart (a deploy, a
    rules change) cut the device's own long-lived connection. Measured on the
    live router: each kitewrt redeploy stalled a streaming session on a Mac
    running Shadowrocket to the same server. The router already talks to these
    addresses directly, so letting the device do the same reveals nothing new.

    **Not for CDN-fronted nodes** (ws / grpc / … transports). Their address is
    a shared edge that serves countless unrelated sites; bypassing it would send
    all LAN traffic to those sites around the tunnel, and the subscription's
    author would get to choose which (red-team finding). Those nodes are left
    captured — a device's own tunnel to them is merely double-wrapped.
    """
    return [f"{ip}/32" for ip in sorted(set(bypass_endpoints(snap).values()))]


def _classify(snap: Data) -> tuple[dict[str, str], set[str]]:
    result: dict[str, str] = {}
    shared_ips: set[str] = set()
    for sub in snap.subscriptions:
        for srv in sub.servers:
            ip = srv.host
            if not is_ip(ip):
                ep = snap.endpoints.get(srv.host)
                if ep is None:
                    continue
                ip = ep.ip
            # IPv6 is for the router's own outbound only. It can never become
            # a static LAN answer, a direct route or a kernel /32 exemption.
            if ":" in ip or not acceptable(ip):
                continue
            network = srv.params.get("net" if srv.type == "vmess" else "type", "").lower()
            if network in _CDN_TRANSPORTS or srv.params.get("plugin"):
                shared_ips.add(ip)
            else:
                result[srv.host] = ip
    return result, shared_ips


class InstalledEndpoints:
    """One generation of outbound pins, static DNS answers and /32 exemptions."""

    def __init__(self, snap: Data) -> None:
        self.pins = dict(snap.endpoints)
        self.exemptions = set(bypass_endpoints(snap).values())
        self.stale_since: float | None = None

    def refresh_due(self, snap: Data) -> bool:
        """Retire shared edges now and batch other withdrawals for at most a day."""
        dedicated, shared = _classify(snap)
        if not self.exemptions.isdisjoint(shared):
            return True
        if self.exemptions.issubset(dedicated.values()):
            self.stale_since = None
            return False
        now = monotonic()
        if self.stale_since is None:
            self.stale_since = now
        return now - self.stale_since >= MAX_STALE_BYPASS_S

    def for_comparison(self, snap: Data, required_hosts: set[str] | None = None) -> Data:
        """Compare live settings without picking up unrelated background DNS.

        Only substitute the address cache. Credential, rule, transport and
        subscription changes still go through the full structural comparison.
        """
        if snap.endpoints == self.pins or self.refresh_due(snap):
            return snap
        required = set(required_hosts or ())
        active = active_host(snap)
        if active is not None:
            required.add(active)
        for host in required:
            before, after = self.pins.get(host), snap.endpoints.get(host)
            if (before.ip if before else None) != (after.ip if after else None):
                return snap
        return snap.model_copy(update={"endpoints": self.pins})


def bypass_endpoints(snap: Data) -> dict[str, str]:
    """The same dedicated endpoints drive LAN DNS answers and kernel bypass."""
    result, shared_ips = _classify(snap)
    # An automatic /32 exemption must never short-circuit a user IP deny.
    # Remove it from DNS, the TPROXY rule and the kernel set together. Leave
    # final decisions (including order and port qualifiers) to sing-box.
    if result:
        candidates = {ipaddress.IPv4Address(ip) for ip in result.values()}
        for rule in snap.rules:
            if rule.get("action") != "reject" and rule.get("outbound") != "block":
                continue
            ranges = rule.get("ip_cidr", [])
            if not ranges:
                continue
            matched = set()
            for cidr in ranges if isinstance(ranges, list) else [ranges]:
                try:
                    network = ipaddress.ip_network(cidr, strict=False)
                except (ValueError, TypeError):
                    return {}  # Candidate validation will report the malformed prefix.
                matched.update(ip for ip in candidates if ip in network)
            denied = candidates - matched if rule.get("invert") else matched
            shared_ips.update(str(ip) for ip in denied)
    return {host: ip for host, ip in result.items() if ip not in shared_ips}


def pin(outbound: dict[str, Any], host: str, endpoints: dict[str, ResolvedEndpoint]) -> None:
    """Point an outbound at the remembered address of its host, if there is one.

    The name must survive everywhere the server checks it:

    * TLS: every outbound builder writes `server_name` explicitly (the `sni`
      parameter, or the host), so the certificate is still checked against
      the name.
    * WebSocket: the Host header is only written when the link carries
      `host=`. Without it sing-box sends the dial address — after pinning, the
      IP — and a CDN-fronted node answers with its default vhost or an error
      (red-team finding). So the name is written into the header here.
    * gRPC: sing-box has no option for the `:authority` it sends, so a gRPC
      node is left dialing its name rather than risk it.
    """
    ep = endpoints.get(host)
    if ep is None or outbound.get("server") != host or not acceptable(ep.ip):
        # Not a public address (a crafted backup, a corrupted state file):
        # dial the name instead — never pin a node onto loopback or the LAN.
        return
    transport = outbound.get("transport") or {}
    if transport.get("type") == "grpc":
        return
    outbound["server"] = ep.ip
    if transport.get("type") == "ws":
        headers = transport.setdefault("headers", {})
        headers.setdefault("Host", host)


_GLOBAL_V6 = ipaddress.IPv6Network("2000::/3")
_DOC_V6 = ipaddress.IPv6Network("3fff::/20")  # not private on older Python


def acceptable(ip: str) -> bool:
    """Only pin public unicast destinations, including in restored backups."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not addr.is_global or addr.is_multicast:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        return True
    # is_global alone can include scoped, site-local, mapped and translated
    # addresses. In particular a mapped address could dial IPv4 via an AAAA.
    return (
        addr in _GLOBAL_V6
        and addr not in _DOC_V6
        and addr.scope_id is None
        and addr.sixtofour is None
    )


def ipv6_available(ip: str = "2606:4700:4700::1111") -> bool:
    """Ask the kernel for a route and source address without sending a packet.

    UDP connect to a numeric literal does no DNS lookup or handshake. This
    cannot prove upstream reachability; the normal delay test still does that.
    """
    if not socket.has_ipv6 or ":" not in ip or not acceptable(ip):
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.connect((ip, 443))
            return acceptable(probe.getsockname()[0])
    except OSError:
        return False


def active_ipv6_route(snap: Data) -> tuple[str, bool] | None:
    """Monitor only names whose dial address can depend on the IPv6 route."""
    node = server_for_ref(snap, snap.active_server) if snap.vpn_on else None
    if node is None or is_ip(node.host):
        return None
    ip = snap.endpoint_ip(node.host)
    transport = node.params.get("net" if node.type == "vmess" else "type", "").lower()
    if not ip or transport == "grpc":
        return node.host, ipv6_available()
    return (node.host, ipv6_available(ip)) if ":" in ip else None


def unroutable_ipv6(snap: Data) -> set[str]:
    """Cached pins that can no longer be used by the router."""
    return {
        host for host, ep in snap.endpoints.items() if ":" in ep.ip and not ipv6_available(ep.ip)
    }


# --- DNS wire format (RFC 1035, RFC 3596), one A or AAAA query ---------------


def build_query(host: str, *, ipv6: bool = False) -> bytes:
    header = struct.pack(">HHHHHH", 0, 0x0100, 1, 0, 0, 0)  # id 0 per RFC 8484, RD
    # DNS label lengths count wire bytes, including the IDNA prefix.
    encoded = host.rstrip(".").encode("idna")
    labels = b"".join(bytes([len(p)]) + p for p in encoded.split(b"."))
    return header + labels + b"\x00" + struct.pack(">HH", 28 if ipv6 else 1, 1)


def _skip_name(msg: bytes, i: int) -> int:
    while True:
        n = msg[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:  # compression pointer: two bytes, ends the name
            return i + 2
        i += 1 + n


def parse_address_records(msg: bytes, *, ipv6: bool = False) -> list[str]:
    """Only IN records of the requested address family from the answer section."""
    wanted = (28, 1, 16) if ipv6 else (1, 1, 4)
    try:
        _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
        if flags & 0x000F:  # RCODE != NOERROR
            return []
        i = 12
        for _ in range(qd):
            i = _skip_name(msg, i) + 4
        out: list[str] = []
        for _ in range(an):
            i = _skip_name(msg, i)
            rtype, rclass, _, rdlen = struct.unpack(">HHIH", msg[i : i + 10])
            i += 10
            if i + rdlen > len(msg):
                raise ValueError("truncated DNS record")
            if (rtype, rclass, rdlen) == wanted:
                out.append(str(ipaddress.ip_address(msg[i : i + rdlen])))
            i += rdlen
        return out
    except (struct.error, IndexError) as exc:
        raise ValueError(f"malformed DNS response: {exc}") from exc


# --- sources -------------------------------------------------------------------


async def via_doh(
    client: httpx.AsyncClient, url: str, host: str, *, ipv6: bool = False
) -> list[str]:
    q = base64.urlsafe_b64encode(build_query(host, ipv6=ipv6)).decode().rstrip("=")
    raw = await request_bytes(
        client,
        "GET",
        url,
        max_bytes=65535,
        timeout_s=_TIMEOUT_S,
        params={"dns": q},
        headers={"accept": "application/dns-message"},
    )
    return parse_address_records(raw, ipv6=ipv6)


async def via_system(host: str, *, ipv6: bool = False) -> list[str]:
    """The router's own resolver (dnsmasq → the ISP's servers)."""
    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(
            host, None, family=socket.AF_INET6 if ipv6 else socket.AF_INET, type=socket.SOCK_STREAM
        ),
        timeout=_TIMEOUT_S,
    )
    seen: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in seen:
            seen.append(ip)
    return seen


def doh_sources(custom: str) -> list[str]:
    custom = custom.strip()
    return ([custom] if custom else []) + [u for u in BUILTIN_DOH if u != custom]


async def resolve(
    host: str, client: httpx.AsyncClient, doh_urls: Iterable[str]
) -> tuple[list[str], str] | None:
    """Prefer A within each source, keeping encrypted DNS ahead of plain DNS."""
    have_v6 = None
    for url in (*doh_urls, None):
        for ipv6 in (False, True):
            if ipv6:
                if have_v6 is None:
                    have_v6 = ipv6_available()
                if not have_v6:
                    break
            try:
                if url is None:
                    answers = await via_system(host, ipv6=ipv6)
                else:
                    answers = await via_doh(client, url, host, ipv6=ipv6)
            except Exception as exc:
                logger.debug("resolver %s for %s failed: %s", url or "system", host, exc)
                # Do not double the timeout for a blocked DoH service. System
                # getaddrinfo, however, raises even for an empty A answer.
                if url is not None:
                    break
                continue
            ips = (
                [ip for ip in answers if ipv6_available(ip)]
                if ipv6
                else [ip for ip in answers if ":" not in ip and acceptable(ip)]
            )
            if ips:
                return ips, url or "system"
    return None


# Hosts whose last resolve attempt failed and was already logged (see refresh).
_unresolved: set[str] = set()


async def refresh(
    state: Any, client: httpx.AsyncClient
) -> tuple[dict[str, ResolvedEndpoint], set[str]]:
    """Resolve every server hostname. Returns (changed addresses, hosts to forget).

    On resolver failure keep the last good address across temporary WAN loss.
    The caller commits the result and decides whether a live apply is needed.
    """
    snap = state.snapshot()
    hosts = server_hostnames(snap)
    _unresolved.intersection_update(hosts)
    sources = doh_sources(snap.dns.doh_url)
    changed: dict[str, ResolvedEndpoint] = {}
    forget = set(snap.endpoints) - hosts
    for host in sorted(hosts):
        res = await resolve(host, client, sources)
        current = snap.endpoints.get(host)
        if res is None:
            # Once per host per failure streak, not every 30 min.
            log = logger.debug if host in _unresolved else logger.warning
            _unresolved.add(host)
            if current is None:
                log("could not resolve server host %s to a usable address", host)
            else:
                log(
                    "could not resolve server host %s; keeping its last good address %s",
                    host,
                    current.ip,
                )
            continue
        if host in _unresolved:
            _unresolved.discard(host)
            logger.info("server host %s resolves again", host)
        ips, via = res
        if current is not None and current.ip in ips:
            continue
        changed[host] = ResolvedEndpoint(ip=ips[0], at=now_iso(), via=via)
        logger.info(
            "server host %s → %s (via %s)%s",
            host,
            ips[0],
            via,
            f", was {current.ip}" if current else "",
        )
    return changed, forget
