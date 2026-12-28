"""kitewrt.endpoints — remembered addresses for named VPN servers.

What it protects: a DoH block used to take down every domain-addressed node
(measured on the live router: `lookup ams…: dial tcp <doh-ip>:443` on every
connection, because sing-box re-resolved per dial through one DoH endpoint).
"""

from __future__ import annotations

import base64
import ipaddress
import socket
import struct
from unittest.mock import patch

import httpx
import pytest
from kitewrt import endpoints
from kitewrt.endpoints import (
    acceptable,
    build_query,
    doh_sources,
    parse_address_records,
    refresh,
    resolve,
    server_hostnames,
)
from kitewrt.singbox.config import build_config
from kitewrt.state import ActiveServerRef, Data, ResolvedEndpoint, State, Subscription
from kitewrt.vless import Server


def _answer(host: str, ips: list[str], *, rcode: int = 0, ipv6: bool = False) -> bytes:
    """A DNS response to `build_query(host)`, answers as compression pointers."""
    q = build_query(host, ipv6=ipv6)
    header = struct.pack(">HHHHHH", 0, 0x8180 | rcode, 1, len(ips), 0, 0)
    body = q[12:]
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        kind = 1 if addr.version == 4 else 28
        body += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 300, len(addr.packed)) + addr.packed
    return header + body


@pytest.mark.parametrize("ipv6,rrtype", [(False, 1), (True, 28)])
def test_idn_query_counts_encoded_label_bytes(ipv6, rrtype):
    wire = build_query("bücher.example.", ipv6=ipv6)
    assert wire[12:-4] == b"\x0dxn--bcher-kva\x07example\x00"
    assert wire[-4:] == struct.pack(">HH", rrtype, 1)


def test_wire_format_round_trip():
    msg = _answer("ams.example.net", ["87.199.195.89", "87.199.195.90"])
    assert parse_address_records(msg) == ["87.199.195.89", "87.199.195.90"]


def test_aaaa_wire_format_filters_wrong_family_and_truncated_records():
    msg = _answer("x.example", ["1.2.3.4", "2a03::1"], ipv6=True)
    assert parse_address_records(msg, ipv6=True) == ["2a03::1"]
    assert parse_address_records(msg) == ["1.2.3.4"]
    with pytest.raises(ValueError):
        parse_address_records(msg[:-1], ipv6=True)


def test_nxdomain_has_no_answers():
    assert parse_address_records(_answer("nope.example", [], rcode=3)) == []


def test_malformed_response_raises():
    with pytest.raises(ValueError):
        parse_address_records(b"\x00\x01garbage")


@pytest.mark.parametrize(
    ("ip", "ok"),
    [
        ("87.199.195.89", True),
        ("0.0.0.0", False),  # a sinkhole answer
        ("127.0.0.1", False),
        ("10.10.34.35", False),  # an ISP block page on a private address
        ("198.18.0.5", False),  # our own fake-IP range
        ("2a03:2880::1", True),
        ("2a03:2880::1%eth0", False),
        ("::", False),
        ("::1", False),
        ("fc00::1", False),
        ("fe80::1", False),
        ("fec0::1", False),
        ("ff02::1", False),
        ("::ffff:1.2.3.4", False),
        ("64:ff9b::7f00:1", False),
        ("2002:7f00:1::1", False),
        ("2001:db8::1", False),
        ("3fff::1", False),
    ],
)
def test_only_public_unicast_is_accepted(ip, ok):
    assert acceptable(ip) is ok


def test_ipv6_route_check_requires_public_source_and_sends_no_packets(monkeypatch):
    monkeypatch.setattr(socket, "has_ipv6", True)
    with patch.object(socket, "socket") as create:
        probe = create.return_value.__enter__.return_value
        assert not endpoints.ipv6_available("not-a-literal")
        create.assert_not_called()
        probe.getsockname.return_value = ("2a03::1", 12345, 0, 0)
        assert endpoints.ipv6_available("2a03::2")
        create.assert_called_once_with(socket.AF_INET6, socket.SOCK_DGRAM)
        probe.connect.assert_called_once_with(("2a03::2", 443))
        probe.getsockname.return_value = ("fe80::1", 12345, 0, 0)
        assert not endpoints.ipv6_available()
        probe.connect.side_effect = OSError("no route")
        assert not endpoints.ipv6_available()
        probe.send.assert_not_called()
        probe.sendto.assert_not_called()


def test_custom_doh_goes_first_without_duplicates():
    assert doh_sources("") == list(endpoints.BUILTIN_DOH)
    custom = endpoints.BUILTIN_DOH[2]
    assert doh_sources(custom)[0] == custom
    assert doh_sources(custom).count(custom) == 1


def _client(by_url: dict[str, list[str] | int]) -> httpx.AsyncClient:
    """DoH endpoints answering per URL host: a list of IPs, or an HTTP status."""

    def handler(req: httpx.Request) -> httpx.Response:
        r = by_url.get(f"https://{req.url.host}/dns-query", 599)
        if isinstance(r, int):
            return httpx.Response(r)
        return httpx.Response(200, content=_answer("x", r))

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_resolve_falls_through_dead_doh_to_the_next(monkeypatch):
    async def no_system(host, *, ipv6):
        raise AssertionError("must not reach the router's resolver")

    monkeypatch.setattr(endpoints, "via_system", no_system)
    client = _client({"https://8.8.8.8/dns-query": ["87.199.195.89"]})
    res = await resolve("ams.example.net", client, doh_sources(""))
    assert res == (["87.199.195.89"], "https://8.8.8.8/dns-query")


async def test_resolve_uses_the_routers_resolver_when_all_doh_is_blocked(monkeypatch):
    async def system(host, *, ipv6):
        return ["87.199.195.89"]

    monkeypatch.setattr(endpoints, "via_system", system)
    res = await resolve("ams.example.net", _client({}), doh_sources(""))
    assert res == (["87.199.195.89"], "system")


async def test_a_sinkhole_answer_is_not_a_result(monkeypatch):
    async def system(host, *, ipv6):
        return ["0.0.0.0"]

    monkeypatch.setattr(endpoints, "ipv6_available", lambda: False)
    monkeypatch.setattr(endpoints, "via_system", system)
    client = _client({"https://1.1.1.1/dns-query": ["127.0.0.1"]})
    assert await resolve("ams.example.net", client, doh_sources("")) is None


@pytest.mark.parametrize(
    ("wan6", "a", "queries", "expected"),
    [
        (True, ["1.2.3.4"], [1], "1.2.3.4"),
        (True, [], [1, 28], "2a03::2"),
        (False, [], [1], None),
    ],
)
async def test_doh_prefers_a_and_only_uses_routable_aaaa(monkeypatch, wan6, a, queries, expected):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        wire = base64.urlsafe_b64decode(req.url.params["dns"] + "===")
        kind, cls = struct.unpack(">HH", wire[-4:])
        seen.append(kind)
        assert cls == 1
        ips = a if kind == 1 else ["2a03::1", "2a03::2"]
        return httpx.Response(200, content=_answer("x.example", ips, ipv6=kind == 28))

    async def system(host, *, ipv6):
        return ["8.8.8.8"] if not ipv6 and wan6 else []

    monkeypatch.setattr(endpoints, "via_system", system)
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip=None: wan6 and ip != "2a03::1")
    url = "https://1.1.1.1/dns-query"
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        answer = await resolve("x.example", client, [url])
    assert seen == queries
    assert answer == (([expected], url) if expected else None)


async def test_system_resolver_can_return_aaaa_after_a_lookup_error(monkeypatch):
    import asyncio

    families = []

    async def lookup(host, port, *, family, type):
        families.append(family)
        if family == socket.AF_INET:
            raise socket.gaierror("no A record")
        return [(family, type, 0, "", ("2a03::1", 0, 0, 0))]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", lookup)
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip=None: True)
    assert await resolve("x.example", _client({}), []) == (["2a03::1"], "system")
    assert families == [socket.AF_INET, socket.AF_INET6]


def _state(tmp_path, hosts: list[str], known: dict[str, str] | None = None) -> State:
    st = State(tmp_path / "s.json")
    servers = [Server(id=f"{h}:443", name=h, country="NL", host=h, port=443) for h in hosts]
    sub = Subscription(id="s1", label="L", source="x", fetched_at="t", servers=servers)
    # Seeded directly: refresh() only reads the snapshot, and State.update is
    # async (these helpers are shared by sync and async tests alike).
    st._data.subscriptions = [sub]
    st._data.endpoints = {h: ResolvedEndpoint(ip=ip, at="t") for h, ip in (known or {}).items()}
    return st


async def test_refresh_only_reports_real_moves(tmp_path, monkeypatch):
    """Round-robin DNS reordering its answers must not cost a sing-box restart."""
    st = _state(
        tmp_path,
        ["a.example.net", "b.example.net", "1.2.3.4"],
        known={"a.example.net": "5.5.5.5", "gone.example.net": "6.6.6.6"},
    )
    answers = {"a.example.net": ["7.7.7.7", "5.5.5.5"], "b.example.net": ["8.8.4.4"]}

    async def fake_resolve(host, client, sources):
        return answers[host], "https://1.1.1.1/dns-query"

    monkeypatch.setattr(endpoints, "resolve", fake_resolve)
    changed, forget = await refresh(st, _client({}))
    assert set(changed) == {"b.example.net"}  # a: current 5.5.5.5 still answered
    assert changed["b.example.net"].ip == "8.8.4.4"
    assert forget == {"gone.example.net"}  # no longer in any subscription


async def test_refresh_keeps_the_last_good_address_when_nothing_answers(tmp_path, monkeypatch):
    st = _state(tmp_path, ["a.example.net"], known={"a.example.net": "5.5.5.5"})

    async def nothing(host, client, sources):
        return None

    monkeypatch.setattr(endpoints, "resolve", nothing)
    changed, forget = await refresh(st, _client({}))
    assert changed == {} and forget == set()


async def test_ipv6_pin_survives_temporary_route_loss_and_yields_to_ipv4(tmp_path, monkeypatch):
    host = "a.example.net"
    st = _state(tmp_path, [host], known={host: "2a03::1"})
    result = None

    async def resolve(host, client, sources):
        return result

    monkeypatch.setattr(endpoints, "resolve", resolve)
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip: True)
    assert await refresh(st, _client({})) == ({}, set())
    result = (["2a03::2", "2a03::1"], "system")
    assert await refresh(st, _client({})) == ({}, set())
    result = None
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip: False)
    assert endpoints.unroutable_ipv6(st.snapshot()) == {host}
    assert await refresh(st, _client({})) == ({}, set())
    result = (["1.2.3.4"], "system")
    changed, forget = await refresh(st, _client({}))
    assert changed[host].ip == "1.2.3.4" and not forget


def test_server_hostnames_skips_ip_literals():
    servers = [
        Server(id="a:443", name="a", country="NL", host="ams.example.net", port=443),
        Server(id="b:443", name="b", country="NL", host="95.135.48.10", port=443),
    ]
    d = Data(
        subscriptions=[Subscription(id="s", label="L", source="x", fetched_at="t", servers=servers)]
    )
    assert server_hostnames(d) == {"ams.example.net"}


def test_config_dials_the_remembered_address_but_checks_the_name():
    srv = Server(
        id="ams.example.net:443",
        name="AMS",
        country="NL",
        type="vless",
        host="ams.example.net",
        port=443,
        uuid="00000000-0000-4000-8000-000000000000",
        params={"security": "tls", "type": "tcp"},
    )
    sub = Subscription(id="s1", label="L", source="x", fetched_at="t", servers=[srv])
    d = Data(
        subscriptions=[sub],
        active_server=ActiveServerRef(subscription_id="s1", server_id=srv.id),
        vpn_on=True,
    )
    plain = next(o for o in build_config(d)["outbounds"] if o["tag"].startswith("s1/"))
    assert plain["server"] == "ams.example.net"

    d.endpoints = {"ams.example.net": ResolvedEndpoint(ip="87.199.195.89", at="t")}
    pinned = next(o for o in build_config(d)["outbounds"] if o["tag"].startswith("s1/"))
    assert pinned["server"] == "87.199.195.89"
    assert pinned["tls"]["server_name"] == "ams.example.net"

    d.endpoints[srv.host].ip = "2a03::1"
    cfg = build_config(d)
    pinned = next(o for o in cfg["outbounds"] if o["tag"].startswith("s1/"))
    assert pinned["server"] == "2a03::1"
    assert pinned["tls"]["server_name"] == srv.host
    assert not endpoints.server_addresses(d)
    assert not any(s.get("predefined", {}).get(srv.host) for s in cfg["dns"]["servers"])


def test_server_addresses_cover_literal_and_pinned_hosts():
    from kitewrt.endpoints import server_addresses

    servers = [
        Server(id="a:443", name="a", country="NL", host="ams.example.net", port=443),
        Server(id="b:443", name="b", country="NL", host="95.135.48.10", port=443),
        Server(id="c:443", name="c", country="NL", host="2a03::1", port=443),
    ]
    d = Data(
        subscriptions=[
            Subscription(id="s", label="L", source="x", fetched_at="t", servers=servers)
        ],
        endpoints={"ams.example.net": ResolvedEndpoint(ip="87.199.195.89", at="t")},
    )
    assert server_addresses(d) == ["87.199.195.89/32", "95.135.48.10/32"]


async def test_a_devices_own_tunnel_to_our_server_is_not_captured(tmp_path):
    """Shadowrocket on a LAN laptop to the same server rode inside our tunnel,
    and every sing-box restart cut it. Its address joins the bypass set."""
    from tests.test_dataplane_singbox import FakeClash, FakeService, _plane

    srv = Server(id="ams.example.net:443", name="a", country="NL", host="ams.example.net", port=443)
    d = Data(
        subscriptions=[Subscription(id="s", label="L", source="x", fetched_at="t", servers=[srv])],
        endpoints={"ams.example.net": ResolvedEndpoint(ip="87.199.195.89", at="t")},
        rules_bypass_address=["5.0.0.0/8"],
    )
    d.vpn_on = True
    d.active_server = ActiveServerRef(subscription_id="s", server_id=srv.id)
    service = FakeService()
    plane = _plane(service, FakeClash(), tmp_path)
    for ip in ["87.199.195.89", "8.8.8.8"]:
        d.endpoints[srv.host].ip = ip
        assert (await plane.apply(d))[0]
        assert service.bypass == ["5.0.0.0/8", f"{ip}/32"]
        cfg = build_config(d)
        record = next(s for s in cfg["dns"]["servers"] if s["type"] == "hosts")
        assert record["predefined"] == {srv.host: ip}
        assert cfg["dns"]["rules"][0]["server"] == record["tag"]
        assert any(
            r.get("ip_cidr") == [f"{ip}/32"] and r.get("outbound") == "direct"
            for r in cfg["route"]["rules"]
        )


def _ob(params):
    from kitewrt.singbox.outbound import build_outbound

    srv = Server(
        id="cdn.example.net:443",
        name="cdn",
        country="NL",
        type="vless",
        host="cdn.example.net",
        port=443,
        uuid="00000000-0000-4000-8000-000000000000",
        params=params,
    )
    return build_outbound(srv, "t")


def test_pinned_ws_node_keeps_its_name_in_the_host_header():
    """Red-team finding: a CDN-fronted ws node with no `host=` sent the IP as
    Host after pinning, and the CDN answered with its default vhost."""
    from kitewrt.endpoints import pin

    ob = _ob({"security": "tls", "type": "ws", "path": "/x"})
    pin(ob, "cdn.example.net", {"cdn.example.net": ResolvedEndpoint(ip="104.16.1.1", at="t")})
    assert ob["server"] == "104.16.1.1"
    assert ob["transport"]["headers"]["Host"] == "cdn.example.net"
    assert ob["tls"]["server_name"] == "cdn.example.net"


def test_an_explicit_ws_host_is_not_overwritten():
    from kitewrt.endpoints import pin

    ob = _ob({"security": "tls", "type": "ws", "host": "front.example.org"})
    pin(ob, "cdn.example.net", {"cdn.example.net": ResolvedEndpoint(ip="104.16.1.1", at="t")})
    assert ob["transport"]["headers"]["Host"] == "front.example.org"


def test_grpc_nodes_are_not_pinned():
    from kitewrt.endpoints import pin

    ob = _ob({"security": "tls", "type": "grpc", "serviceName": "svc"})
    pin(ob, "cdn.example.net", {"cdn.example.net": ResolvedEndpoint(ip="104.16.1.1", at="t")})
    assert ob["server"] == "cdn.example.net"


def test_cdn_fronted_nodes_never_enter_the_bypass_set():
    """Red-team finding: an IP-literal ws node on a Cloudflare anycast address
    put that shared edge in the bypass — every site behind it skipped the VPN."""
    from kitewrt.endpoints import server_addresses

    servers = [
        Server(
            id="104.16.1.1:443",
            name="cdn",
            country="NL",
            host="104.16.1.1",
            port=443,
            params={"type": "ws", "security": "tls", "sni": "cdn.example.net"},
        ),
        Server(
            id="cdn.example.net:443",
            name="cdn2",
            country="NL",
            host="cdn.example.net",
            port=443,
            params={"type": "grpc"},
        ),
        Server(
            id="95.135.48.10:443",
            name="reality",
            country="NL",
            host="95.135.48.10",
            port=443,
            params={"type": "tcp", "security": "reality"},
        ),
    ]
    d = Data(
        subscriptions=[
            Subscription(id="s", label="L", source="x", fetched_at="t", servers=servers)
        ],
        endpoints={"cdn.example.net": ResolvedEndpoint(ip="104.16.2.2", at="t")},
    )
    assert server_addresses(d) == ["95.135.48.10/32"]


def test_a_non_public_remembered_address_is_never_pinned():
    from kitewrt.endpoints import pin

    ob = {"server": "ams.example.net"}
    pin(ob, "ams.example.net", {"ams.example.net": ResolvedEndpoint(ip="127.0.0.1", at="t")})
    assert ob["server"] == "ams.example.net"


async def test_an_unresolvable_host_is_warned_about_once(tmp_path, monkeypatch, caplog):
    """An IPv6-only host failed every 30 min and logged every time: 1,300
    identical warnings in two weeks of the router's persistent log."""
    import logging

    endpoints._unresolved.clear()
    st = _state(tmp_path, ["v6only.example.net"])
    answer: list = [None]

    async def fake_resolve(host, client, sources):
        return answer[0]

    monkeypatch.setattr(endpoints, "resolve", fake_resolve)
    caplog.set_level(logging.INFO, logger="kitewrt.endpoints")
    for _ in range(3):
        await refresh(st, _client({}))
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    answer[0] = (["87.199.195.89"], "system")
    await refresh(st, _client({}))
    assert any("resolves again" in r.getMessage() for r in caplog.records)
    assert "v6only.example.net" not in endpoints._unresolved


def test_shared_vmess_or_plugin_address_excludes_even_a_dedicated_alias():
    import json

    from kitewrt.endpoints import bypass_endpoints
    from kitewrt.vless import parse_vmess_link

    payload = {
        "add": "edge.example",
        "port": "443",
        "id": "00000000-0000-4000-8000-000000000001",
        "net": "ws",
        "type": "none",
        "ps": "CDN",
    }
    vmess = parse_vmess_link("vmess://" + base64.b64encode(json.dumps(payload).encode()).decode())
    ss = vmess.model_copy(update={"type": "shadowsocks", "params": {"plugin": "v2ray-plugin;tls"}})
    alias = vmess.model_copy(update={"type": "vless", "host": "dedicated.example", "params": {}})
    for shared in (vmess, ss):
        snap = Data(
            subscriptions=[
                Subscription(id="s", label="", source="x", fetched_at="t", servers=[alias, shared])
            ],
            endpoints={
                k: ResolvedEndpoint(ip="8.8.8.8", at="t") for k in (alias.host, shared.host)
            },
        )
        assert not bypass_endpoints(snap)


def test_reject_before_endpoint_bypass_and_dns(tmp_path):
    snap = _state(tmp_path, ["a.example", "1.2.3.4"], {"a.example": "5.5.5.5"}).snapshot()
    snap.rules = [
        {"domain_suffix": ["blocked.example"], "action": "reject", "method": "drop"},
        {"ip_cidr": ["5.5.5.0/24", "2001:db8::/32"], "action": "reject"},
    ]
    assert endpoints.server_addresses(snap) == ["1.2.3.4/32"]
    dns = build_config(snap)["dns"]["rules"]
    assert {"domain_suffix": ["blocked.example"], "action": "reject"} in dns
    snap.rules[0]["port"] = 443
    assert not any(r.get("action") == "reject" for r in build_config(snap)["dns"]["rules"])
