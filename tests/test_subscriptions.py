"""Tests for the subscription service (kitewrt.subscriptions) — fetch/parse +
the best-effort auto-refresh used by the background pump.

State is real (a tmp file); fetches go through an httpx MockTransport, and the
apply pipeline is a fake that just counts signals.
"""

from __future__ import annotations

import asyncio
import base64
import ssl
from unittest.mock import AsyncMock

import httpx
import pytest
from kitewrt.fetch import FetchError
from kitewrt.proxied import ProxiedFetcher
from kitewrt.routes.subscriptions import refresh_subscription
from kitewrt.state import ActiveServerRef, State
from kitewrt.subscriptions import fetch_and_parse, refresh_all
from kitewrt.vless import VlessParseError

_VLESS = (
    "vless://11111111-1111-1111-1111-111111111111@de.example.com:443"
    "?security=reality&pbk=k&sid=ab&sni=s&fp=chrome&flow=xtls-rprx-vision&type=tcp#DE"
)
_VLESS2 = (
    "vless://22222222-2222-2222-2222-222222222222@fi.example.com:443"
    "?security=reality&pbk=k&sid=cd&sni=s&fp=chrome&flow=xtls-rprx-vision&type=tcp#FI"
)


class FakePipeline:
    def __init__(self):
        self.signals = 0

    def signal(self) -> None:
        self.signals += 1


def _b64_sub(*uris: str) -> bytes:
    return base64.b64encode("\n".join(uris).encode())


def _fetcher(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


# --- fetch_and_parse --------------------------------------------------------


async def test_fetch_and_parse_http_source():
    body = _b64_sub(_VLESS, _VLESS2)
    async with _fetcher(lambda r: httpx.Response(200, content=body)) as f:
        servers = await fetch_and_parse(f, "https://sub.example.com/x")
    assert {s.host for s in servers} == {"de.example.com", "fi.example.com"}


async def test_ipv6_source_survives_malformed_nodes_and_deduplicates_addresses():
    url = "https://[2001:db8::1]:8443/nodes"

    def handler(request):
        assert str(request.url) == url
        return httpx.Response(
            200,
            content=_b64_sub(
                "vless://uuid@[2001:db8::1",
                "hy2://pw@[fe80::1%25eth0]:443",
                "trojan://pw@[2001:0db8:0::2]:443#first",
                "trojan://pw@[2001:db8::2]#duplicate",
                _VLESS,
            ),
        )

    async with _fetcher(handler) as f:
        servers = await fetch_and_parse(f, "sub://" + base64.b64encode(url.encode()).decode())
    assert [(s.id, s.name) for s in servers] == [
        ("2001:0db8:0::2:443", "first"),  # preserve the selected ID across refreshes
        ("de.example.com:443", "DE"),
    ]


async def test_fetch_and_parse_inline_node_skips_fetch():
    called = False

    def handler(request):
        nonlocal called
        called = True
        return httpx.Response(200)

    async with _fetcher(handler) as f:
        servers = await fetch_and_parse(f, _VLESS)
    assert not called  # an inline node IS the source — no HTTP fetch
    assert len(servers) == 1 and servers[0].host == "de.example.com"


# --- refresh_all ------------------------------------------------------------


async def _seed_sub(state: State, source="https://sub.example.com/x"):
    """Add a subscription with one server, returning its id."""
    async with _fetcher(lambda r: httpx.Response(200, content=_b64_sub(_VLESS))) as f:
        servers = await fetch_and_parse(f, source)
    await state.add_subscription("L", source, servers)
    return state.snapshot().subscriptions[0].id


async def test_refresh_all_updates_servers(tmp_path):
    state = State(tmp_path / "s.json")
    await _seed_sub(state)
    pipeline = FakePipeline()
    # Source now returns TWO servers (the provider rotated/added one).
    async with _fetcher(lambda r: httpx.Response(200, content=_b64_sub(_VLESS, _VLESS2))) as f:
        n = await refresh_all(state, f, pipeline)
    assert n == 1
    servers = state.snapshot().subscriptions[0].servers
    assert {s.host for s in servers} == {"de.example.com", "fi.example.com"}


async def test_refresh_all_signals_only_when_active_sub_changes(tmp_path):
    state = State(tmp_path / "s.json")
    sub_id = await _seed_sub(state)
    # Make the de server active.
    srv_id = state.snapshot().subscriptions[0].servers[0].id

    def activate(d):
        d.active_server = ActiveServerRef(subscription_id=sub_id, server_id=srv_id)
        d.vpn_on = True

    await state.update(activate)
    pipeline = FakePipeline()
    async with _fetcher(lambda r: httpx.Response(200, content=_b64_sub(_VLESS))) as f:
        assert await refresh_all(state, f, pipeline) == 1
    assert pipeline.signals == 0 and not state.snapshot().applying
    async with _fetcher(lambda r: httpx.Response(200, content=_b64_sub(_VLESS, _VLESS2))) as f:
        await refresh_all(state, f, pipeline)
    assert pipeline.signals == 1  # actual membership change


async def test_refresh_all_signals_when_the_active_server_is_rotated_away(tmp_path):
    """Keep the original intent until the provider restores the selected node."""
    state = State(tmp_path / "s.json")
    sub_id = await _seed_sub(state)
    srv_id = state.snapshot().subscriptions[0].servers[0].id

    def activate(d):
        d.active_server = ActiveServerRef(subscription_id=sub_id, server_id=srv_id)
        d.vpn_on = True

    await state.update(activate)
    pipeline = FakePipeline()
    # The provider now serves a DIFFERENT server; the active one is gone.
    async with _fetcher(lambda r: httpx.Response(200, content=_b64_sub(_VLESS2))) as f:
        await refresh_all(state, f, pipeline)
    snap = state.snapshot()
    assert snap.vpn_on and snap.applying and state.active_server() is None
    assert snap.active_server == ActiveServerRef(subscription_id=sub_id, server_id=srv_id)
    assert pipeline.signals == 1
    async with _fetcher(lambda r: httpx.Response(200, content=_b64_sub(_VLESS))) as f:
        await refresh_all(state, f, pipeline)
    assert state.snapshot().vpn_on and state.active_server().id == srv_id
    assert pipeline.signals == 2


async def test_refresh_all_no_signal_when_no_active(tmp_path):
    state = State(tmp_path / "s.json")
    await _seed_sub(state)  # no active server selected
    pipeline = FakePipeline()
    async with _fetcher(lambda r: httpx.Response(200, content=_b64_sub(_VLESS, _VLESS2))) as f:
        await refresh_all(state, f, pipeline)
    assert pipeline.signals == 0


async def test_refresh_all_keeps_old_list_on_fetch_failure(tmp_path):
    state = State(tmp_path / "s.json")
    await _seed_sub(state)
    pipeline = FakePipeline()
    async with _fetcher(lambda r: httpx.Response(502)) as f:
        n = await refresh_all(state, f, pipeline)
    assert n == 0
    # Old server list preserved — better stale than empty.
    assert len(state.snapshot().subscriptions[0].servers) == 1


async def test_refresh_all_keeps_old_list_on_empty_body(tmp_path):
    state = State(tmp_path / "s.json")
    await _seed_sub(state)
    pipeline = FakePipeline()
    # 200 but unparseable / no servers → keep the old list, don't wipe.
    async with _fetcher(lambda r: httpx.Response(200, content=b"garbage")) as f:
        n = await refresh_all(state, f, pipeline)
    assert n == 0
    assert len(state.snapshot().subscriptions[0].servers) == 1


async def test_refresh_all_skips_inline_node_subs(tmp_path):
    state = State(tmp_path / "s.json")
    # An inline-node subscription can't be re-fetched.
    async with _fetcher(lambda r: httpx.Response(200, content=_b64_sub(_VLESS))) as f:
        servers = await fetch_and_parse(f, _VLESS)
    await state.add_subscription("inline", _VLESS, servers)
    pipeline = FakePipeline()
    hit = False

    def handler(request):
        nonlocal hit
        hit = True
        return httpx.Response(200)

    async with _fetcher(handler) as f:
        n = await refresh_all(state, f, pipeline)
    assert n == 0 and not hit  # inline node never re-fetched


async def test_manual_refresh_uses_selection_at_commit(tmp_path):
    state = State(tmp_path / "state.json")
    sub_id = await _seed_sub(state)
    ref = ActiveServerRef(
        subscription_id=sub_id, server_id=state.snapshot().subscriptions[0].servers[0].id
    )
    entered, resume = asyncio.Event(), asyncio.Event()

    async def fetch(request):
        entered.set()
        await resume.wait()
        return httpx.Response(200, content=_b64_sub(_VLESS2))

    pipe = FakePipeline()
    async with _fetcher(fetch) as client:
        pending = asyncio.create_task(refresh_subscription(sub_id, state, client, pipe))
        await asyncio.wait_for(entered.wait(), 1)

        def select(d):
            d.active_server = ref
            d.vpn_on = True

        await state.update(select)
        resume.set()
        await pending
    assert state.snapshot().active_server == ref
    assert state.snapshot().vpn_on and state.snapshot().applying and pipe.signals == 1


@pytest.mark.parametrize(
    "failure,scheme,blocked,direct_requests",
    [
        ("transport", "https", False, 1),
        ("transport", "https", True, 0),
        ("transport", "http", False, 0),
        ("connect_eof", "https", False, 1),
        ("connect_eof", "https", True, 0),
        ("read_eof", "https", False, 0),
        ("cert", "https", False, 0),
        ("alert", "https", False, 0),
        ("http", "https", False, 0),
        ("parse", "https", False, 0),
    ],
)
async def test_refresh_retries_only_transport_failures_over_validated_https(
    monkeypatch, failure, scheme, blocked, direct_requests
):
    from kitewrt import fetch

    validated = AsyncMock(return_value=blocked)
    monkeypatch.setattr(fetch, "resolve_blocks_ssrf", validated)
    hits = []

    def via_proxy(req):
        if failure in ("connect_eof", "read_eof"):
            eof = ssl.SSLEOFError(ssl.SSL_ERROR_EOF, "unexpected EOF")
            eof.reason = "UNEXPECTED_EOF_WHILE_READING"
            error = httpx.ConnectError if failure == "connect_eof" else httpx.ReadError
            raise error("") from eof
        if failure == "cert":
            raise httpx.ConnectError("") from ssl.SSLCertVerificationError()
        if failure == "alert":
            raise httpx.ConnectError("") from ssl.SSLError("TLS alert")
        if failure == "transport":
            raise httpx.ReadTimeout("upstream unavailable")
        return httpx.Response(403 if failure == "http" else 200, content=b"")

    def direct(req):
        hits.append(req.url.host)
        return httpx.Response(200, content=_b64_sub(_VLESS))

    async with _fetcher(via_proxy) as proxy, _fetcher(direct) as plain:
        client = ProxiedFetcher(proxy, plain)
        try:
            result = await fetch_and_parse(
                client, scheme + "://sub.example/sub", refresh_vpn_on=True
            )
        except (FetchError, VlessParseError):
            assert direct_requests == 0
        else:
            assert bool(result) == bool(direct_requests)
        assert len(hits) == direct_requests
        retryable = failure in ("transport", "connect_eof") and scheme == "https"
        assert validated.await_count == int(retryable)
