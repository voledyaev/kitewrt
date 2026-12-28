"""Tests for SingBoxDataPlane: structural change → reload, selection → live API.

Hermetic — a fake SingBoxService (records reloads, scriptable running state)
and a fake ClashClient (records selects). No router, no sing-box.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, Mock

import pytest
from kitewrt import endpoints
from kitewrt.api import _endpoint_refresh_pump, _watch_ipv6_route
from kitewrt.apply import ApplyPipeline
from kitewrt.dataplane import SingBoxDataPlane, _structural_key, reassert_selector
from kitewrt.routes.server import _preflight
from kitewrt.singbox.clash import ClashError
from kitewrt.singbox.config import build_config
from kitewrt.singbox.service import SingBoxService
from kitewrt.state import (
    ActiveServerRef,
    Data,
    DnsState,
    ResolvedEndpoint,
    State,
    Subscription,
    now_iso,
)
from kitewrt.vless import Server

_ECHO = object()


@pytest.fixture(autouse=True)
def _ipv4_wan(monkeypatch):
    # On-disk fixture configs model an IPv4-only router on every CI host.
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip=None: False)


class FakeService:
    capture_enabled = False
    config_ready = True
    prepare_on = SingBoxService.prepare_on

    def __init__(self, running=False):
        self.running = running
        self.reloads = 0
        self.restart_result = (True, "")
        self.restart_results: list[tuple[bool, str]] | None = None  # per-call sequence
        self.check_result = (True, "")  # sing-box check verdict
        self.cache_drops = 0
        self.stops = 0
        # LAN capture: the data plane must assert it on every vpn-on apply and
        # tear it down when the VPN goes off.
        self.capture_installed = False
        self.capture_calls = 0
        self.off_cleanup_pending = False
        self.capture_removals = 0
        self.capture_result = True
        # Override to force capture_state()'s answer; _ECHO mirrors
        # capture_installed, which is what a real router does.
        self.capture_state_result = _ECHO
        self.bypass: list[str] = []

    async def ensure_capture(self):
        self.capture_calls += 1
        self.capture_installed = self.capture_result
        return self.capture_result

    async def capture_state(self):
        # None models "could not read the ruleset" (xtables lock held past our
        # wait) — the case that must NOT be treated as "no capture".
        return (
            self.capture_state_result
            if self.capture_state_result is not _ECHO
            else (self.capture_installed)
        )

    def set_bypass(self, nets):
        self.bypass = list(nets)

    async def remove_capture(self):
        self.capture_removals += 1
        self.capture_installed = False

    async def stop(self, *, may_release):
        if not may_release():
            return False, "intent changed"
        self.stops += 1
        self.running = False
        await self.remove_capture()
        return True, ""

    async def is_running(self):
        return self.running

    async def restart(self, *, after=None):
        self.reloads += 1
        r = self.restart_results.pop(0) if self.restart_results else self.restart_result
        self.running = r[0]
        # The selector re-assertion runs inside the kill-switch bracket on a
        # successful restart (mirrors the real service).
        if r[0] and after is not None:
            try:
                await after()
            except Exception as exc:
                self.running = False
                return False, str(exc)
        return r

    async def check_config(self, path):
        return self.check_result

    def op_lock(self):
        if getattr(self, "_op", None) is None:
            self._op = asyncio.Lock()
        return self._op

    async def drop_cache(self):
        self.cache_drops += 1

    async def restart_without_cache(self, *, after=None):
        self.cache_drops += 1
        return await self.restart(after=after)


class _AllRegistered(dict):
    """A /proxies map that reports every tag as present — the fake sing-box has
    no warmup race, so outbounds are 'registered' the instant after a reload."""

    def __contains__(self, _key):
        return True


class FakeClash:
    def __init__(self):
        self.selects: list[tuple[str, str]] = []
        self.error: Exception | None = None

    async def select(self, selector, name):
        if self.error:
            raise self.error
        self.selects.append((selector, name))

    async def healthy(self):
        # Used by the post-reload force-select to wait for the API; always up
        # here so the fake doesn't sleep through the retry loop.
        return True

    async def current(self, selector):
        # The post-reload confirm reads this back; echo the last selection so a
        # successful select() confirms on the first iteration.
        return self.selects[-1][1] if self.selects else ""

    async def probe_delay(self, name, **kwargs):
        from kitewrt.singbox.clash import DelayProbe

        return DelayProbe(True, 12)

    async def proxies(self):
        # Readiness poll after a reload sees all outbounds present immediately.
        return _AllRegistered()


def _server(host="de-dp-01.com", port=8443) -> Server:
    return Server(
        id=f"{host}:{port}",
        name="DE",
        country="DE",
        host=host,
        port=port,
        uuid="11111111-1111-1111-1111-111111111111",
        params={
            "flow": "xtls-rprx-vision",
            "security": "reality",
            "sni": "s",
            "fp": "firefox",
            "pbk": "k",
            "sid": "x",
        },
    )


def _data(servers=None, *, vpn_on=True, active=True, rules=None) -> Data:
    servers = servers if servers is not None else [_server()]
    sub = Subscription(id="sub-1", label="L", source="x", fetched_at="t", servers=servers)
    ref = (
        ActiveServerRef(subscription_id="sub-1", server_id=servers[0].id)
        if active and servers
        else None
    )
    return Data(
        subscriptions=[sub], active_server=ref, vpn_on=vpn_on, rules=rules or [], dns=DnsState()
    )


def _seed_disk(tmp_path, snap) -> None:
    """Put the config sing-box is "running" on disk, so an off-apply sees an
    unchanged structure and takes its live path (no config rewrite)."""
    (tmp_path / "config.json").write_text(json.dumps(build_config(snap)))


def _plane(service, clash, tmp_path):
    # reselect_delay=0: the post-reload confirm loop spins without real sleeps
    # (matters only for the clash-error retry path).
    return SingBoxDataPlane(
        service,
        clash,
        config_path=tmp_path / "config.json",
        reselect_delay=0.0,
    )


async def test_first_apply_reloads_and_writes_config(tmp_path):
    svc, clash = FakeService(running=False), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    ok, msg = await plane.apply(_data())
    assert ok and msg == ""
    assert svc.reloads == 1  # not running → reload (start)
    # post-reload the selector is force-set to the active server (cache_file
    # could otherwise restore a stale choice over the config default).
    assert clash.selects == [("select", "sub-1/de-dp-01.com:8443")]
    assert (tmp_path / "config.json").is_file()


def _endpoint_state(tmp_path, monkeypatch, *, active=False, vpn_on=True):
    named = _server("node.example.net")
    snap = _data([_server("1.1.1.1"), _server("1.1.1.1", port=443)], vpn_on=vpn_on)
    snap.subscriptions.append(
        Subscription(id="other", label="B", source="x", fetched_at="t", servers=[named])
    )
    ref = ActiveServerRef(subscription_id="other", server_id=named.id)
    if active:
        snap.active_server = ref
    snap.endpoints[named.host] = ResolvedEndpoint(ip="8.8.8.8", at=now_iso())
    path = tmp_path / "state.json"
    path.write_text(snap.model_dump_json())
    state = State(path)
    svc, clash = FakeService(), FakeClash()
    plane = SingBoxDataPlane(svc, clash, config_path=tmp_path / "config.json", state=state)
    monkeypatch.setattr(
        "kitewrt.dataplane._release_ready_guards", AsyncMock(return_value=(True, ""))
    )
    return state, svc, clash, plane, ref


def _assert_pinned(path, svc, ip):
    """Dial address, LAN DNS, direct route and kernel exemptions move together."""
    cfg = json.loads(path.read_bytes())
    node = next(o for o in cfg["outbounds"] if o["tag"] == "other/node.example.net:8443")
    assert node["server"] == ip
    hosts = next(s for s in cfg["dns"]["servers"] if s["type"] == "hosts")
    assert hosts["predefined"] == {"node.example.net": ip}
    assert set(svc.bypass) == {"1.1.1.1/32", f"{ip}/32"}
    assert any(
        r.get("outbound") == "direct" and set(r.get("ip_cidr", [])) == set(svc.bypass)
        for r in cfg["route"]["rules"]
    )


async def _pump_once(monkeypatch, state, plane, ip, pipeline):
    answer = ([ip], "test") if ip else None
    monkeypatch.setattr(endpoints, "resolve", AsyncMock(return_value=answer))
    # Stop the actual refresh pump at its first wait, after the commit.
    kick = asyncio.Event()
    monkeypatch.setattr(kick, "wait", AsyncMock(side_effect=asyncio.CancelledError))
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(_endpoint_refresh_pump(state, pipeline, None, kick, plane), 2)


async def _refresh_tick(monkeypatch, state, plane, ip):
    pipeline = ApplyPipeline(state, plane)
    signal = Mock(wraps=pipeline.signal)
    monkeypatch.setattr(pipeline, "signal", signal)
    done = asyncio.Event()
    state.add_listener(lambda d: done.set() if d.last_apply and not d.applying else None)
    await pipeline.start()
    try:
        await _pump_once(monkeypatch, state, plane, ip, pipeline)
        if signal.called:
            await asyncio.wait_for(done.wait(), 2)
    finally:
        await pipeline.stop()

    return signal


@pytest.mark.parametrize("active,vpn_on", [(False, True), (True, True), (True, False)])
async def test_endpoint_refresh_only_restarts_for_the_live_node(
    tmp_path, monkeypatch, active, vpn_on
):
    state, svc, clash, plane, _ = _endpoint_state(
        tmp_path, monkeypatch, active=active, vpn_on=vpn_on
    )
    if vpn_on:
        assert (await plane.apply(state.snapshot()))[0]
    svc.reloads = 0
    clash.selects.clear()
    revision = state.egress_revision
    signal = await _refresh_tick(monkeypatch, state, plane, "8.8.4.4")
    snap = state.snapshot()
    assert snap.endpoints["node.example.net"].ip == "8.8.4.4"
    assert not snap.applying
    if active and vpn_on:
        signal.assert_called_once()
        assert snap.last_apply.ok and svc.reloads == 1
        _assert_pinned(tmp_path / "config.json", svc, "8.8.4.4")
    else:
        assert svc.reloads == svc.stops == 0 and not clash.selects
        signal.assert_not_called()
        if vpn_on:
            assert state.egress_revision == revision


async def test_ipv6_lost_during_refresh_keeps_working_ipv4(tmp_path, monkeypatch):
    state, svc, _, plane, _ = _endpoint_state(tmp_path, monkeypatch, active=True)
    assert (await plane.apply(state.snapshot()))[0]
    # DNS finished on a dual-stack WAN. The router is now IPv4-only.
    (await _refresh_tick(monkeypatch, state, plane, "2a03::1")).assert_not_called()
    assert state.snapshot().endpoint_ip("node.example.net") == "8.8.8.8"
    _assert_pinned(tmp_path / "config.json", svc, "8.8.8.8")


@pytest.mark.parametrize("active,vpn_on", [(True, True), (False, True), (True, False)])
async def test_late_ipv6_route_only_wakes_active_name(tmp_path, monkeypatch, active, vpn_on):
    state, _, _, _, _ = _endpoint_state(tmp_path, monkeypatch, active=active, vpn_on=vpn_on)
    await state.update(lambda d: d.endpoints.clear())
    pipeline, kick = Mock(), asyncio.Event()
    probes = iter([False, True, True])
    wan6 = False

    async def tick(delay):
        nonlocal wan6
        wan6 = next(probes, None)
        if wan6 is None:
            raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "sleep", tick)
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip=None: wan6)
    with pytest.raises(asyncio.CancelledError):
        await _watch_ipv6_route(state, pipeline, kick)
    assert pipeline.signal.call_count == int(active and vpn_on)
    assert kick.is_set() == (active and vpn_on)


@pytest.mark.parametrize("vpn_on", [True, False])
async def test_route_changes_between_selection_and_first_poll(tmp_path, monkeypatch, vpn_on):
    state, _, _, _, ref = _endpoint_state(tmp_path, monkeypatch, active=not vpn_on, vpn_on=vpn_on)
    await state.update(lambda d: d.endpoints.clear())
    pipeline, kick = Mock(), asyncio.Event()
    wan6 = False

    def select(d):
        d.vpn_on = True
        d.active_server = ref

    async def tick(delay):
        nonlocal wan6
        if wan6:
            raise asyncio.CancelledError
        await state.update(select)
        pipeline.signal.assert_not_called()
        wan6 = True

    monkeypatch.setattr(asyncio, "sleep", tick)
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip=None: wan6)
    with pytest.raises(asyncio.CancelledError):
        await _watch_ipv6_route(state, pipeline, kick)
    pipeline.signal.assert_called_once()
    assert kick.is_set()


async def test_ipv6_route_loss_releases_the_active_pin_without_lan_bypass(tmp_path, monkeypatch):
    state, svc, _, plane, _ = _endpoint_state(tmp_path, monkeypatch, active=True)
    wan6 = True
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip=None: wan6)
    assert (await plane.apply(state.snapshot()))[0]
    path = tmp_path / "config.json"
    host = "node.example.net"
    address = "2a03::1"
    (await _refresh_tick(monkeypatch, state, plane, address)).assert_called_once()
    cfg = json.loads(path.read_bytes())
    # A pinned IP does not use bootstrap DNS.
    assert cfg["route"]["default_domain_resolver"]["strategy"] == "ipv4_only"
    assert cfg["dns"]["strategy"] == "ipv4_only"
    assert svc.bypass == ["1.1.1.1/32"]
    assert address not in json.dumps([cfg["dns"], cfg["route"]])
    assert any(o.get("server") == address for o in cfg["outbounds"])

    original = cfg
    # A DNS outage alone must not take down an otherwise usable tunnel.
    (await _refresh_tick(monkeypatch, state, plane, None)).assert_not_called()
    wan6 = False
    assert (await plane.apply(state.snapshot()))[0]
    assert state.snapshot().endpoint_ip(host) == address
    cfg = json.loads(path.read_bytes())
    assert cfg["route"]["default_domain_resolver"]["strategy"] == "ipv4_only"
    assert any(o.get("server") == host for o in cfg["outbounds"])
    assert svc.bypass == ["1.1.1.1/32"]
    (await _refresh_tick(monkeypatch, state, plane, None)).assert_not_called()
    wan6 = True
    assert (await plane.apply(state.snapshot()))[0]
    assert json.loads(path.read_bytes()) == original


async def test_unpinned_ipv6_uses_bootstrap_only_for_vpn(tmp_path, monkeypatch):
    state, svc, _, plane, _ = _endpoint_state(tmp_path, monkeypatch, active=True)
    await state.update(lambda d: d.endpoints.clear())
    monkeypatch.setattr(endpoints, "ipv6_available", lambda ip=None: True)
    assert (await plane.apply(state.snapshot()))[0]
    cfg = json.loads((tmp_path / "config.json").read_bytes())
    assert cfg["route"]["default_domain_resolver"]["strategy"] == "prefer_ipv4"
    assert cfg["dns"]["strategy"] == "ipv4_only"
    direct = next(o for o in cfg["outbounds"] if o["tag"] == "direct")
    assert direct["domain_resolver"]["strategy"] == "ipv4_only"
    assert svc.bypass == ["1.1.1.1/32"]


async def test_standby_cdn_moving_onto_a_bypassed_ip_revokes_the_exemption(tmp_path, monkeypatch):
    state, svc, _, plane, _ = _endpoint_state(tmp_path, monkeypatch)
    await state.update(lambda d: d.subscriptions[1].servers[0].params.update(type="ws"))
    assert (await plane.apply(state.snapshot()))[0]
    assert svc.bypass == ["1.1.1.1/32"]
    signal = await _refresh_tick(monkeypatch, state, plane, "1.1.1.1")
    signal.assert_called_once()
    assert state.snapshot().last_apply.ok
    assert not svc.bypass
    cfg = json.loads((tmp_path / "config.json").read_bytes())
    assert not any(
        r.get("outbound") == "direct" and "1.1.1.1/32" in r.get("ip_cidr", [])
        for r in cfg["route"]["rules"]
    )


async def test_cdn_conflict_during_initial_validation_queues_a_retry(tmp_path, monkeypatch):
    state, svc, _, plane, _ = _endpoint_state(tmp_path, monkeypatch)
    await state.update(lambda d: d.subscriptions[1].servers[0].params.update(type="ws"))
    pipeline = Mock()

    async def change_during_validation(path):
        await _pump_once(monkeypatch, state, plane, "1.1.1.1", pipeline)
        return True, ""

    with monkeypatch.context() as startup:
        startup.setattr(svc, "check_config", change_during_validation)
        assert not (await plane.apply(state.snapshot()))[0]
    pipeline.signal.assert_called_once()
    assert state.snapshot().applying and not svc.running
    assert (await plane.apply(state.snapshot()))[0]
    assert svc.running and not svc.bypass


async def test_retired_bypass_expires_even_with_dns_churn_and_live_apply(tmp_path, monkeypatch):
    state, svc, _, plane, _ = _endpoint_state(tmp_path, monkeypatch)
    clock = Mock(return_value=100.0)
    monkeypatch.setattr(endpoints, "monotonic", clock)
    assert (await plane.apply(state.snapshot()))[0]
    svc.reloads = 0
    (await _refresh_tick(monkeypatch, state, plane, "8.8.4.4")).assert_not_called()
    clock.return_value += endpoints.MAX_STALE_BYPASS_S - 1
    (await _refresh_tick(monkeypatch, state, plane, "9.9.9.9")).assert_not_called()
    assert (await plane.apply(state.snapshot()))[0]
    assert svc.reloads == 0
    _assert_pinned(tmp_path / "config.json", svc, "8.8.8.8")

    # Even a tick without a new answer must retire the obsolete exemption.
    clock.return_value += 2
    (await _refresh_tick(monkeypatch, state, plane, "9.9.9.9")).assert_called_once()
    assert svc.reloads == 1
    _assert_pinned(tmp_path / "config.json", svc, "9.9.9.9")
    (await _refresh_tick(monkeypatch, state, plane, "9.9.9.9")).assert_not_called()


async def test_returning_to_installed_address_cancels_expiry(tmp_path, monkeypatch):
    state, svc, _, plane, _ = _endpoint_state(tmp_path, monkeypatch)
    clock = Mock(return_value=100.0)
    monkeypatch.setattr(endpoints, "monotonic", clock)
    assert (await plane.apply(state.snapshot()))[0]
    svc.reloads = 0
    for ip in ("8.8.4.4", "8.8.8.8"):
        (await _refresh_tick(monkeypatch, state, plane, ip)).assert_not_called()
    clock.return_value += endpoints.MAX_STALE_BYPASS_S + 1
    (await _refresh_tick(monkeypatch, state, plane, "8.8.4.4")).assert_not_called()
    assert svc.reloads == 0


@pytest.mark.parametrize("materialize", [False, True])
async def test_standby_address_waits_for_selection_or_probe(tmp_path, monkeypatch, materialize):
    state, svc, clash, plane, ref = _endpoint_state(tmp_path, monkeypatch)
    assert (await plane.apply(state.snapshot()))[0]
    path = tmp_path / "config.json"
    initial = path.read_bytes()
    svc.reloads = 0

    def move_node(d):
        d.endpoints["node.example.net"] = ResolvedEndpoint(ip="8.8.4.4", at=now_iso())

    # Neither a re-apply nor switching between unchanged nodes should pick
    # up a deferred edit and take every existing connection down.
    assert (await plane.apply(await state.update(move_node)))[0]
    alternate = ActiveServerRef(subscription_id="sub-1", server_id="1.1.1.1:443")
    clash.delay = AsyncMock(return_value=10)
    await _preflight(alternate, state, clash, plane)
    clash.delay.assert_awaited_once()
    await state.update(lambda d: setattr(d, "active_server", alternate))
    assert (await plane.apply(state.snapshot()))[0]
    assert svc.reloads == 0 and svc.capture_installed
    assert path.read_bytes() == initial
    _assert_pinned(path, svc, "8.8.8.8")
    assert clash.selects[-1] == ("select", "sub-1/1.1.1.1:443")

    if materialize:
        await _preflight(ref, state, clash, plane)
        assert svc.reloads == 1
        _assert_pinned(path, svc, "8.8.4.4")
    await state.update(lambda d: setattr(d, "active_server", ref))
    assert (await plane.apply(state.snapshot()))[0]
    assert svc.reloads == 1
    assert clash.selects[-1] == ("select", "other/node.example.net:8443")
    _assert_pinned(path, svc, "8.8.4.4")


async def test_switching_off_stops_forwarding_without_selecting_direct(tmp_path):
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    # First apply establishes the structural baseline (reload).
    await plane.apply(_data(vpn_on=True))
    svc.reloads = 0
    clash.selects.clear()  # drop the baseline's post-reload force-select
    ok, _ = await plane.apply(_data(vpn_on=False))
    assert ok
    assert svc.reloads == 0  # NO restart
    assert clash.selects == []
    assert svc.stops == 1 and not svc.capture_installed


async def test_on_after_off_selects_active_server(tmp_path):
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    await plane.apply(_data(vpn_on=True))  # baseline
    svc.reloads = 0
    assert (await plane.apply(_data(vpn_on=False)))[0]
    assert not svc.running and not svc.capture_installed
    await plane.apply(_data(vpn_on=True))  # → back to the server
    assert svc.reloads == 1
    assert clash.selects[-1] == ("select", "sub-1/de-dp-01.com:8443")


async def test_adding_a_server_is_structural_and_reloads(tmp_path):
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    await plane.apply(_data(servers=[_server()]))  # baseline
    svc.reloads = 0
    clash.selects.clear()  # drop the baseline's post-reload force-select
    # A new server changes the selector membership → structural → reload.
    two = [_server(), _server(host="fi-01.com", port=443)]
    ok, _ = await plane.apply(_data(servers=two))
    assert ok
    assert svc.reloads == 1
    # reload, not a live switch — but the selector is re-asserted to active.
    assert clash.selects == [("select", "sub-1/de-dp-01.com:8443")]


async def test_rules_change_is_structural_and_reloads(tmp_path):
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    await plane.apply(_data())  # baseline (default rules)
    svc.reloads = 0
    ok, _ = await plane.apply(_data(rules=[{"domain_suffix": ["x.com"], "outbound": "direct"}]))
    assert ok
    assert svc.reloads == 1


async def test_reload_forces_selector_to_active_server(tmp_path):
    # After a structural reload sing-box restores the selector from cache_file,
    # which can be a stale choice that overrides the config `default`. The plane
    # must re-assert the intended target so vpn-on never silently routes direct.
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    await plane.apply(_data(vpn_on=True))  # baseline reload
    svc.reloads = 0
    clash.selects.clear()
    # A rules change forces a structural reload; selector must be re-asserted.
    ok, _ = await plane.apply(_data(rules=[{"domain_suffix": ["x.com"], "outbound": "direct"}]))
    assert ok
    assert svc.reloads == 1
    assert clash.selects == [("select", "sub-1/de-dp-01.com:8443")]


async def test_clash_failure_falls_back_to_reload(tmp_path):
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    await plane.apply(_data(vpn_on=True))  # baseline: last_key set, running
    svc.reloads = 0
    clash.error = ClashError("controller down")
    # Same structural config + vpn on → a pure selection change (live switch).
    # The live switch hits the dead controller and must fall back to a reload.
    ok, msg = await plane.apply(_data(vpn_on=True))
    assert not ok and "not confirmed" in msg
    assert svc.reloads == 3  # candidate, cache retry, then rollback all fail confirmation
    assert not svc.running


async def test_vpn_on_selection_is_live_switch_no_reload(tmp_path):
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    await plane.apply(_data(vpn_on=True))  # baseline reload sets last_key
    svc.reloads = 0
    ok, _ = await plane.apply(_data(vpn_on=True))  # pure selection change
    assert ok
    assert svc.reloads == 0  # no restart — capture follows the process
    assert clash.selects  # switched live


async def test_first_apply_with_matching_disk_config_skips_reload(tmp_path):
    # sing-box already running with a config whose structure matches what we'd
    # build → seed last_key from disk → live switch, NOT a needless reload.
    import json

    from kitewrt.singbox.config import build_config

    cfg_path = tmp_path / "config.json"
    snap = _data(vpn_on=True)
    cfg_path.write_text(json.dumps(build_config(snap)))
    svc, clash = FakeService(running=True), FakeClash()
    plane = SingBoxDataPlane(svc, clash, config_path=cfg_path)

    ok, _ = await plane.apply(snap)
    assert ok
    assert svc.reloads == 0  # seeded from disk → no restart
    assert clash.selects  # switched live instead


async def test_not_running_forces_reload_even_without_structural_change(tmp_path):
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    await plane.apply(_data())  # baseline, now running
    svc.reloads = 0
    clash.selects.clear()  # drop the baseline's post-reload force-select
    svc.running = False  # sing-box died
    ok, _ = await plane.apply(_data())  # same config, but not running
    assert ok
    assert svc.reloads == 1  # reload to bring it back
    assert clash.selects == [("select", "sub-1/de-dp-01.com:8443")]  # selector re-asserted


async def test_reload_failure_reported_and_forces_next_reload(tmp_path):
    svc, clash = FakeService(running=False), FakeClash()
    svc.restart_result = (False, "config error")
    plane = _plane(svc, clash, tmp_path)
    ok, msg = await plane.apply(_data())
    assert not ok
    assert "sing-box" in msg
    # next apply must reload again (don't trust the half-applied run)
    svc.restart_result = (True, "")
    svc.running = True
    ok2, _ = await plane.apply(_data())
    assert ok2
    # First apply restarts twice (initial + cache-drop retry, both fail); second
    # apply restarts once (succeeds). 3 total.
    assert svc.reloads == 3


# --- reload validation + rollback (config safety) --------------------------


async def test_reload_rejects_invalid_config_without_touching_live(tmp_path):
    import json as _json

    from kitewrt.singbox.config import build_config

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(_json.dumps(build_config(_data(servers=[_server()], vpn_on=True))))
    svc, clash = FakeService(running=True), FakeClash()
    plane = SingBoxDataPlane(svc, clash, config_path=cfg_path)
    svc.check_result = (False, "bad rule at $.route.rules[2]")
    # A structural change whose config sing-box would reject.
    two = _data(servers=[_server(), _server(host="fi-01.com", port=443)], vpn_on=True)
    ok, msg = await plane.apply(two)
    assert not ok and "rejected" in msg
    assert svc.reloads == 0  # never restarted
    # Live config on disk is untouched — the LAN keeps running the good config.
    assert "fi-01.com" not in cfg_path.read_text()


async def test_reload_drops_cache_and_retries_on_restart_failure(tmp_path):
    svc, clash = FakeService(running=True), FakeClash()
    svc.restart_results = [(False, "boom"), (True, "")]  # fail, then succeed
    plane = _plane(svc, clash, tmp_path)
    ok, _ = await plane.apply(_data())
    assert ok
    assert svc.cache_drops == 1  # dropped a possibly-corrupt cache before retry
    assert svc.reloads == 2


async def test_reload_restores_last_good_when_new_config_wont_start(tmp_path):
    import json as _json

    from kitewrt.singbox.config import build_config

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(_json.dumps(build_config(_data(servers=[_server()], vpn_on=True))))
    svc, clash = FakeService(running=True), FakeClash()
    plane = SingBoxDataPlane(svc, clash, config_path=cfg_path)
    await plane.apply(_data(servers=[_server()], vpn_on=True))  # seed last_key (live switch)
    svc.reloads = 0
    # Config passes `check` but won't start (both restart attempts fail).
    svc.restart_results = [(False, "wont start"), (False, "still wont")]
    two = _data(servers=[_server(), _server(host="fi-01.com", port=443)], vpn_on=True)
    ok, _ = await plane.apply(two)
    assert not ok
    assert svc.cache_drops == 1
    # last-good restored: live config is the 1-server good one again, LAN recovers.
    assert "fi-01.com" not in cfg_path.read_text()
    assert svc.reloads == 3  # initial + cache-retry + restore-restart


async def test_reload_holds_guard_until_selector_confirmed(tmp_path):
    # The post-reload re-select is retried until clash.current reports the
    # target — so the kill-switch guard (the `after` hook) isn't lifted while
    # sing-box still sits on a stale cache-restored selector.
    class FlakyConfirm(FakeClash):
        def __init__(self):
            super().__init__()
            self.current_calls = 0

        async def current(self, selector):
            self.current_calls += 1
            if self.current_calls <= 2:
                return "direct"  # report STALE twice before the real target
            return self.selects[-1][1] if self.selects else ""

    svc, clash = FakeService(running=True), FlakyConfirm()
    plane = SingBoxDataPlane(svc, clash, config_path=tmp_path / "config.json", reselect_delay=0.0)
    ok, _ = await plane.apply(_data(vpn_on=True))
    assert ok
    assert clash.current_calls >= 3  # kept re-selecting until the target confirmed
    assert clash.selects[-1] == ("select", "sub-1/de-dp-01.com:8443")


# --- ensure_materialized (auto-select prep) --------------------------------


async def test_ensure_materialized_starts_singbox_when_down(tmp_path):
    svc, clash = FakeService(running=False), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    ok, msg = await plane.ensure_materialized(_data(vpn_on=True))
    assert ok and msg == ""
    assert svc.reloads == 1
    assert clash.selects == [("select", "sub-1/de-dp-01.com:8443")]
    assert (tmp_path / "config.json").is_file()


async def test_ensure_materialized_noop_when_config_current(tmp_path):
    import json

    from kitewrt.singbox.config import build_config

    cfg_path = tmp_path / "config.json"
    snap = _data(vpn_on=True)
    cfg_path.write_text(json.dumps(build_config(snap)))
    svc, clash = FakeService(running=True), FakeClash()
    plane = SingBoxDataPlane(svc, clash, config_path=cfg_path)
    ok, _ = await plane.ensure_materialized(snap)
    assert ok
    assert svc.reloads == 0  # running + disk matches → no restart blip
    assert clash.selects == []  # no reload → no re-select


@pytest.mark.parametrize("vpn_on", [False, True])
async def test_materialize_after_subscription_reorder_keeps_running_config(tmp_path, vpn_on):
    snap = _data(vpn_on=vpn_on)
    snap.subscriptions.append(snap.subscriptions[0].model_copy(update={"id": "sub-2"}))
    _seed_disk(tmp_path, snap)
    snap.subscriptions.reverse()
    svc, clash = FakeService(running=True), FakeClash()

    ok, _ = await _plane(svc, clash, tmp_path).ensure_materialized(snap)

    assert ok is vpn_on
    assert svc.reloads == 0
    assert clash.selects == []


async def test_ensure_materialized_reloads_when_servers_stale(tmp_path):
    import json

    from kitewrt.singbox.config import build_config

    cfg_path = tmp_path / "config.json"
    one = _data(servers=[_server()], vpn_on=True)
    cfg_path.write_text(json.dumps(build_config(one)))  # running from a 1-server config
    svc, clash = FakeService(running=True), FakeClash()
    plane = SingBoxDataPlane(svc, clash, config_path=cfg_path)
    # A second server was just added (not yet in the running process).
    two = _data(servers=[_server(), _server(host="fi-01.com", port=443)], vpn_on=True)
    ok, _ = await plane.ensure_materialized(two)
    assert ok
    assert svc.reloads == 1  # stale structure → reload to materialize the new node
    assert clash.selects == [("select", "sub-1/de-dp-01.com:8443")]  # selector re-asserted


async def test_watchdog_deps_wedged_when_clash_unhealthy(tmp_path):
    from kitewrt.dataplane import SingBoxWatchdogDeps
    from kitewrt.state import State

    state = State(tmp_path / "state.json")

    class Svc:
        async def is_running(self):
            return True

        async def restart(self):
            return (True, "")

    class HealthyClash:
        async def healthy(self):
            return True

    class WedgedClash:
        async def healthy(self):
            return False

    assert await SingBoxWatchdogDeps(state, Svc(), HealthyClash()).is_running() is True
    # process up but Clash unresponsive → treated as down (triggers recovery)
    assert await SingBoxWatchdogDeps(state, Svc(), WedgedClash()).is_running() is False


async def test_watchdog_deps_down_when_process_dead(tmp_path):
    from kitewrt.dataplane import SingBoxWatchdogDeps
    from kitewrt.state import State

    class DeadSvc:
        async def is_running(self):
            return False

        async def restart(self):
            return (True, "")

    class Clash:
        async def healthy(self):
            raise AssertionError("should not be checked when process is dead")

    deps = SingBoxWatchdogDeps(State(tmp_path / "s.json"), DeadSvc(), Clash())
    assert await deps.is_running() is False  # short-circuits before clash


async def test_watchdog_restart_reasserts_selector(tmp_path):
    # A watchdog recovery restart must re-assert the intended selector inside the
    # kill-switch bracket (like the apply pipeline does), so it doesn't come up
    # on a stale on-disk default and leak vpn-on traffic unproxied.
    from kitewrt.dataplane import SingBoxWatchdogDeps
    from kitewrt.singbox.outbound import outbound_tag
    from kitewrt.state import State

    state = State(tmp_path / "state.json")
    srv = _server()
    sub = Subscription(id="sub-1", label="x", source="https://x", fetched_at="t", servers=[srv])

    def setup(d: Data) -> None:
        d.subscriptions = [sub]
        d.active_server = ActiveServerRef(subscription_id="sub-1", server_id=srv.id)
        d.vpn_on = True

    await state.update(setup)

    svc = FakeService(running=False)
    clash = FakeClash()
    deps = SingBoxWatchdogDeps(state, svc, clash, reselect_delay=0)
    ok, _ = await deps.restart()

    assert ok
    assert clash.selects[-1] == ("select", outbound_tag("sub-1", srv.id))


async def test_watchdog_restart_reasserts_after_cache_drop(tmp_path):
    # The cache-drop retry path wipes the persisted selection; the selector must
    # still be re-asserted on the second restart.
    from kitewrt.dataplane import SingBoxWatchdogDeps
    from kitewrt.singbox.outbound import outbound_tag
    from kitewrt.state import State

    state = State(tmp_path / "state.json")
    srv = _server()
    sub = Subscription(id="sub-1", label="x", source="https://x", fetched_at="t", servers=[srv])

    def setup(d: Data) -> None:
        d.subscriptions = [sub]
        d.active_server = ActiveServerRef(subscription_id="sub-1", server_id=srv.id)
        d.vpn_on = True

    await state.update(setup)

    svc = FakeService(running=False)
    svc.restart_results = [(False, "wedged"), (True, "")]  # fail once → drop cache → ok
    clash = FakeClash()
    deps = SingBoxWatchdogDeps(state, svc, clash, reselect_delay=0)
    ok, _ = await deps.restart()

    assert ok
    assert svc.cache_drops == 1
    assert clash.selects[-1] == ("select", outbound_tag("sub-1", srv.id))


async def test_reassert_selector_wall_clock_cap_bounds_blackout():
    # A Clash API that accepts the connection then hangs (each call slow, never
    # confirms) must not let the re-assert run all `attempts` — the wall-clock
    # cap bounds it so the kill-switch DROP can't blackout the LAN for minutes.
    calls = 0

    class SlowNeverClash:
        async def healthy(self):
            nonlocal calls
            calls += 1
            await asyncio.sleep(0.05)
            return True

        async def select(self, selector, name):
            pass

        async def current(self, selector):
            return "never-matches"

    ok = await reassert_selector(
        SlowNeverClash(), "select", "target", attempts=1000, delay=0, max_seconds=0.1
    )
    assert ok is False
    assert calls < 100  # capped by wall-clock, nowhere near the 1000 attempts


def test_parse_rules_uses_singbox_parser():
    from kitewrt.rules import RulesParseError

    plane = SingBoxDataPlane(FakeService(), FakeClash(), config_path="/tmp/x")
    parsed = plane.parse_rules(b'[{"domain_suffix": [".example"], "outbound": "direct"}]')
    assert parsed["rules"] == [{"domain_suffix": [".example"], "outbound": "direct"}]
    assert parsed["rule_set"] == []
    with pytest.raises(RulesParseError):
        plane.parse_rules(b'[{"type": "field", "outboundTag": "direct", "ip": ["10.0.0.0/8"]}]')


# --- LAN capture assertion --------------------------------------------------
#
# Every test here pins a failure that a green suite would otherwise hide: the
# VPN reports itself healthy while LAN traffic goes straight out the WAN.


async def test_capture_is_asserted_even_when_nothing_is_reloaded(tmp_path):
    """The reboot case, and the one that motivated this.

    procd starts sing-box, then the daemon. The config on disk is unchanged, so
    the structural key matches and no reload happens — meaning nothing on the
    reload path can install the capture. Without an unconditional assert the
    VPN comes up looking perfect with zero traffic proxied.
    """
    svc, clash = FakeService(running=True), FakeClash()
    plane = _plane(svc, clash, tmp_path)
    plane._seeded, plane._last_key = True, _structural_key(build_config(_data()))

    ok, _ = await plane.apply(_data())
    assert ok
    assert svc.reloads == 0  # nothing restarted...
    assert svc.capture_calls == 1  # ...but the capture was still asserted
    assert svc.capture_installed


async def test_capture_failure_fails_the_apply(tmp_path):
    """A capture that won't install must surface, not be swallowed. Otherwise
    the UI says "VPN on" while every LAN packet egresses unproxied — no
    last_error, nothing in the logs the user will ever see."""
    svc, clash = FakeService(running=True), FakeClash()
    svc.capture_result = False
    plane = _plane(svc, clash, tmp_path)

    ok, msg = await plane.apply(_data())
    assert not ok
    assert "capture" in msg.lower() and "NOT being proxied" in msg


def _capture_deps(tmp_path):
    from kitewrt.dataplane import SingBoxWatchdogDeps
    from kitewrt.state import State

    class Svc:
        async def is_running(self):
            return True

    class Clash:
        async def healthy(self):
            return True

    state = State(tmp_path / "state.json")
    return state, SingBoxWatchdogDeps(state, Svc(), Clash())


async def test_capture_banner_is_raised_and_then_taken_down(tmp_path):
    """A self-healed capture must not leave a permanent red banner.

    The scenario this whole path exists for — `/etc/init.d/firewall restart`
    flushes mangle, one tick fails, the next succeeds — otherwise ended with
    "traffic is NOT being proxied" pinned to a fully working VPN until the
    *user* happened to trigger an apply. The watchdog's own recovery is not an
    apply, so nothing else would ever clear it.
    """
    state, deps = _capture_deps(tmp_path)

    await deps.report_capture_lost(since=now_iso())
    snap = state.snapshot()
    assert snap.last_apply is not None and snap.last_apply.ok is False
    assert "could not be restored" in snap.last_error

    await deps.report_capture_restored()
    snap = state.snapshot()
    assert snap.last_error == ""
    assert snap.last_apply is not None and snap.last_apply.ok is True


async def test_capture_report_does_not_clobber_a_real_apply_error(tmp_path):
    """An apply can start *and finish* inside the ~15s `ensure_capture` spends
    waiting for a listener. Its message is the one the user just asked for, so
    a report stamped before it must not overwrite it."""
    from kitewrt.state import ApplyResult

    state, deps = _capture_deps(tmp_path)
    tick_started = now_iso()
    await asyncio.sleep(0.01)

    real = "sing-box rejected the config: bad TLS server_name on 'nl-1'"

    def record_apply(d):
        d.last_apply = ApplyResult(at=now_iso(), ok=False, msg=real)
        d.last_error = real

    await state.update(record_apply)

    await deps.report_capture_lost(since=tick_started)
    assert state.snapshot().last_error == real


async def test_capture_restore_never_wipes_someone_elses_error(tmp_path):
    """The clear is guarded on our exact message, so a real apply error that
    landed while the capture was down survives the recovery."""
    from kitewrt.state import ApplyResult

    state, deps = _capture_deps(tmp_path)
    real = "clash select direct: connection refused"

    def record_apply(d):
        d.last_apply = ApplyResult(at=now_iso(), ok=False, msg=real)
        d.last_error = real

    await state.update(record_apply)

    await deps.report_capture_restored()
    assert state.snapshot().last_error == real


async def test_a_dropped_banner_write_does_not_touch_flash(tmp_path):
    """`state.update()` fsyncs the file and the directory unconditionally, so a
    guard that only lived inside `mutate` burned a durable write every 30 s for
    as long as the condition held — while showing the user nothing. On a router
    that is flash wear for no benefit."""
    state, deps = _capture_deps(tmp_path)
    path = tmp_path / "state.json"

    from kitewrt.state import ApplyResult

    since = now_iso()

    def record(d):
        d.last_apply = ApplyResult(at=since, ok=True, msg="user apply")

    await state.update(record)
    before = path.stat().st_mtime_ns

    for _ in range(5):
        assert await deps.report_capture_lost(since=since) is False
    assert path.stat().st_mtime_ns == before, "wrote state.json for a banner it never showed"


async def test_a_future_timestamp_cannot_suppress_the_banner_forever(tmp_path):
    """OpenWrt has no RTC and `sysfixtime` restores the clock from a file
    mtime, so a persisted `last_apply.at` can legitimately be in the future.
    Comparing only against the tick start would then hide a genuinely lost
    capture permanently — which is the outage this reports."""
    state, deps = _capture_deps(tmp_path)

    from kitewrt.state import ApplyResult

    def record(d):
        d.last_apply = ApplyResult(at="2099-01-01T00:00:00Z", ok=True, msg="clock was wrong")

    await state.update(record)
    assert await deps.report_capture_lost(since=now_iso()) is True
    assert "could not be restored" in state.snapshot().last_error


async def test_an_apply_landing_just_after_now_is_not_clobbered(tmp_path):
    """`now` is sampled before `state.update()` takes the lock and fsyncs, so a
    real apply can legitimately record a timestamp one second later. Treating
    any future `at` as a wrong clock replaced the message the user was waiting
    for ("sing-box rejected the config…") with the generic capture banner."""
    from datetime import datetime, timedelta, timezone

    from kitewrt.dataplane import _may_overwrite

    now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    since = (now - timedelta(seconds=5)).strftime(fmt)

    class D:
        applying = False
        last_apply = None

    d = D()
    d.last_apply = type("A", (), {"at": (now + timedelta(seconds=1)).strftime(fmt)})()
    assert _may_overwrite(d, since, now.strftime(fmt)) is False

    # Years ahead is a stuck RTC, not an in-flight apply.
    d.last_apply = type("A", (), {"at": "2099-01-01T00:00:00Z"})()
    assert _may_overwrite(d, since, now.strftime(fmt)) is True


async def test_reloads_are_serialised_against_each_other(tmp_path):
    """`/test` and `/auto-select` call `ensure_materialized` straight from the
    route — no `applying` flag, no queue — while the apply pipeline can be
    reloading too. Both write the same staging and last-good paths and restart
    the same process, so overlapping them can promote a half-written config and
    roll back to the wrong last-good.
    """
    overlap = {"max": 0, "now": 0}

    class SlowService(FakeService):
        async def restart(self, *, after=None):
            overlap["now"] += 1
            overlap["max"] = max(overlap["max"], overlap["now"])
            await asyncio.sleep(0.05)
            overlap["now"] -= 1
            return await super().restart(after=after)

    plane = SingBoxDataPlane(
        SlowService(), FakeClash(), config_path=tmp_path / "config.json", reselect_delay=0
    )
    cfg = build_config(_data(vpn_on=False))
    await asyncio.gather(
        plane._reload(cfg, "k1", "direct"),
        plane._reload(cfg, "k1", "direct"),
        plane._reload(cfg, "k1", "direct"),
    )
    assert overlap["max"] == 1, "reloads overlapped — they share config files on disk"


async def test_watchdog_fault_is_raised_and_cleared_on_the_dashboard(tmp_path):
    from kitewrt.dataplane import _SINGBOX_DOWN_MSG

    state, deps = _capture_deps(tmp_path)
    assert await deps.report_fault(now_iso(), "singbox_down") is True
    snap = state.snapshot()
    assert snap.last_error == _SINGBOX_DOWN_MSG
    assert snap.last_apply is not None and snap.last_apply.ok is False

    await deps.clear_fault("singbox_down")
    snap = state.snapshot()
    assert snap.last_error == ""
    assert snap.last_apply is not None and snap.last_apply.ok is True


async def test_watchdog_fault_clear_never_wipes_another_message(tmp_path):
    from kitewrt.state import ApplyResult

    state, deps = _capture_deps(tmp_path)
    await deps.report_fault(now_iso(), "node_unreachable")
    real = "config rejected: bad rule"

    def record_apply(d):
        d.last_apply = ApplyResult(at=now_iso(), ok=False, msg=real)
        d.last_error = real

    await state.update(record_apply)
    await deps.clear_fault("node_unreachable")
    await deps.clear_fault("singbox_down")
    assert state.snapshot().last_error == real


async def test_watchdog_fault_does_not_clobber_a_newer_apply_result(tmp_path):
    from kitewrt.state import ApplyResult

    state, deps = _capture_deps(tmp_path)
    tick_started = now_iso()
    await asyncio.sleep(1.1)  # now_iso is second-precision
    real = "sing-box: no listener"

    def record_apply(d):
        d.last_apply = ApplyResult(at=now_iso(), ok=False, msg=real)
        d.last_error = real

    await state.update(record_apply)
    assert await deps.report_fault(tick_started, "singbox_down") is False
    assert state.snapshot().last_error == real


async def test_reload_never_names_a_rule_set_file_that_does_not_exist(tmp_path):
    """Remote rule-sets become local files, and a missing local file is as fatal
    at startup as the failed download it replaced — so the placeholder must be
    on disk before the config naming it is checked and started."""
    import json

    from kitewrt.rulesets import EMPTY_SRS

    rs = {
        "tag": "geo",
        "type": "remote",
        "format": "binary",
        "url": "https://example.com/geo.srs",
        "download_detour": "proxy",
    }
    snap = _data()
    snap.rule_sets = [rs]
    snap.rules = [{"rule_set": ["geo"], "outbound": "direct"}]
    svc, clash = FakeService(running=False), FakeClash()
    plane = SingBoxDataPlane(
        svc,
        clash,
        config_path=tmp_path / "config.json",
        reselect_delay=0.0,
        ruleset_dir=tmp_path / "rulesets",
    )
    ok, _ = await plane.apply(snap)
    assert ok
    written = json.loads((tmp_path / "config.json").read_text())
    (entry,) = written["route"]["rule_set"]
    assert entry["type"] == "local"
    from pathlib import Path

    assert Path(entry["path"]).read_bytes() == EMPTY_SRS


async def test_report_fault_does_not_write_while_the_banner_is_up(tmp_path):
    """The watchdog re-asserts faults every failing tick; that must not cost an
    fsync every 30 s."""
    state, deps = _capture_deps(tmp_path)
    assert await deps.report_fault(now_iso(), "node_unreachable") is True
    writes = []
    real = state.update

    async def counting(fn):
        writes.append(1)
        return await real(fn)

    state.update = counting
    assert await deps.report_fault(now_iso(), "node_unreachable") is True
    assert writes == []


async def test_full_stop_releases_without_building_and_refuses_off_probes(tmp_path):
    from unittest.mock import AsyncMock

    svc = FakeService(running=True)
    svc.stop = AsyncMock(return_value=(True, ""))
    plane = _plane(svc, FakeClash(), tmp_path)
    off = _data(vpn_on=False)
    assert await plane.apply(off) == (True, "")
    assert svc.stop.call_args.kwargs["may_release"]()
    assert not (await plane.ensure_materialized(off))[0]
    assert not (tmp_path / "config.json").exists()
    assert svc.reloads == 0
    dns = build_config(_data())["dns"]
    assert {rule.get("rewrite_ttl") for rule in dns["rules"] if rule["server"] == "dns-fake"} == {0}
    assert all("rewrite_ttl" not in rule for rule in dns["rules"] if rule["server"] != "dns-fake")
