"""Tests for auto-select-fastest — the proxy delay-test ranking (kitewrt
.autoselect) and the POST /api/subscriptions/{id}/auto-select route.

The module tests drive rank_by_delay/pick_fastest against a fake Clash client
(no sing-box). The route tests build the app in test mode and override get_clash
with that fake, mirroring how test_api wires a fake controller for /metrics.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

import httpx
import pytest
from kitewrt.api import create_app
from kitewrt.autoselect import pick_fastest, rank_by_delay
from kitewrt.deps import get_clash, get_dataplane
from kitewrt.state import ResolvedEndpoint, State
from kitewrt.vless import Server


class FakePipeline:
    def __init__(self):
        self.signals = 0

    def signal(self) -> None:
        self.signals += 1


class FakeClash:
    """delay() looks up a canned ms (or None) by the server_id half of the
    composite outbound tag, and records every tag it was asked about."""

    def __init__(self, by_server_id: dict[str, int | None]):
        self._delays = by_server_id
        self.calls: list[str] = []

    async def delay(self, name: str, *, url: str | None = None, timeout_ms: int = 5000):
        self.calls.append(name)
        server_id = name.split("/", 1)[1]  # tag = "<sub_id>/<host:port>"
        return self._delays.get(server_id)


def _servers(n: int) -> list[Server]:
    return [
        Server(id=f"h{i}.example:443", name=f"S{i}", country="DE", host=f"h{i}.example", port=443)
        for i in range(n)
    ]


# --- rank_by_delay / pick_fastest -------------------------------------------


async def test_rank_by_delay_keys_by_server_id_and_tags_outbound():
    servers = _servers(3)
    clash = FakeClash({"h0.example:443": 300, "h1.example:443": 120, "h2.example:443": None})
    out = await rank_by_delay(clash, "sub-xyz", servers)
    # Keyed by server_id (ready for merge_pings), values pass through.
    assert out == {"h0.example:443": 300, "h1.example:443": 120, "h2.example:443": None}
    # Each was probed by its composite tag "<sub_id>/<server_id>".
    assert set(clash.calls) == {f"sub-xyz/{s.id}" for s in servers}


async def test_rank_by_delay_passes_timeout():
    seen = {}

    class Probe:
        async def delay(self, name, *, url=None, timeout_ms=5000):
            seen["timeout_ms"] = timeout_ms
            return 10

    await rank_by_delay(Probe(), "sub-1", _servers(1), timeout_ms=1500)
    assert seen["timeout_ms"] == 1500


async def test_rank_by_delay_respects_concurrency():
    inflight = 0
    peak = 0

    class Counting:
        async def delay(self, name, *, url=None, timeout_ms=5000):
            nonlocal inflight, peak
            inflight += 1
            peak = max(peak, inflight)
            await asyncio.sleep(0.01)  # hold the slot so overlap is observable
            inflight -= 1
            return 100

    await rank_by_delay(Counting(), "sub-1", _servers(20), concurrency=4)
    assert peak <= 4


def test_pick_fastest_returns_lowest():
    assert pick_fastest({"a": 300, "b": 120, "c": 900}) == "b"


def test_pick_fastest_ignores_failed_nodes():
    assert pick_fastest({"a": None, "b": 250, "c": None}) == "b"


def test_pick_fastest_none_when_all_failed():
    assert pick_fastest({"a": None, "b": None}) is None


def test_pick_fastest_none_on_empty():
    assert pick_fastest({}) is None


# --- POST /auto-select route ------------------------------------------------


class FakeDataPlane:
    """Records ensure_materialized calls; scriptable success/failure."""

    def __init__(self, result: tuple[bool, str] = (True, "")):
        self.result = result
        self.ensured = 0
        self.required_hosts = None

    async def ensure_materialized(self, snap, *, required_hosts=None):
        self.ensured += 1
        self.required_hosts = required_hosts
        return self.result


@asynccontextmanager
async def _client(
    state: State, pipeline: FakePipeline, clash: object | None, dataplane: object | None = None
):
    fetcher = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    app = create_app(state, pipeline, fetcher)
    if clash is not None:
        app.dependency_overrides[get_clash] = lambda: clash
    if dataplane is not None:
        app.dependency_overrides[get_dataplane] = lambda: dataplane
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c
    finally:
        await fetcher.aclose()


async def _seed(state: State, n: int = 3) -> tuple[str, list[str]]:
    servers = _servers(n)
    snap = await state.add_subscription("L", "https://sub.example/x", servers)
    return snap.subscriptions[0].id, [s.id for s in servers]


async def test_auto_select_switches_to_fastest_and_signals(tmp_path):
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed(state, 3)
    pipeline = FakePipeline()
    # ids[1] is fastest (120); ids[2] is down.
    clash = FakeClash({ids[0]: 300, ids[1]: 120, ids[2]: None})
    async with _client(state, pipeline, clash) as c:
        r = await c.post(f"/api/subscriptions/{sub_id}/auto-select")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["active_server"] == {"subscription_id": sub_id, "server_id": ids[1]}
    assert body["applying"] is True
    # Badges persisted for every server, including the down one.
    assert body["pings"][ids[0]]["ms"] == 300
    assert body["pings"][ids[2]]["ms"] is None
    assert pipeline.signals == 1  # the live selector switch


async def test_auto_select_discards_results_for_removed_subscription(tmp_path):
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed(state, 1)
    pipeline = FakePipeline()
    started, resume = asyncio.Event(), asyncio.Event()

    class SlowClash:
        async def delay(self, *args, **kwargs):
            started.set()
            await resume.wait()
            return 10

    async with _client(state, pipeline, SlowClash()) as c:
        pending = asyncio.create_task(c.post(f"/api/subscriptions/{sub_id}/auto-select"))
        await asyncio.wait_for(started.wait(), 1)
        assert (await c.delete(f"/api/subscriptions/{sub_id}")).status_code == 200
        resume.set()
        assert (await pending).status_code == 409
    assert state.snapshot().active_server is None and pipeline.signals == 0
    assert ids[0] not in state.snapshot().pings


async def test_auto_select_materializes_before_testing(tmp_path):
    # With a data plane wired, the route must materialize (ensure outbounds are
    # live) before delay-testing, so a just-added sub still works.
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed(state, 2)
    pipeline = FakePipeline()
    clash = FakeClash({ids[0]: 200, ids[1]: 90})
    dp = FakeDataPlane()
    async with _client(state, pipeline, clash, dp) as c:
        r = await c.post(f"/api/subscriptions/{sub_id}/auto-select")
    assert r.status_code == 200, r.text
    assert dp.ensured == 1  # materialized first
    assert dp.required_hosts == {"h0.example", "h1.example"}
    assert r.json()["active_server"]["server_id"] == ids[1]


async def test_auto_select_materialize_failure_returns_503(tmp_path):
    state = State(tmp_path / "s.json")
    sub_id, _ = await _seed(state, 1)
    pipeline = FakePipeline()
    dp = FakeDataPlane((False, "sing-box: config error"))
    async with _client(state, pipeline, FakeClash({}), dp) as c:
        r = await c.post(f"/api/subscriptions/{sub_id}/auto-select")
        assert r.status_code == 503
        st = (await c.get("/api/state")).json()
    # Materialize failed before any ranking → nothing changed, nothing signaled.
    assert st["active_server"] is None
    assert pipeline.signals == 0


async def test_auto_select_unknown_sub_404(tmp_path):
    state = State(tmp_path / "s.json")
    async with _client(state, FakePipeline(), FakeClash({})) as c:
        r = await c.post("/api/subscriptions/ghost/auto-select")
    assert r.status_code == 404


async def test_auto_select_all_down_returns_502_and_keeps_selection(tmp_path):
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed(state, 2)
    pipeline = FakePipeline()
    clash = FakeClash({ids[0]: None, ids[1]: None})
    async with _client(state, pipeline, clash) as c:
        r = await c.post(f"/api/subscriptions/{sub_id}/auto-select")
        assert r.status_code == 502
        # No active server set, no apply nudged — but the badges were recorded.
        st = (await c.get("/api/state")).json()
    assert st["active_server"] is None
    assert pipeline.signals == 0
    assert st["pings"][ids[0]]["ms"] is None


async def test_auto_select_no_clash_returns_503(tmp_path):
    # Test mode without a clash override → get_clash returns None → 503.
    state = State(tmp_path / "s.json")
    sub_id, _ = await _seed(state, 1)
    async with _client(state, FakePipeline(), None) as c:
        r = await c.post(f"/api/subscriptions/{sub_id}/auto-select")
    assert r.status_code == 503


async def test_auto_select_empty_subscription_400(tmp_path):
    state = State(tmp_path / "s.json")
    snap = await state.add_subscription("empty", "https://sub.example/x", [])
    sub_id = snap.subscriptions[0].id
    async with _client(state, FakePipeline(), FakeClash({})) as c:
        r = await c.post(f"/api/subscriptions/{sub_id}/auto-select")
    assert r.status_code == 400


async def test_one_failing_server_does_not_abort_the_whole_ranking():
    """`clash.delay` maps its own failures to None, so an exception reaching
    the gather is unforeseen — and without `return_exceptions` the first one
    propagates while its siblings keep running unawaited, so the user gets no
    ranking at all instead of one missing a node."""

    class Clash:
        async def delay(self, tag, *, url=None, timeout_ms=5000):
            if tag.endswith("bad"):
                raise RuntimeError("controller hiccup")
            return 42

    servers = [
        Server(
            id="good",
            name="good",
            country="NL",
            protocol="vless",
            host="h",
            server="h",
            port=443,
            uuid="u",
        ),
        Server(
            id="bad",
            name="bad",
            country="DE",
            protocol="vless",
            host="h2",
            server="h2",
            port=443,
            uuid="u",
        ),
    ]
    results = await rank_by_delay(Clash(), "sub-1", servers)
    assert results == {"good": 42, "bad": None}
    assert pick_fastest(results) == "good"


# --- POST /api/server pre-switch test ------------------------------------------


async def _seed_on(state: State, n: int = 2) -> tuple[str, list[str]]:
    from kitewrt.state import ActiveServerRef

    sub_id, ids = await _seed(state, n)

    def on(d):
        d.active_server = ActiveServerRef(subscription_id=sub_id, server_id=ids[0])
        d.vpn_on = True

    await state.update(on)
    return sub_id, ids


@pytest.mark.parametrize("auto", [False, True])
async def test_changed_standby_ip_cannot_inherit_a_successful_delay_test(tmp_path, auto):
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed_on(state)
    pipeline = FakePipeline()

    async def move(ip):
        await state.update(
            lambda d: d.endpoints.update({"h1.example": ResolvedEndpoint(ip=ip, at="t")})
        )

    class MovingClash:
        async def delay(self, name, **kwargs):
            if name == f"{sub_id}/{ids[1]}":
                await move("8.8.4.4")
                return 10
            return 100

    await move("8.8.8.8")
    async with _client(state, pipeline, MovingClash(), FakeDataPlane()) as c:
        if auto:
            r = await c.post(f"/api/subscriptions/{sub_id}/auto-select")
        else:
            r = await c.post("/api/server", json={"subscription_id": sub_id, "server_id": ids[1]})
    assert r.status_code == 409
    assert state.snapshot().active_server.server_id == ids[0]
    assert ids[1] not in state.snapshot().pings
    assert pipeline.signals == 0


async def test_switch_to_a_dead_node_is_refused_and_keeps_the_current_one(tmp_path):
    """The incident: a country whose node was blocked from the ISP. The switch
    was a clean Clash select (204), so nothing objected and the LAN's tunnelled
    traffic stopped. Test first; refuse with a message the UI can act on."""
    from kitewrt.routes.server import UNREACHABLE_PREFIX

    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed_on(state)
    pipeline = FakePipeline()
    clash = FakeClash({ids[0]: 100, ids[1]: None})
    async with _client(state, pipeline, clash, FakeDataPlane()) as c:
        r = await c.post("/api/server", json={"subscription_id": sub_id, "server_id": ids[1]})
    assert r.status_code == 409
    assert r.json()["error"].startswith(UNREACHABLE_PREFIX)
    assert state.snapshot().active_server.server_id == ids[0]
    assert pipeline.signals == 0
    assert clash.calls.count(f"{sub_id}/{ids[1]}") == 2  # one retry for a cold handshake
    assert state.snapshot().pings[ids[1]].ms is None  # the badge says why


async def test_force_switches_without_testing(tmp_path):
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed_on(state)
    clash = FakeClash({ids[1]: None})
    async with _client(state, FakePipeline(), clash, FakeDataPlane()) as c:
        r = await c.post(
            "/api/server", json={"subscription_id": sub_id, "server_id": ids[1], "force": True}
        )
    assert r.status_code == 200
    assert state.snapshot().active_server.server_id == ids[1]
    assert clash.calls == []


async def test_switch_to_a_live_node_goes_ahead(tmp_path):
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed_on(state)
    pipeline = FakePipeline()
    async with _client(state, pipeline, FakeClash({ids[1]: 150}), FakeDataPlane()) as c:
        r = await c.post("/api/server", json={"subscription_id": sub_id, "server_id": ids[1]})
    assert r.status_code == 200
    assert state.snapshot().active_server.server_id == ids[1]
    assert pipeline.signals == 1


async def test_no_test_with_the_vpn_off(tmp_path):
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed(state, 2)
    clash = FakeClash({})
    async with _client(state, FakePipeline(), clash, FakeDataPlane()) as c:
        r = await c.post("/api/server", json={"subscription_id": sub_id, "server_id": ids[1]})
    assert r.status_code == 200
    assert clash.calls == []


async def test_switch_proceeds_when_the_test_cannot_run(tmp_path):
    """The safety check must not itself become the thing that blocks a switch."""
    state = State(tmp_path / "s.json")
    sub_id, ids = await _seed_on(state)
    clash = FakeClash({})
    dp = FakeDataPlane(result=(False, "sing-box down"))
    async with _client(state, FakePipeline(), clash, dp) as c:
        r = await c.post("/api/server", json={"subscription_id": sub_id, "server_id": ids[1]})
    assert r.status_code == 200
    assert clash.calls == []


async def test_large_subscription_allocates_only_worker_tasks_and_cancels_them():
    entered = asyncio.Event()
    active = 0

    class Hung:
        async def delay(self, name, *, timeout_ms):
            nonlocal active
            active += 1
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                active -= 1

    before = set(asyncio.all_tasks())
    task = asyncio.create_task(rank_by_delay(Hung(), "sub", _servers(1000), concurrency=3))
    try:
        await entered.wait()
        assert len(set(asyncio.all_tasks()) - before) <= 4
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert active == 0
