"""GET /api/connectivity — quick reachability probe to a few well-known sites.

Probe from the router through its local HTTP proxy when On (configured routing
rules apply) or through the direct client when Off. Results belong to the
egress revision that started them. The expected HTTP status confirms each
probe. Redirects and other statuses are reported without reading the body.
"""

from __future__ import annotations

import asyncio
import time
from typing import Literal

import httpx
from fastapi import APIRouter, Request
from pydantic import BaseModel

from kitewrt.deps import FetcherDep, StateDep
from kitewrt.observation import egress_key, observation_client

router = APIRouter(prefix="/api", tags=["meta"])

# Lightweight, widely-reachable endpoints (204 / tiny body). Purely a "can the
# data path reach the internet" check — no rate-limited API endpoints.
TARGETS = [
    ("Google", "https://www.google.com/generate_204", 204),
    ("Cloudflare", "https://www.cloudflare.com/robots.txt", 200),
    ("GitHub", "https://github.com/robots.txt", 200),
]
_CACHE_TTL_S = 10.0
_TIMEOUT_S = 6.0


class ConnectivityTarget(BaseModel):
    """One reachability probe. `ms` is None when the host was unreachable
    (transport error / timeout) — the UI renders that as a failed target."""

    name: str
    ok: bool
    outcome: Literal["expected", "unexpected", "timeout", "error"]
    http_status: int | None = None
    ms: int | None


class ConnectivityResp(BaseModel):
    path: Literal["proxy", "direct", "pending"]
    targets: list[ConnectivityTarget]


async def _probe(
    fetcher: httpx.AsyncClient, name: str, url: str, expected: int
) -> ConnectivityTarget:
    async def headers_only() -> int:
        async with fetcher.stream(
            "GET", url, timeout=_TIMEOUT_S, follow_redirects=False
        ) as response:
            return response.status_code

    start = time.monotonic()
    try:
        status = await asyncio.wait_for(headers_only(), timeout=_TIMEOUT_S)
    except (httpx.TimeoutException, asyncio.TimeoutError):
        return ConnectivityTarget(name=name, ok=False, outcome="timeout", ms=None)
    except (httpx.HTTPError, OSError):
        return ConnectivityTarget(name=name, ok=False, outcome="error", ms=None)
    ok = status == expected
    return ConnectivityTarget(
        name=name,
        ok=ok,
        outcome="expected" if ok else "unexpected",
        http_status=status,
        ms=round((time.monotonic() - start) * 1000),
    )


@router.get("/connectivity")
async def connectivity(request: Request, state: StateDep, fetcher: FetcherDep) -> ConnectivityResp:
    lock = getattr(request.app.state, "kitewrt_conn_lock", None)
    if lock is None:
        lock = request.app.state.kitewrt_conn_lock = asyncio.Lock()
    async with lock:
        return await _lookup(request, state, fetcher)


async def _lookup(request: Request, state: StateDep, fetcher: FetcherDep) -> ConnectivityResp:
    snap = state.snapshot()
    key = egress_key(snap, state.egress_revision)
    if snap.applying:
        return ConnectivityResp(path="pending", targets=[])

    now = time.monotonic()
    cache = getattr(request.app.state, "kitewrt_conn_cache", None)
    if cache and cache["key"] == key and now - cache["at"] < _CACHE_TTL_S:
        return cache["data"]

    async with observation_client(fetcher, snap.vpn_on) as client:
        results = await asyncio.gather(*(_probe(client, *target) for target in TARGETS))
    latest = state.snapshot()
    if latest.applying or egress_key(latest, state.egress_revision) != key:
        return ConnectivityResp(path="pending", targets=[])
    data = ConnectivityResp(path="proxy" if snap.vpn_on else "direct", targets=list(results))
    request.app.state.kitewrt_conn_cache = {"at": now, "data": data, "key": key}
    return data
