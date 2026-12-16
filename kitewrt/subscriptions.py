"""Subscription business logic — fetch/parse + periodic auto-refresh.

Lives outside the route module so the exact same fetch → parse → replace flow
runs whether a user clicks *Refresh* or the background pump fires. The route
layer (kitewrt.routes.subscriptions) translates the domain errors raised here
into HTTP; the pump (kitewrt.api._subscription_refresh_pump) logs and skips.
"""

from __future__ import annotations

import logging

import httpx

from kitewrt.deps import PipelineLike
from kitewrt.fetch import FetchError, FetchTransportError, fetch_url
from kitewrt.proxied import ProxiedFetcher
from kitewrt.state import State
from kitewrt.vless import (
    NODE_SCHEMES,
    Server,
    VlessParseError,
    parse_subscription,
    unwrap_subscription_uri,
)

logger = logging.getLogger(__name__)


async def fetch_and_parse(
    fetcher: httpx.AsyncClient, source: str, *, refresh_vpn_on: bool | None = None
) -> list[Server]:
    """Resolve a subscription source to a server list.

    An inline node URI (`vless://…`) IS the node, so it's parsed in place;
    HTTP(S) sources are fetched first. A Shadowrocket `sub://` wrapper is
    unwrapped to the URL it encodes. Raises `FetchError` (network) or
    `VlessParseError` (unparseable body) — the caller decides whether that's an
    HTTP 4xx/5xx or a logged skip.
    """
    source, _ = unwrap_subscription_uri(source)
    if source.startswith(NODE_SCHEMES):
        raw: bytes = source.encode()
    elif refresh_vpn_on is not None and isinstance(fetcher, ProxiedFetcher):
        # Bind validation and I/O to one path. A direct recovery request must
        # run the local DNS checks even when the proxy is still listening.
        if refresh_vpn_on:
            try:
                async with fetcher.client_for_path(True) as client:
                    raw = await fetch_url(client, source, via_proxy=True)
            except FetchTransportError:
                if not source.lower().startswith("https://"):
                    raise
            else:
                return parse_subscription(raw)
        async with fetcher.client_for_path(False) as client:
            raw = await fetch_url(client, source)
    else:
        raw = await fetch_url(fetcher, source)
    return parse_subscription(raw)


async def refresh_all(state: State, fetcher: httpx.AsyncClient, pipeline: PipelineLike) -> int:
    """Best-effort refresh of every fetchable subscription. Returns how many
    were refreshed. Never raises — a failed source is logged and its old server
    list kept (better a stale list than an empty one).

    Mirrors the route's apply policy: a refresh only nudges the data plane when
    it changed the *active* server's subscription, so refreshing a background
    subscription never disrupts the running VPN (its new servers become live on
    the next selection, which reloads anyway).
    """
    snap = state.snapshot()
    refreshed = 0
    for sub in snap.subscriptions:
        if sub.source.startswith(NODE_SCHEMES):
            continue  # inline node — nothing to re-fetch
        try:
            servers = await fetch_and_parse(
                fetcher, sub.source, refresh_vpn_on=state.snapshot().vpn_on
            )
        except (FetchError, VlessParseError) as exc:
            logger.warning("auto-refresh %r failed: %s", sub.label, exc)
            continue
        if not servers:
            logger.warning("auto-refresh %r: no usable servers; keeping old list", sub.label)
            continue
        try:
            _, selected = await state.replace_subscription_servers(
                sub.id, servers, expected=sub, background=True
            )
        except (KeyError, ValueError):
            # A user removed the list or another refresh already replaced it.
            continue
        if selected:
            pipeline.signal()
        refreshed += 1
    if refreshed:
        logger.info("auto-refreshed %d/%d subscription(s)", refreshed, len(snap.subscriptions))
    return refreshed
