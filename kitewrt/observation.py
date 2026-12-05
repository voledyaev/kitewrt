"""Route-bound observations used by dashboard probes."""

from __future__ import annotations

from contextlib import asynccontextmanager

from kitewrt.proxied import ProxiedFetcher
from kitewrt.state import Data


@asynccontextmanager
async def observation_client(fetcher, vpn_on: bool):
    if isinstance(fetcher, ProxiedFetcher):
        async with fetcher.client_for_path(vpn_on) as client:
            yield client
    else:
        yield fetcher


def egress_key(snap: Data, revision: int) -> tuple[object, ...]:
    """Invalidate observations when intent changes or an apply completes.

    An IP fetched before a selector switch must not describe the new node.
    last_apply also covers a structural reload that keeps the same selection.
    """
    ref = getattr(snap, "active_server", None)
    applied = getattr(snap, "last_apply", None)
    return (
        revision,
        snap.vpn_on,
        (ref.subscription_id, ref.server_id) if ref is not None else None,
        (applied.at, applied.ok, applied.msg) if applied is not None else None,
    )
