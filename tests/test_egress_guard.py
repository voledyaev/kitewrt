"""Regression cases for native firewall policy compilation and idempotent cleanup."""

from unittest.mock import AsyncMock

import pytest
from kitewrt import egress_guard


@pytest.mark.parametrize(
    ("uplinks", "bypass"),
    [(['bad" accept'], []), (["eth0"], ["0.0.0.0/0"]), ([], ["::1"])],
)
async def test_invalid_inputs_cannot_widen_policy(monkeypatch, uplinks, bypass):
    nft = AsyncMock(return_value=False)
    monkeypatch.setattr(egress_guard, "_nft", nft)
    assert not await egress_guard.ensure(uplinks, bypass)
    assert all("batch" not in call.kwargs for call in nft.await_args_list)


async def test_existing_generation_skips_large_whitelist_rebuild(monkeypatch):
    nft = AsyncMock(return_value=True)
    monkeypatch.setattr(egress_guard, "_nft", nft)
    assert await egress_guard.ensure(["wan"], ["198.51.100.5"])
    args = nft.await_args.args
    assert args[:4] == ("list", "chain", "inet", "kitewrt_guard")
    assert nft.await_count == 1
