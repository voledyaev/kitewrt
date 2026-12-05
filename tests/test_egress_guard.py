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


async def test_outage_and_health_release_are_separate_from_routing_policy(monkeypatch, tmp_path):
    nft = AsyncMock(return_value=True)
    monkeypatch.setattr(egress_guard, "_nft", nft)
    monkeypatch.setattr(egress_guard, "_CONNTRACK", tmp_path / "absent")
    assert await egress_guard.block_lan()
    batch = nft.await_args.kwargs["batch"]
    assert "inet kitewrt_guard" not in batch
    assert "hook forward priority -10; policy drop" in batch
    assert "meta mark 8227 drop" in batch
    assert 'iifname "lo" return' in batch
    assert "hook output" not in batch
    assert await egress_guard.unblock_lan()
    assert "kitewrt_guard" not in nft.await_args.kwargs["batch"]
    assert await egress_guard.release()
    batch = nft.await_args.kwargs["batch"]
    assert (
        "delete table inet kitewrt_outage" in batch and "delete table inet kitewrt_guard" in batch
    )


async def test_evict_only_offloaded_families_and_recheck(monkeypatch, tmp_path):
    ct = tmp_path / "conntrack"
    monkeypatch.setattr(egress_guard, "_CONNTRACK", ct)
    monkeypatch.setattr(egress_guard, "_nft", AsyncMock(return_value=True))
    ct.write_text("ipv4 2 tcp [ASSURED]\nipv6 10 tcp [HW_OFFLOAD]\n")
    proc = AsyncMock()
    spawn = AsyncMock(return_value=proc)
    monkeypatch.setattr(egress_guard.asyncio, "create_subprocess_exec", spawn)
    assert not await egress_guard.block_lan()
    assert spawn.await_args.args == ("conntrack", "-D", "-f", "ipv6", "--status", "OFFLOAD")
    ct.write_text("ipv4 2 tcp [ASSURED]\n")
    assert await egress_guard.block_lan()
    assert spawn.await_count == 1


def test_flint_driver_evicts_bound_bank_without_changing_acceleration(tmp_path, monkeypatch):
    board = tmp_path / "board"
    board.write_text("glinet,gl-mt6000\n")
    monkeypatch.setattr(egress_guard, "_BOARD", board)
    monkeypatch.setattr(egress_guard, "_MTK_HNAT", tmp_path)
    monkeypatch.setattr(egress_guard, "_HNAT_DEBUG", tmp_path)
    entries = tmp_path / "all_entry"
    control = tmp_path / "hnat_entry"
    entries.write_text("x|ppe=0|state=UNBIND|x\nx|ppe=1|state=BIND|x\n")
    egress_guard._evict_flint_bindings()
    assert control.read_text() == "5 -1\n"
    entries.write_text("x|ppe=9|state=BIND|x\n")
    with pytest.raises(OSError):
        egress_guard._evict_flint_bindings()
