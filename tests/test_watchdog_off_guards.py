"""A stale off-state observation must yield to an On request during teardown."""

from unittest.mock import AsyncMock

from kitewrt.dataplane import SingBoxWatchdogDeps
from kitewrt.state import State
from kitewrt.watchdog import Watchdog

from tests.test_dataplane_singbox import FakeClash, FakeService


async def test_new_on_intent_keeps_the_capture_during_off_watchdog_tick(tmp_path):
    state = State(tmp_path / "state.json")
    service = FakeService(running=True)
    service.capture_enabled = True
    service.capture_installed = True
    deps = SingBoxWatchdogDeps(state, service, FakeClash())

    async def stop(*, may_release):
        await state.update(lambda data: setattr(data, "vpn_on", True))
        return await FakeService.stop(service, may_release=may_release)

    service.stop = stop
    deps.capture_installed = AsyncMock(return_value=True)
    assert await Watchdog(deps)._tick(0) == 0
    assert service.capture_installed
    assert service.running
    assert not service.stops
