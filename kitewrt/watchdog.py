"""Supervises the proxy while VPN is on or the LAN capture is installed.

Runs as a background coroutine inside the daemon. Every `interval` it:

1. reads vpn_on and the capture; with VPN off and no capture, sleeps one tick
2. checks if sing-box is healthy (process up AND Clash API responding); if
   so, sleeps one tick
3. else calls services.restart() — re-launches sing-box with the current
   config on disk; the capture stays installed across it

Failure mode is important and fails closed in both phases:

* While sing-box is dead, captured traffic reaches a TPROXY rule with nothing
  listening behind it, so the kernel drops it rather than letting it out the
  WAN. No leak.
* The recovery restart keeps the capture installed throughout, so that window
  is fail-closed for the same reason. (The kill-switch FORWARD DROP in
  kitewrt.killswitch now covers only the boot window, before any capture
  exists.)

A firewall restart can remove the capture hook. The independent On-mode
forwarding guard stays in place while the watchdog rebuilds interception.
Explicit Off stops the service and releases both capture and forwarding policy.

The watchdog does NOT go through the apply pipeline: a recovery restart
doesn't need to re-write the sing-box config, since the only thing that
changed is that sing-box went down. Direct `services.restart()` is faster
and avoids interfering with an in-flight apply.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Protocol

from kitewrt.state import now_iso

logger = logging.getLogger(__name__)

# Consecutive ticks the watchdog will stand down for an in-flight apply before
# supervising anyway. At the 30 s interval that is five minutes — far longer
# than any real apply, and short enough that a stranded flag cannot silently
# retire the supervisor.
_MAX_DEFERRALS = 10


class WatchdogDeps(Protocol):
    """Minimal surface the watchdog needs.

    Protocol-typed so the prod implementation (SingBoxWatchdogDeps in
    kitewrt.dataplane) and test fakes are both accepted.
    """

    def vpn_on(self) -> bool: ...
    def applying(self) -> bool: ...
    async def is_running(self) -> bool: ...
    async def restart(self) -> tuple[bool, str]: ...

    async def resync_selector(self) -> bool | None: ...
    # The LAN capture. `ensure_capture` re-asserts it (idempotent, cheap when
    # already correct); `capture_installed` says whether it is live, which is
    # what decides if sing-box is worth supervising with the VPN off — a dead
    # listener behind a live capture black-holes every LAN TCP connection.
    async def ensure_capture(self) -> bool: ...
    # True / False / None, where None means "could not tell" (the xtables lock
    # was held past our wait). Callers that act destructively on a False must
    # check for None first.
    async def capture_installed(self) -> bool | None: ...
    # Does the process exist at all — weaker than `is_running`, which also
    # requires a healthy Clash API.
    async def process_alive(self) -> bool: ...
    def off_cleanup_pending(self) -> bool: ...
    async def remove_capture(self) -> None: ...
    async def report_capture_lost(self, since: str) -> bool: ...
    # A gap that the same tick already healed — recorded, but not as a fault.
    async def report_capture_gap(self, since: str) -> None: ...
    # Publish the observation above so the UI can distinguish "VPN on"
    # from "traffic is actually being captured".
    def record_capture_state(self, state: bool | None) -> None: ...
    async def report_capture_restored(self) -> None: ...
    # Data-plane faults outside any apply: "singbox_down" (restart failed with
    # the VPN on) and "node_unreachable" (the active node's exit probe fails).
    # report_fault returns whether the write landed; clear_fault removes only
    # its own message and is cheap when nothing is up.
    async def report_fault(self, since: str, kind: str) -> bool: ...
    async def clear_fault(self, kind: str) -> None: ...
    # True/False if the active node passes/fails a real exit-path probe;
    # None when there's nothing to probe (vpn off / no active server) or the
    # probe couldn't run. Must not raise.
    async def active_reachable(self) -> bool | None: ...


class Watchdog:
    """Background process supervisor for sing-box.

    Construct with a WatchdogDeps implementation, start with `await start()`,
    stop with `await stop()`.
    """

    def __init__(
        self,
        deps: WatchdogDeps,
        *,
        interval_s: float = 30.0,
        # 60 s, not the 300 it was. A failed restart with the VPN on means the
        # LAN is dark, and the next attempt is also how it recovers once the
        # cause goes away: measured on the live router, a node that came back
        # still left the LAN dark for minutes waiting out a 120-300 s backoff.
        # An attempt costs one process start; the sleep was costing an outage.
        backoff_max_s: float = 60.0,
    ):
        self._deps = deps
        self._interval = interval_s
        self._backoff_max = backoff_max_s
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        # Consecutive "down" detections. We defer the restart until the second
        # one so a single transient blip — the Clash API still warming up right
        # after a (re)start, a one-off timeout — doesn't trigger a needless
        # restart. Under the tun that churn bounced the capture with it and
        # dropped traffic to 0 B during the day-long debug; the TPROXY capture
        # deliberately survives a restart, so the cost now is the restart
        # itself: every LAN connection dropped and re-dialled for nothing.
        self._down_streak = 0
        # Consecutive "up but not carrying traffic" detections. A node can be
        # process-healthy yet exit nowhere (dead server, blocked IP, stale
        # resolution) — the exact state that read "healthy" and silently ate
        # traffic during the DNS-bootstrap debug. Surface it (a WARNING), not
        # restart: a restart won't revive an unreachable server, and
        # auto-switching would override the user's deliberate node choice.
        self._unreachable_streak = 0
        # Whether we've already told the UI the capture is gone. Edge-triggered
        # so a persistent failure writes state (and flash) once, not every 30 s.
        self._capture_lost = False
        # Whether we've looked for a banner left behind by a previous process.
        # `last_error` outlives the daemon; `_capture_lost` does not.
        self._banner_checked = False
        # Consecutive ticks stood down for an in-flight apply. See _MAX_DEFERRALS.
        self._deferred = 0
        # Whether each watchdog fault is on the dashboard: True / False / None
        # for "unknown". Starts unknown because `last_error` outlives the
        # daemon — a banner raised before a restart is cleared by the first
        # tick that sees the condition gone (a no-op unless the message is ours).
        self._fault_up: dict[str, bool | None] = {"singbox_down": None, "node_unreachable": None}

    async def start(self) -> None:
        if self._task is not None:
            return
        self._task = asyncio.create_task(self._loop(), name="kitewrt-watchdog")

    async def stop(self, *, timeout: float | None = None) -> None:
        """Ask the loop to finish; with `timeout`, cancel it if it doesn't.

        A tick can sit 15s in `_wait_for_listener` and longer on a restart, so
        a graceful-only stop is unbounded — and on shutdown that is fatal:
        procd SIGKILLs at `term_timeout` and then stops sing-box, leaving the
        LAN behind a capture with no listener. The caller that has a deadline
        passes one.
        """
        self._stop_event.set()
        if self._task is None:
            return
        if timeout is not None:
            done, _pending = await asyncio.wait({self._task}, timeout=timeout)
            if not done:
                logger.warning("watchdog did not stop in %ss; cancelling", timeout)
                self._task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self._task
        else:
            await self._task
        self._task = None

    async def _loop(self) -> None:
        logger.info("watchdog started (interval=%ss)", self._interval)
        failures = 0
        try:
            while not self._stop_event.is_set():
                failures = await self._tick(failures)
                sleep_s = self._sleep_for(failures)
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=sleep_s)
                    break  # stop_event set
                except asyncio.TimeoutError:
                    pass  # normal tick interval elapsed
        finally:
            logger.info("watchdog exited")

    async def _tick(self, failures: int) -> int:
        """One supervision pass. Returns the updated failure counter."""
        # Stamped before any awaiting: an apply can start AND finish inside the
        # ~15s `ensure_capture` spends waiting for the listener, and its result
        # is the one the user is looking at. Passed to report_capture_lost so
        # it declines to overwrite anything recorded after this instant.
        tick_started = now_iso()
        try:
            # Defer if the apply pipeline currently owns the world. Without
            # this we have a race: tick reads vpn_on=True, then the user
            # toggles off, apply stops sing-box, and we'd then restart it
            # after the user said "off". Apply pipeline always
            # sets applying=True synchronously before its work and clears
            # it at the end, so checking here naturally serialises.
            if self._deps.applying():
                self._deferred += 1
                if self._deferred <= _MAX_DEFERRALS:
                    logger.debug("apply in flight; skipping tick")
                    self._down_streak = 0  # an apply owns recovery; don't carry a stale down
                    return failures
                # Past the bound we stop deferring entirely until the flag
                # actually clears — we do NOT reset the counter and stand down
                # again. Alternating would be worse than useless: the deferral
                # path resets `_down_streak`, so a single deferred tick between
                # supervising ones means the two-tick debounce never completes
                # and sing-box is never restarted. (Caught by its own test.)
                #
                # Bounded at all because an unbounded defer is one flag that can
                # switch supervision off forever. Not hypothetical: a state
                # write failing on a full disk used to leave `applying=True`
                # with no apply queued to clear it, and the LAN then sat dark —
                # capture up, nothing listening — for as long as anyone watched,
                # with the dashboard green. `State.update` is all-or-nothing now
                # so that route is closed, but any future way of stranding the
                # flag would retire the watchdog just as completely.
                logger.error(
                    "apply has been in flight for %d ticks; supervising anyway", self._deferred
                )
            else:
                self._deferred = 0
            capture_up = await self._deps.capture_installed()
            self._deps.record_capture_state(capture_up)
            if not self._deps.vpn_on():
                if (
                    self._deps.off_cleanup_pending()
                    or capture_up
                    or await self._deps.process_alive()
                    or failures
                ):
                    await self._deps.remove_capture()
                self._down_streak = 0
                self._unreachable_streak = 0
                return 0
            if await self._deps.is_running():
                # Process up AND Clash API responding — but that's not the same
                # as "traffic is exiting". Probe the real exit path so a
                # dead-but-valid active node is surfaced instead of silently
                # persisting as "healthy".
                self._down_streak = 0
                await self._clear_fault("singbox_down")
                if not self._deps.vpn_on():
                    return failures
                # Re-assert the LAN capture. It is netfilter state, and unlike
                # the old policy-routing capture it does not survive everything:
                # on fw3, `/etc/init.d/firewall restart` rebuilds the whole
                # mangle table and takes our chain with it. (A plain `reload` —
                # the WAN-flap / DHCP-renew / Save&Apply path — leaves us alone,
                # and so does a restart on fw4, which rebuilds only `table inet
                # fw4`. Both measured.) The independent guard holds
                # forwarding while the watchdog rebuilds the capture.
                # Where the traffic goes, not just whether it is diverted.
                # Every other check here asks if packets reach sing-box; none
                # asked what sing-box then does with them, so a selector left on
                # `direct` with the VPN on was invisible indefinitely — measured
                # at 75 s across two ticks on a real router, with the dashboard
                # reading CAPTURED and `/api/exit-ip` showing the user's own ISP.
                # Cheap: one GET against a local API, and only when the VPN is
                # meant to be carrying traffic.
                if await self._deps.resync_selector():
                    logger.warning("sing-box was not routing through the tunnel; corrected")

                healed = await self._deps.ensure_capture()
                if not healed:
                    # Log, but do NOT count it as a failure: the backoff would
                    # stretch the tick towards its backoff cap, and a capture
                    # problem (which fails open — traffic goes direct) would
                    # then also degrade detection of sing-box actually dying
                    # (which fails closed). Keep the cadence; keep retrying.
                    logger.error("LAN capture is missing and could not be restored")
                # Two reasons to raise the banner, and it must be raised at most
                # ONCE per tick or a dropped write is counted twice:
                #
                #  * the re-assert failed — the LAN is unproxied right now;
                #  * or it succeeded, but the capture was ALREADY gone when this
                #    tick began. That second case used to record nothing at all,
                #    which is the more insidious one: `/etc/init.d/firewall
                #    restart` (any UCI firewall edit, LuCI Save&Apply, some
                #    package installs) flushes mangle, and measured on a real
                #    kernel the LAN then egressed plaintext TCP *and* cleartext
                #    DNS for 4-21 s until this tick healed it — with
                #    `last_apply.ok` true and `last_error` empty the whole time.
                #    A browsing-history disclosure has to leave a mark even when
                #    it self-heals. The heal below clears it.
                if not healed and not self._capture_lost:
                    # Latch only if the write actually landed — a dropped one
                    # (a real apply in flight) must be retried next tick, not
                    # silently swallowed for the whole episode.
                    self._capture_lost = await self._deps.report_capture_lost(tick_started)
                elif healed and capture_up is False:
                    # Healed within this tick. One write, saying what actually
                    # happened; raising the "could not be restored" banner and
                    # clearing it again in the same tick spent two fsyncs to
                    # leave a message that was false.
                    await self._deps.report_capture_gap(tick_started)
                if healed and (self._capture_lost or not self._banner_checked):
                    # Healed. Clear the banner we raised — the watchdog's own
                    # recovery is not an apply, so nothing else ever would,
                    # and a self-healed `firewall restart` would otherwise
                    # leave a permanent red "traffic is NOT being proxied"
                    # over a fully working VPN.
                    #
                    # `_banner_checked` covers the restart case: the flag is
                    # in-memory but `last_error` is persisted, so a daemon that
                    # restarts while the banner is up would come back with the
                    # flag False and never clear it. Once, on the first healthy
                    # tick; the clear is a no-op unless the message is ours.
                    self._capture_lost = False
                    self._banner_checked = True
                    await self._deps.report_capture_restored()
                await self._check_reachable()
                return 0
            # Down — but debounce: defer the restart until a second consecutive
            # down, so a Clash-API warmup blip right after a (re)start doesn't
            # churn the process for nothing.
            self._down_streak += 1
            if self._down_streak < 2:
                logger.info("sing-box looks down (streak 1); deferring restart one tick")
                return failures
            ok, msg = await self._deps.restart()
            if ok:
                logger.warning("sing-box was down; restart OK: %s", msg)
                await self._clear_fault("singbox_down")
                return 0
            if self._deps.vpn_on():
                # With the VPN on, a failed restart means the LAN is dark (by
                # design: dropping beats leaking). Say so — it used to be a log
                # line only, and the dashboard stayed green. Re-sent on every
                # failure (a no-op read while it is up), since an apply may
                # have replaced it in between.
                self._fault_up["singbox_down"] = await self._deps.report_fault(
                    tick_started, "singbox_down"
                )
            logger.error("sing-box was down; restart FAILED: %s", msg)
            return failures + 1
        except Exception:
            # Swallow exceptions from deps so a buggy dependency can't kill
            # the watchdog. Counter advances so backoff kicks in.
            logger.exception("watchdog tick errored")
            return failures + 1

    async def _check_reachable(self) -> None:
        """With sing-box process-healthy, probe whether the active node actually
        carries traffic and WARN (once) on a sustained failure.

        Detection only — deliberately no restart (won't revive an unreachable
        server) and no auto-switch (that would silently override the user's
        chosen node). Debounced one tick so a cold-handshake blip doesn't cry
        wolf. A probe error never touches the restart/backoff path.
        """
        try:
            reachable = await self._deps.active_reachable()
        except Exception:
            logger.debug("reachability probe errored", exc_info=True)
            return
        if reachable is None or reachable:
            self._unreachable_streak = 0
            if reachable:
                await self._clear_fault("node_unreachable")
            return
        self._unreachable_streak += 1
        if self._unreachable_streak >= 2:
            # Every failing tick, not once per episode: any apply in between
            # (VPN off/on, a switch, a rules change) rewrites last_error, and a
            # once-only latch then left a green dashboard over a dead tunnel.
            # report_fault is a no-op read when the banner is already up.
            self._fault_up["node_unreachable"] = await self._deps.report_fault(
                now_iso(), "node_unreachable"
            )
        if self._unreachable_streak == 2:
            logger.warning(
                "active node is UP but UNREACHABLE — sing-box is healthy yet the exit "
                "probe fails, so traffic isn't leaving. Likely a dead/blocked server or "
                "stale server-domain resolution; switch nodes or check the server."
            )

    async def _clear_fault(self, kind: str) -> None:
        if self._fault_up[kind] is False:
            return
        try:
            await self._deps.clear_fault(kind)
        except Exception:
            logger.debug("clearing %s failed", kind, exc_info=True)
            return
        self._fault_up[kind] = False

    def _sleep_for(self, failures: int) -> float:
        """Exponential backoff when restarts keep failing, capped."""
        if failures == 0:
            return self._interval
        return min(self._interval * (2**failures), self._backoff_max)
