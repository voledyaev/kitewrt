import { useEffect, useState } from "react";
import { api } from "../api";
import { useStore } from "../store";
import { useHealth } from "../useHealth";
import {
  CAPTURE_GAP_MSG,
  CAPTURE_LOST_MSG,
  MISSING_SERVER_MSG,
  NODE_UNREACHABLE_MSG,
  failureTitle,
  type ActionKind,
} from "../health";
import { fmtBytes, fmtPct, fmtRate, fmtRelative, fmtTemp } from "../format";
import type {
  AppState,
  Connectivity,
  ConnTarget,
  ExitIp,
  MetricsSample,
  PingResult,
} from "../types";
import { IconCheck, IconCross } from "./icons";
import { ActionButton, Banner, GapRecord, Panel, Stat } from "./parts";
import { StatusPath } from "./StatusPath";

// Best-effort public exit IP. Refetches when the VPN toggles (the exit changes)
// and every 30 s; failures just leave it null so the row shows a dash.
function useExitIp(pathKey: string, applying: boolean, vpnOn: boolean): ExitIp | null {
  const [reading, setReading] = useState<{ key: string; value: ExitIp } | null>(null);
  useEffect(() => {
    if (applying) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      try {
        const value = await api.getExitIp();
        if (alive) setReading(value.vpn_on === vpnOn ? { key: pathKey, value } : null);
      } catch {
        if (alive) setReading(null);
      } finally {
        if (alive) timer = setTimeout(load, 30000);
      }
    };
    void load();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [pathKey, applying, vpnOn]);
  return !applying && reading?.key === pathKey ? reading.value : null;
}

function activeServer(
  state: AppState,
  pings: Record<string, PingResult>,
): { name: string; sub: string; type: string; ms: number | null } | null {
  const a = state.active_server;
  if (!a) return null;
  for (const sub of state.subscriptions) {
    if (sub.id !== a.subscription_id) continue;
    const srv = sub.servers.find((s) => s.id === a.server_id);
    if (srv) {
      return {
        name: srv.name,
        sub: sub.label,
        type: srv.type,
        ms: pings[srv.id]?.ms ?? null,
      };
    }
  }
  // Keep the remembered node visible for diagnosis, without a stale delay.
  return { name: a.server_id, sub: state.subscriptions.find(s => s.id === a.subscription_id)?.label ?? "", type: "", ms: null };
}

/** Highest value in the window, ignoring gaps. This is what the charts were
 *  for: a single instantaneous number cannot tell "steady at 40%" from "idle,
 *  but it just spiked to 90%", and that distinction is the whole reason this
 *  dashboard exists. */
function peakOf(
  hist: MetricsSample[],
  pick: (h: MetricsSample) => number | null | undefined,
) {
  let best: number | null = null;
  for (const h of hist) {
    const v = pick(h);
    if (v != null && Number.isFinite(v) && (best == null || v > best)) best = v;
  }
  return best;
}

function StatRow() {
  const { metrics } = useStore();
  const hist = metrics.history ?? [];
  // `available > total` is not a small memory reading, it is a broken pair —
  // /proc/meminfo scraped mid-write, a target where the two lines mean
  // different things, a hostile daemon. Subtracting them anyway rendered
  // "-400000000 B used of 477 MB", a number that cannot exist. Nothing is the
  // honest answer; the card already knows how to draw a dash.
  const memUsed =
    metrics.mem_total != null &&
    metrics.mem_available != null &&
    metrics.mem_available <= metrics.mem_total
      ? metrics.mem_total - metrics.mem_available
      : null;
  const peakDown = peakOf(hist, (h) => h.wan_down_rate);
  const peakUp = peakOf(hist, (h) => h.wan_up_rate);
  const peakCpu = peakOf(hist, (h) => h.cpu_percent);
  return (
    <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4">
      {/* WAN, not the sing-box counters. Those only count traffic that reaches
          the proxy — measured on a live router during a bypassed download, 512
          MB crossed the WAN while they moved 1.5 MB. The honest number is the
          one the link actually carried. */}
      <Stat
        label="wan down"
        dir="down"
        value={fmtRate(metrics.wan_down_rate ?? undefined)}
        now={metrics.wan_down_rate ?? null}
        peak={peakDown}
        foot={`peak ${fmtRate(peakDown ?? undefined)} · 30s`}
      />
      <Stat
        label="wan up"
        dir="up"
        value={fmtRate(metrics.wan_up_rate ?? undefined)}
        now={metrics.wan_up_rate ?? null}
        peak={peakUp}
        foot={`peak ${fmtRate(peakUp ?? undefined)} · 30s`}
      />
      <Stat
        label="router cpu"
        value={fmtPct(metrics.cpu_percent)}
        now={metrics.cpu_percent ?? null}
        peak={peakCpu}
        max={100}
        foot={
          <>
            peak {fmtPct(peakCpu)}
            {metrics.temp_c != null && ` · ${fmtTemp(metrics.temp_c)}`}
          </>
        }
      />
      <Stat
        label="memory"
        value={memUsed != null ? fmtBytes(memUsed) : "—"}
        now={memUsed}
        peak={memUsed}
        max={metrics.mem_total ?? null}
        foot={
          metrics.mem_total != null ? `of ${fmtBytes(metrics.mem_total)}` : null
        }
      />
    </div>
  );
}

function RouteLine() {
  const { metrics } = useStore();
  const bound = metrics.offload_bound;
  if (bound == null && !metrics.wan_device) return null;
  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-1 px-1">
      {metrics.wan_device && (
        <span className="lbl txt-faint">
          uplink{" "}
          <span className="txt-muted">{metrics.wan_device}</span>
        </span>
      )}
      {bound != null && (
        <span
          className="lbl txt-faint"
          title="Flows the router forwards in hardware. Only traffic that never reaches the proxy can be offloaded — anything sing-box terminates is handled in software, at a real CPU cost."
        >
          hw offload{" "}
          <span className="txt-muted">
            {bound > 0 ? `${bound} flow${bound === 1 ? "" : "s"}` : "idle"}
          </span>
        </span>
      )}

    </div>
  );
}

function probeLabel(target: ConnTarget): string {
  if (target.outcome === "unexpected") return `HTTP ${target.http_status}`;
  if (target.outcome === "timeout") return "Timed out";
  if (!target.ok) return "Connection failed";
  return target.ms == null ? "OK" : `${target.ms} ms`;
}

function Reachability({ vpnOn, applying }: { vpnOn: boolean; applying: boolean }) {
  const [result, setResult] = useState<Connectivity | null | "failed">(null);
  useEffect(() => {
    if (applying) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      try {
        const result = await api.getConnectivity();
        if (alive) setResult(result);
      } catch {
        if (alive) setResult("failed");
      } finally {
        if (alive) timer = setTimeout(load, 15000);
      }
    };
    void load();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [applying]);
  const measured = !applying && result && result !== "failed" &&
    result.path === (vpnOn ? "proxy" : "direct") ? result : null;
  return (
    <Panel
      label="router reachability"
      right={<span className="lbl txt-faint">
        {measured ? (measured.path === "proxy" ? "via local proxy" : "via direct route") : null}
      </span>}
    >
      {measured ? <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
        {measured.targets.map((t) => (
          <div
            key={t.name}
            className="flex items-center gap-2 rounded-field border border-base-300 bg-base-100 px-3 py-2.5"
          >
            {t.ok ? <IconCheck size={12} className="txt-muted" /> : <IconCross size={12} />}
            <span className="text-body">{t.name}</span>
            <span className="tnum lbl ml-auto txt-faint">
              {probeLabel(t)}
            </span>
          </div>
        ))}
      </div> : <p className="text-sm txt-muted">
        {applying ? "Waiting for the route change…" :
          result === "failed" ? "Could not load probe results. Retrying…" : "Checking sites…"}
      </p>}
    </Panel>
  );
}

function Flows() {
  const { metrics } = useStore();
  const top = metrics.top ?? [];
  return (
    <Panel
      label="top flows"
      right={
        metrics.connections != null && (
          <span className="tnum lbl txt-faint">
            {metrics.connections} open
          </span>
        )
      }
    >
      {top.length === 0 ? (
        <p className="py-1 text-body txt-faint">no active flows</p>
      ) : (
        <ul className="space-y-1">
          {top.map((f) => (
            <li
              key={`${f.host}-${f.net ?? ""}`}
              className="flex items-baseline gap-2 py-[3px]"
            >
              <span className="lbl w-8 shrink-0 txt-faint">
                {f.net || ""}
              </span>
              {/* Isolated: a hostname is remote text and an RTL one reorders
                  the row's neighbours around it. */}
              <span className="min-w-0 flex-1 truncate text-body">
                <bdi>{f.host}</bdi>
              </span>
              <span
                className={`lbl shrink-0 rounded-[3px] border px-1.5 py-px ${
                  f.proxied
                    ? "border-secure/40 text-secure"
                    : "border-base-300 txt-faint"
                }`}
              >
                {f.proxied ? "tunnel" : "direct"}
              </span>
              <span className="tnum w-16 shrink-0 text-right font-mono text-meta txt-muted">
                {fmtBytes(f.down)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function Devices() {
  const { metrics } = useStore();
  const clients = metrics.clients ?? [];
  return (
    <Panel
      label="source addresses"
      right={<span className="lbl txt-faint">seen by sing-box</span>}
    >
      {clients.length === 0 ? (
        <p className="py-1 text-body txt-faint">no sources reported</p>
      ) : (
        <ul className="space-y-1">
          {clients.map((c) => (
            <li key={c.ip} className="flex items-baseline gap-2 py-[3px]">
              <span className="tnum min-w-0 flex-1 truncate font-mono text-body">
                {c.ip}
              </span>
              <span className="tnum w-12 shrink-0 text-right font-mono text-meta txt-faint">
                {c.conns}
              </span>
              <span className="tnum w-16 shrink-0 text-right font-mono text-meta txt-muted">
                {fmtBytes(c.down)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

export function Dashboard() {
  const { state, metrics, busy, clock, run } = useStore();
  const { h, ageMs, stale } = useHealth();
  const pathKey = JSON.stringify([state?.vpn_on, state?.active_server?.subscription_id,
    state?.active_server?.server_id, state?.applying, state?.last_apply?.at]);
  const exit = useExitIp(pathKey, !!state?.applying, !!state?.vpn_on);
  if (!state) return null;

  const last = state.last_apply;

  // Both watchdog capture events ride on `last_apply`, and only one of them is
  // an apply. Split them back out: the unhealed one is a standing alarm, the
  // self-healed one records an earlier missing hook, and a genuine
  // apply failure is neither.
  const lostBanner = state.last_error === CAPTURE_LOST_MSG;
  const healedGap = !!last?.ok && last.msg === CAPTURE_GAP_MSG;
  const serverFault = state.vpn_on &&
    (state.last_error === MISSING_SERVER_MSG || state.last_error === NODE_UNREACHABLE_MSG);
  const applyFailed = !!last && !last.ok && !lostBanner && !serverFault && !state.applying;

  const act = (kind: ActionKind) => {
    // Every one of these is a real apply. `toggleVpn(true)` while already on
    // re-runs the pipeline, which calls `ensure_capture()` unconditionally —
    // that is what "restore" and "re-assert" actually do, and it is why there
    // is no "re-check" button: nothing in the API triggers a read on its own.
    if (kind === "stop") return run(() => api.toggleVpn(false));
    return run(() => api.toggleVpn(true));
  };

  return (
    <div className="space-y-3.5">
      {lostBanner && (
        <Banner
          level="alarm"
          title="LAN capture missing"
          at={last ? fmtRelative(last.at, clock) : undefined}
          body="KiteWrt could not restore its firewall rules. Retry or switch the VPN off to release the LAN."
          actions={
            <>
              <ActionButton
                tone="alarm"
                disabled={busy || state.applying}
                onClick={() => act("reassert")}
              >
                Retry now
              </ActionButton>
              <ActionButton
                disabled={busy || state.applying}
                onClick={() => act("stop")}
              >
                Turn VPN off
              </ActionButton>
            </>
          }
        />
      )}
      {healedGap && <GapRecord at={fmtRelative(last!.at, clock)} />}
      {applyFailed && (
        <Banner
          level="caution"
          title={failureTitle(last!.msg)}
          at={fmtRelative(last!.at, clock)}
          body={<bdi>{last!.msg || "(no message)"}</bdi>}
        />
      )}

      <StatusPath
        h={h}
        ageMs={ageMs}
        stale={stale}
        vpnOn={state.vpn_on}
        applying={state.applying}
        server={activeServer(state, state.pings)}
        exit={exit?.available && exit.ip ? { ip: exit.ip, country: exit.country } : null}
        busy={busy}
        onToggle={(v) => run(() => api.toggleVpn(v))}
        onAction={act}
      />

      {/* Router health is shown whether or not the VPN is on: the CPU and the
          WAN link are just as real either way, and hiding them made the panel
          blank exactly when someone is debugging why they turned it off. */}
      <StatRow />
      <RouteLine />
      <Reachability key={pathKey} vpnOn={state.vpn_on} applying={state.applying} />
      {state.vpn_on && metrics.available && (
        <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
          <Flows />
          <Devices />
        </div>
      )}
    </div>
  );
}
