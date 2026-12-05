import { GLYPHS } from "./icons";
import {
  LEVEL,
  type ActionKind,
  type Health,
} from "../health";
import { ActionButton, Freshness, KeyRow, VpnSwitch } from "./parts";

export interface StatusPathProps {
  h: Health;
  ageMs: number | null;
  stale: boolean;
  /** Intent — the switch is the only thing on this page allowed to read it. */
  vpnOn: boolean;
  applying: boolean;
  /** Server selection — what the user picked, not a claim that it carries anything. */
  server: { name: string; sub: string; type: string; ms: number | null } | null;
  exit: { ip: string; country?: string } | null;
  busy: boolean;
  onToggle: (v: boolean) => void;
  onAction: (kind: ActionKind) => void;
}

export function StatusPath({
  h,
  ageMs,
  stale,
  vpnOn,
  applying,
  server,
  exit,
  busy,
  onToggle,
  onAction,
}: StatusPathProps) {
  const L = LEVEL[h.level];
  const Glyph = GLYPHS[L.glyph];

  return (
    // The whole point of this card is a claim about the user's traffic, and it
    // was announced to nobody: a screen reader got no notification when the LAN
    // started leaking, because the claim is an <h1> whose text is swapped in
    // place inside an unnamed <section>. The restart chip *was* announced,
    // which made the omission exact — the transient was spoken and the leak was
    // silent. `assertive` rather than `polite` for the loud levels only: an
    // exposed LAN interrupts, a settled one does not.
    <section
      aria-labelledby="kw-claim"
      role={h.loud ? "alert" : "status"}
      aria-live={h.loud ? "assertive" : "polite"}
      className={`overflow-hidden rounded-box border ${L.edge} ${L.fill}`}
    >
      <div
        className={`h-[3px] w-full ${h.level === "off" ? "bg-base-300" : "bg-current"} ${L.tone}`}
      />
      <div className="p-4 sm:p-5">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
              <span className={`inline-flex items-center gap-1.5 ${L.tone}`}>
                <Glyph size={15} />
                <span className="lbl font-semibold">{h.code}</span>
              </span>
              <Freshness ageMs={ageMs} stale={stale} />
            </div>
            {/* The claim gets the display size. Not the word "Connected" — the
                sentence, because the sentence is the thing that can be wrong. */}
            <h1
              id="kw-claim"
              className="mt-2 max-w-[36ch] text-read font-semibold leading-[1.25] tracking-[-0.01em] sm:text-display"
            >
              {h.claim}
            </h1>
            <p className="mt-2 max-w-[62ch] text-body leading-relaxed txt-muted">
              {h.detail}
            </p>
          </div>
          <VpnSwitch
            on={vpnOn}
            applying={applying}
            disabled={busy || (!server && !vpnOn)}
            onChange={onToggle}
          />
        </div>

        <div className="mt-5 space-y-1 border-t border-base-content/10 pt-4">
          <KeyRow k="selected server">
            {server ? (
              // `<bdi>` around every remote string. This row concatenates
              // three of them with " · " and a protocol name, and an RTL
              // server name swallowed the separator and the label after it
              // into one right-to-left run — so "name · subscription VLESS"
              // rendered in an order that says something else.
              <>
                <span className="font-medium">
                  <bdi>{server.name}</bdi>
                </span>
                <span className="txt-faint">
                  {" · "}
                  <bdi>{server.sub}</bdi>
                </span>
                <span className="lbl ml-2 txt-faint">
                  <bdi>{server.type}</bdi>
                </span>
                {server.ms != null && (
                  <span className="tnum ml-2 txt-muted" title="Last server delay test">
                    {server.ms} ms
                  </span>
                )}
              </>
            ) : (
              <span className="txt-faint">none selected</span>
            )}
          </KeyRow>
          <KeyRow k="observed IP">
            {exit ? (
              <span className="tnum">
                {exit.ip}
                {exit.country && (
                  <span className="ml-2 txt-faint">
                    {exit.country}
                  </span>
                )}
              </span>
            ) : (
              <span className="txt-faint">—</span>
            )}
          </KeyRow>
        </div>

        {h.action && !applying && (
          <div className="mt-4 flex flex-wrap gap-2">
            <ActionButton
              tone={
                h.level === "secure" || h.level === "off"
                  ? "neutral"
                  : (h.level as "alarm" | "caution" | "unknown")
              }
              disabled={busy}
              onClick={() => onAction(h.action!.kind)}
            >
              {h.action.label}
            </ActionButton>
            {h.level === "alarm" && (
              <ActionButton disabled={busy} onClick={() => onToggle(false)}>
                turn vpn off
              </ActionButton>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
