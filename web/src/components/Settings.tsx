import { useEffect, useRef, useState } from "react";
import { api, AUTO_DOH_URL, DEFAULT_DIRECT_DNS, DEFAULT_DOH_URL } from "../api";
import type { RuleSetOutbound } from "../types";
import { useStore } from "../store";
import { fmtRelative, fmtTime, maskedSource } from "../format";
import { ActionButton, Panel } from "./parts";
import { Actions, Field, Reveal, TextInput, useConfirm } from "./ui";

function DnsCard() {
  const { state, run, busy } = useStore();
  const dns = state!.dns;
  const [doh, setDoh] = useState(dns.doh_url);
  const [direct, setDirect] = useState(dns.direct_dns || "");
  const busyOrApplying = busy || state!.applying;
  const dirty =
    doh.trim() !== dns.doh_url || direct.trim() !== (dns.direct_dns || "");
  // From what is *saved*, not from what is typed. It read the drafts, so typing
  // the defaults into the two boxes greyed out the reset button while the
  // router was still configured with something else — the button reported the
  // contents of the form as though it were the state of the daemon.
  const isAuto =
    dns.doh_url === DEFAULT_DOH_URL &&
    (dns.direct_dns || "") === DEFAULT_DIRECT_DNS;

  // Adopt a change that came from somewhere else — another browser on the LAN,
  // a second tab, the daemon's own defaults after a reset — but only into boxes
  // the user has not touched. The inputs used to be seeded once at mount and
  // never again, so a change underneath left the form holding the old value,
  // `dirty` went true on its own, and Save wrote the stale value back over the
  // new one. `seen` is what the daemon last told us, so "untouched" is a
  // comparison against that rather than against the value we are adopting.
  const seen = useRef({ doh: dns.doh_url, direct: dns.direct_dns || "" });
  useEffect(() => {
    const next = { doh: dns.doh_url, direct: dns.direct_dns || "" };
    const prev = seen.current;
    if (next.doh === prev.doh && next.direct === prev.direct) return;
    seen.current = next;
    setDoh((cur) => (cur === prev.doh ? next.doh : cur));
    setDirect((cur) => (cur === prev.direct ? next.direct : cur));
  }, [dns.doh_url, dns.direct_dns]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    await run(() => api.setDns(doh.trim(), direct.trim()));
  };
  const reset = async () => {
    setDoh(DEFAULT_DOH_URL);
    setDirect(DEFAULT_DIRECT_DNS);
    await run(() => api.setDns(DEFAULT_DOH_URL, DEFAULT_DIRECT_DNS));
  };

  return (
    <Panel label="DNS">
      <p className="mb-3 max-w-[70ch] text-body leading-relaxed txt-muted">
        {isAuto ? (
          <>
            With VPN on, routing rules choose which names use the router&apos;s
            resolver. KiteWrt resolves VPN server names separately to establish
            the connection. With VPN off, devices use their usual DNS settings.
          </>
        ) : (
          <>
            <span className="text-base-content/80">Custom</span> — overriding
            the automatic choice while the router VPN is on.
          </>
        )}
      </p>
      <details className="max-w-xl" open={!isAuto}>
        <summary className="lbl cursor-pointer txt-faint hover:text-base-content">
          advanced — override
        </summary>
        <form onSubmit={save} className="mt-3.5 space-y-3.5">
          <Field
            label="encrypted dns (doh)"
            hint={`Enter an HTTPS URL with an IP address. Automatic uses ${AUTO_DOH_URL}.`}
          >
            <TextInput
              mono
              type="url"
              value={doh}
              onChange={(e) => setDoh(e.target.value)}
              placeholder="automatic"
              disabled={busyOrApplying}
            />
          </Field>
          <Field
            label="direct dns"
            hint="Resolver IP for names routed to direct DNS. Leave empty to use this router's resolver."
          >
            <TextInput
              mono
              type="text"
              inputMode="numeric"
              value={direct}
              onChange={(e) => setDirect(e.target.value)}
              placeholder="automatic"
              disabled={busyOrApplying}
            />
          </Field>
          <Actions>
            <ActionButton
              type="submit"
              tone="primary"
              busy={busy}
              disabled={busyOrApplying || !dirty}
            >
              save
            </ActionButton>
            <ActionButton
              disabled={busyOrApplying || isAuto}
              onClick={reset}
              title={isAuto ? "Already automatic" : "Clear both overrides"}
            >
              reset to automatic
            </ActionButton>
          </Actions>
        </form>
      </details>
    </Panel>
  );
}

/** What the rules document became.
 *
 *  Two of these numbers are claims about where traffic goes, and neither was
 *  saying so. `bypass_address` is the count of networks that deliberately do
 *  NOT enter the tunnel, and it was captioned with a tooltip about the hardware
 *  fast path — true, and the wrong half of the sentence for a page about
 *  whether your traffic is protected. `rules_skipped_count` is the number of
 *  rules the validator threw away, rendered as a bare amber "37 skipped" with
 *  no way to find out which; the daemon keeps a 25-entry sample in
 *  `rules_warnings` and shipped it in every state frame for nobody. */
function RuleCount({
  n,
  one,
  many,
  title,
}: {
  n: number;
  one: string;
  many: string;
  title?: string;
}) {
  return (
    <span className="lbl txt-faint" title={title}>
      <span className="tnum text-base-content/80">{n}</span>{" "}
      {n === 1 ? one : many}
    </span>
  );
}

const ruleImportModes = {
  routes: "Use actions from route rules",
  proxy: "Rule-set: VPN for matches, direct otherwise",
  direct: "Rule-set: direct for matches, VPN otherwise",
  block: "Rule-set: block matches, VPN otherwise",
} as const;

function RulesCard() {
  const { state, run, busy, clock } = useStore();
  const { confirm, element: confirmEl } = useConfirm();
  const [url, setUrl] = useState("");
  const [showWarnings, setShowWarnings] = useState(false);
  const [mode, setMode] = useState<"routes" | RuleSetOutbound>("routes");
  const [replacing, setReplacing] = useState(false);
  const busyOrApplying = busy || state!.applying;
  const hasRules = !!state!.rules_url;
  const warnings = state!.rules_warnings ?? [];
  const skipped = state!.rules_skipped_count;

  const resetToDefault = async () => {
    const ok = await confirm({
      title: "Drop this rules document?",
      body: "This removes the imported rules and bypass networks. KiteWrt will use its built-in routing rules.",
      confirmLabel: "Reset to default",
      danger: false,
    });
    if (ok) run(() => api.setRulesUrl(null));
  };

  return (
    <Panel label="routing rules">
      {hasRules && !replacing ? (
        <div className="space-y-3">
          <Reveal
            what="rules URL"
            value={state!.rules_url}
            masked={maskedSource(state!.rules_url)}
          />
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
            <span className="lbl txt-faint" title={fmtTime(state!.rules_fetched_at)}>
              fetched {fmtRelative(state!.rules_fetched_at, clock)}
            </span>
            {state!.rule_set_outbound && (
              <span className="text-meta txt-muted">{ruleImportModes[state!.rule_set_outbound]}</span>
            )}
            <RuleCount n={state!.rules_count} one="rule" many="rules" />
            {state!.rule_sets_count > 0 && (
              <RuleCount
                n={state!.rule_sets_count}
                one="rule-set"
                many="rule-sets"
              />
            )}
          </div>

          {/* Given its own line and its own sentence, because it is the one
              setting on this page that decides what is not protected. */}
          {state!.rules_bypass_count > 0 && (
            <p className="max-w-[70ch] rounded-field border border-base-300 bg-base-100/60 px-3 py-2 text-body txt-muted">
              <span className="tnum font-semibold text-base-content/80">
                {state!.rules_bypass_count}
              </span>{" "}
              network{state!.rules_bypass_count === 1 ? "" : "s"} bypass the
              tunnel. Connections to these networks use ordinary router forwarding.
            </p>
          )}

          {skipped > 0 && (
            <div className="rounded-field border border-base-300 bg-base-100/60 px-3 py-2">
              <p className="max-w-[70ch] text-body txt-muted">
                <span className="lbl mr-2 text-base-content">
                  {skipped} rule{skipped === 1 ? "" : "s"} skipped
                </span>
                They failed validation and were dropped, so this router is
                routing by the rest. Whatever they were meant to do is not
                happening.
              </p>
              {warnings.length > 0 && (
                <>
                  <button
                    type="button"
                    className="lbl mt-1.5 txt-muted hover:text-base-content"
                    aria-expanded={showWarnings}
                    onClick={() => setShowWarnings((s) => !s)}
                  >
                    {showWarnings ? "hide" : "show"}{" "}
                    {warnings.length === skipped
                      ? "what was dropped"
                      : `a sample of ${warnings.length}`}
                  </button>
                  {showWarnings && (
                    // Scrolls rather than growing: the daemon keeps up to 25 and
                    // they are one long line each, which pushed the buttons on
                    // this card off the bottom of a phone.
                    <ul className="mt-2 max-h-56 space-y-1 overflow-y-auto rounded border border-base-300 bg-base-200 p-2">
                      {warnings.map((w, i) => (
                        <li
                          key={i}
                          className="break-words font-mono text-micro txt-muted"
                        >
                          {/* Remote text, straight out of a rules document. */}
                          <bdi>{w}</bdi>
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}
            </div>
          )}

          <Actions>
            <ActionButton disabled={busyOrApplying} onClick={() => run(() => api.refreshRules())}>
              refresh rules
            </ActionButton>
            <ActionButton disabled={busyOrApplying} onClick={() => {
              setUrl(state!.rules_url);
              setMode(state!.rule_set_outbound ?? "routes");
              setReplacing(true);
            }}>
              replace source
            </ActionButton>
            <ActionButton disabled={busyOrApplying} onClick={resetToDefault}>
              reset to default
            </ActionButton>
          </Actions>
        </div>
      ) : (
        <div className="space-y-3.5">
          <p className="max-w-[70ch] text-body leading-relaxed txt-muted">
            Import sing-box route rules, or choose how to route matches from a standalone JSON or SRS rule-set.
          </p>
          <form
            className="flex max-w-xl flex-wrap items-end gap-2"
            onSubmit={async (e) => {
              e.preventDefault();
              if (!url.trim()) return;
              const { ok } = await run(() => api.setRulesUrl(url.trim(), mode === "routes" ? undefined : mode));
              if (ok) {
                setUrl("");
                setReplacing(false);
              }
            }}
          >
            <Field label="import mode" className="w-full">
              <select className="select select-bordered w-full" value={mode}
                onChange={(e) => setMode(e.target.value as keyof typeof ruleImportModes)}>
                {Object.entries(ruleImportModes).map(([key, label]) => (
                  <option key={key} value={key}>{label}</option>
                ))}
              </select>
            </Field>
            <Field label="rules url" className="min-w-[16rem] flex-1">
              <TextInput
                mono
                type="url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://…/rules.json"
              />
            </Field>
            <ActionButton
              type="submit"
              tone="primary"
              busy={busy}
              disabled={busyOrApplying || !url.trim()}
            >
              apply rules
            </ActionButton>
            {replacing && (
              <ActionButton type="button" disabled={busyOrApplying} onClick={() => setReplacing(false)}>
                cancel
              </ActionButton>
            )}
          </form>
        </div>
      )}
      {confirmEl}
    </Panel>
  );
}

/** The user's own copy of the configuration. `/etc/kitewrt` survives a
 *  firmware upgrade but not a reset or a new router, and it is the only copy of
 *  the subscriptions — so the file includes their credentials, and says so. */
function BackupCard() {
  const { state, run, busy } = useStore();
  const { confirm, element } = useConfirm();
  const fileRef = useRef<HTMLInputElement>(null);
  const busyOrApplying = busy || state!.applying;

  const onFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = ""; // the same file can be picked again after a failure
    if (!file) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(await file.text());
    } catch {
      await run(() => Promise.reject(new Error("That file is not a kitewrt backup (not JSON).")));
      return;
    }
    const ok = await confirm({
      title: "Restore this backup?",
      body: "Subscriptions, rules and DNS settings are replaced by the ones in the file. The VPN stays as it is (on or off).",
      confirmLabel: "restore",
      danger: true,
    });
    if (ok) await run(() => api.restoreBackup(parsed));
  };

  return (
    <Panel label="backup">
      <p className="mb-4 max-w-[70ch] text-body leading-relaxed txt-muted">
        Save a copy before upgrading firmware, resetting the router or moving
        to another device. Store the file securely because it includes your
        subscription credentials.
      </p>
      <Actions>
        {/* A link, not a button: the browser saves the attachment itself.
            Styled as ActionButton's neutral tone so the row reads as one. */}
        <a
          className="lbl action-label inline-flex min-h-9 items-center gap-1.5 rounded-field border border-base-content/25 px-3 text-base-content/80 transition hover:bg-base-content/10"
          href="/api/backup"
          download
        >
          download backup
        </a>
        <ActionButton
          disabled={busyOrApplying}
          onClick={() => fileRef.current?.click()}
        >
          restore from file…
        </ActionButton>
        <input
          ref={fileRef}
          type="file"
          accept="application/json,.json"
          className="hidden"
          onChange={onFile}
        />
      </Actions>
      {element}
    </Panel>
  );
}

export function Settings() {
  return (
    <div className="space-y-3.5">
      <DnsCard />
      <RulesCard />
      <BackupCard />
    </div>
  );
}
