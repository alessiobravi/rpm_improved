import { useEffect, useState } from "react";
import { get } from "./api";
import { Drawer, Field } from "./ui";
import { useAsk } from "./Ask";

export type PlanChange = { node: string; host: string; kind: "added" | "changed" | "removed" };
export type PlanEdit = {
  at: string; actor: string; action: string; object: string; name: string;
};
export type Plan = {
  pending: boolean; digest: string; live_revision: number;
  live_digest: string; changes: PlanChange[]; note?: string;
  edits?: PlanEdit[];
};

export function usePlan(tick: number) {
  const [plan, setPlan] = useState<Plan | null>(null);
  useEffect(() => {
    let dead = false;
    get<Plan>("/apply/plan")
      .then((p) => { if (!dead) setPlan(p); })
      .catch(() => { if (!dead) setPlan(null); });
    return () => { dead = true; };
  }, [tick]);
  return plan;
}

const KIND_WORD: Record<string, string> = {
  added: "starts being served",
  changed: "changes",
  removed: "stops being served",
};

/** Plain words for the audit action an edit recorded.
 *
 *  The raw action is a dotted key meant for a log. "host.update" is
 *  not an answer to "what am I applying". */
const DID: Record<string, string> = {
  "host.create": "created", "host.update": "edited", "host.delete": "deleted",
  "host.enable": "started serving", "host.disable": "stopped serving",
  "cert.create": "added a certificate", "cert.renew": "renewed a certificate",
  "cert.delete": "removed a certificate",
  "profile.update": "edited a WAF profile", "profile.create": "added a WAF profile",
  "accesslist.update": "edited an access list",
  "node.create": "added a proxy", "node.update": "edited a proxy",
  "settings.update": "changed fleet settings",
  "exception.create": "added a WAF exception", "exception.delete": "removed a WAF exception",
  "cache.update": "changed caching", "redirection.update": "edited a redirection",
  "stream.update": "edited a stream",
};

const OBJ: Record<string, string> = {
  proxy_host: "site", certificate: "certificate", waf_profile: "WAF profile",
  access_list: "access list", node: "proxy", settings: "settings",
  waf_exception: "WAF exception", cache_profile: "cache profile",
  redirection_host: "redirection", stream_host: "stream",
};

const when = (iso: string) => {
  const d = new Date(iso);
  return isNaN(+d) ? "" : d.toLocaleString(undefined,
    { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
};

/** What an apply will do, shown before it does it.
 *
 *  Apply used to run on a single press with no preview, including when
 *  nothing had changed — which produced a revision, a reload on every
 *  node and a "live" banner for a change that did not exist. A reload
 *  costs a short window where protection is not yet active
 *  (ADR-011), so this asks first and says what for.
 *
 *  It says two different things, because they answer two different
 *  questions. WHAT WILL MOVE is computed by rendering the fleet and
 *  comparing fingerprints — it is the truth about the outcome, but it
 *  can only say that a site differs. WHAT WAS CHANGED is the audit
 *  trail since the live revision: who did what, in words. Neither is
 *  sufficient alone, and "three sites changed" is not an answer when
 *  two people have been editing. */
export function ApplyPreview({ plan, busy, onConfirm, onCancelPending, onClose }: {
  plan: Plan; busy: boolean;
  /** trialSeconds of 0 means apply and keep. */
  onConfirm: (message: string, trialSeconds: number) => void;
  /** Discard the pending changes instead of applying them. */
  onCancelPending: () => void;
  onClose: () => void;
}) {
  const [message, setMessage] = useState("");
  // Whether a trial is offered at all, and for how long, is a property
  // of the installation rather than of this code.
  const [cfg, setCfg] = useState<{ trial_enabled: boolean; trial_seconds: number }>(
    { trial_enabled: true, trial_seconds: 300 });
  const [snap, setSnap] = useState<{ present: boolean; taken_at?: string }>({ present: false });
  useEffect(() => {
    get<{ snapshot: typeof snap; trial: typeof cfg }>("/apply/state")
      .then((d) => { setCfg(d.trial); setSnap(d.snapshot); })
      .catch(() => {});
  }, []);

  // One row per site, listing the proxies it moves on. The old version
  // emitted a row per site-and-node pair, so one site on two proxies
  // read as two separate changes to the same name.
  const byHost = new Map<string, { kind: string; nodes: string[] }>();
  for (const c of plan.changes) {
    const at = byHost.get(c.host);
    if (at) { at.nodes.push(c.node); if (c.kind !== "changed") at.kind = c.kind; }
    else byHost.set(c.host, { kind: c.kind, nodes: [c.node] });
  }
  const sites = [...byHost.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  const nodes = new Set(plan.changes.map((c) => c.node)).size || 1;
  const trialWord = cfg.trial_seconds >= 60
    ? `${Math.round(cfg.trial_seconds / 60)} min` : `${cfg.trial_seconds}s`;
  const ask = useAsk();
  const edits = plan.edits ?? [];

  return (
    <Drawer title="Apply these changes?" fit onClose={onClose} footer={<>
      <button className="btn" onClick={onClose} disabled={busy}>Close</button>
      <span style={{ flex: 1 }} />
      {snap.present && (
        <button className="btn danger" disabled={busy} onClick={async () => {
          const ok = await ask({
            title: "Discard every change made since the last apply?",
            danger: true, confirm: "Discard them",
            body: <>The configuration goes back to what the proxies are already
              running{snap.taken_at ? `, as it was at ${snap.taken_at}` : ""}. This
              cannot be undone. Accounts, tokens, certificates&rsquo; own keys and
              the history are not touched.</>,
          });
          if (ok) onCancelPending();
        }}>Discard changes</button>)}
      {cfg.trial_enabled && (
        <button className="btn" disabled={busy}
          title="Applies it, then puts the old configuration back on its own unless you confirm it."
          onClick={() => onConfirm(message.trim() || "trial from the web interface", cfg.trial_seconds)}>
          Try it for {trialWord}
        </button>)}
      <button className="btn primary" disabled={busy}
        onClick={() => onConfirm(message.trim() || "applied from the web interface", 0)}>
        {busy ? "Applying…" : `Apply to ${nodes} ${nodes === 1 ? "proxy" : "proxies"}`}
      </button>
    </>}>

      <p className="hint" style={{ marginTop: 0 }}>
        Every proxy is staged and validated first. If any one rejects the
        configuration, nothing is activated anywhere.
      </p>

      {cfg.trial_enabled && (
        <div className="banner b-info"><span className="ic">i</span>
          <div><b>Try it for {trialWord}</b> applies this now and puts the previous
          configuration back on its own unless you confirm it. It is for the changes
          that can lock you out of this panel — TLS, an access list, a country rule —
          where doing nothing is what fixes it.</div></div>)}

      <div className="dsh">What will move</div>
      {sites.length === 0 ? (
        <p className="state">
          {plan.note || "No individual site differs, but the rendered fleet does."}
        </p>
      ) : (
        <div className="card" style={{ padding: "2px 14px", marginBottom: 16 }}>
          {sites.map(([host, v]) => (
            <div className="tog" key={host}>
              <div style={{ minWidth: 0 }}>
                <div className="tl">{host}</div>
                <div className="th">
                  {KIND_WORD[v.kind]} on {[...new Set(v.nodes)].join(", ")}
                </div>
              </div>
              <span className={`pill ${v.kind === "removed" ? "crit"
                : v.kind === "added" ? "ok" : "info"}`}>{v.kind}</span>
            </div>))}
        </div>)}

      <div className="dsh">What was changed</div>
      {edits.length === 0 ? (
        <p className="state">
          Nothing was recorded since the last apply. The fleet can still differ —
          a certificate renewing on its own, or a list refreshing, moves what
          renders without anybody editing anything.
        </p>
      ) : (
        <div className="card" style={{ padding: "2px 14px", marginBottom: 16 }}>
          {edits.map((e, i) => (
            <div className="tog" key={i}>
              <div style={{ minWidth: 0 }}>
                <div className="tl">
                  {e.name || OBJ[e.object] || e.object}
                  {e.name && <span className="sub"> · {OBJ[e.object] || e.object}</span>}
                </div>
                <div className="th">
                  {DID[e.action] || e.action.replace(/\./g, " ")} — {e.actor}
                </div>
              </div>
              <span className="sub">{when(e.at)}</span>
            </div>))}
        </div>)}

      <Field label="Note for the revision log"
        hint="Kept with the revision, and shown when someone asks what changed.">
        <input value={message} onChange={(e) => setMessage(e.target.value)}
          placeholder="what this change is for" />
      </Field>
    </Drawer>
  );
}
