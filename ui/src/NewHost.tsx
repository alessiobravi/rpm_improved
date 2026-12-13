import { useEffect, useState } from "react";
import { Drawer, Pill } from "./ui";
import { post, type HostDetail, type Profile } from "./api";
import { StatusIcon } from "./StatusIcon";

type Pre = {
  backend?: { ok: boolean; status: number; ms: number; detail: string };
  dns?: { state: string; detail: string; resolved: string[] };
};

const TICK = (
  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="2.2"
    strokeLinecap="round" strokeLinejoin="round"><path d="M3.5 8.2 6.3 11l6.2-6.4" /></svg>
);

const STEPS = ["Name", "Backends", "Protection", "TLS"] as const;

/** Guided setup for a NEW host.
 *
 *  The editor is six tabs of empty fields, and a site created through it
 *  arrives unprotected whenever nobody opens the Security tab. This asks
 *  four questions in order and does not let the protection one be
 *  skipped. Editing keeps the tabs: someone changing one setting should
 *  not have to walk a wizard to reach it.
 */
export function NewHost({ profiles, busy, onCancel, onCreate }: {
  profiles: Profile[]; busy: boolean;
  onCancel: () => void;
  onCreate: (h: Partial<HostDetail> & { domains: string[] }) => void;
}) {
  const [step, setStep] = useState(0);
  const [domainText, setDomainText] = useState("");
  const [backends, setBackends] = useState([{ host: "", port: 80, weight: 1, backup: false, down: false }]);
  const [scheme, setScheme] = useState("http");
  const [profileID, setProfileID] = useState<number | null>(
    profiles.find((p) => p.is_default)?.id ?? profiles[0]?.id ?? null);
  const [mode, setMode] = useState<"prevent" | "detect" | "off">("prevent");
  const [port, setPort] = useState(80);
  const [sslForced, setSSL] = useState(false);

  // Checked before the site exists, not after.
  //
  // The two things that bite are a backend that was never reachable and
  // a name that does not point here. Both are knowable in advance, and
  // finding out afterwards means a site that looks configured and
  // serves nothing.
  const [pre, setPre] = useState<Pre | null>(null);
  const [checking, setChecking] = useState(false);

  const domains = domainText.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
  const okName = domains.length > 0;
  const okBack = backends.some((b) => b.host.trim() !== "");
  const done = [okName, okBack, true, true];
  const canNext = done[step];

  const probe = async () => {
    const b = backends.find((x) => x.host.trim() !== "");
    if (!b && !domains.length) return;
    setChecking(true); setPre(null);
    try {
      setPre(await post<Pre>("/preflight", {
        scheme, host: b?.host ?? "", port: b?.port ?? 0, domain: domains[0] ?? "",
      }));
    } catch { setPre(null); } finally { setChecking(false); }
  };

  // Run it when the backend step is left, which is the last moment the
  // answer can still change what someone types.
  useEffect(() => { if (step === 2) probe(); }, [step]);

  const setB = (i: number, patch: Partial<typeof backends[0]>) =>
    setBackends(backends.map((b, j) => (j === i ? { ...b, ...patch } : b)));

  const create = () => onCreate({
    domains, scheme, listen_port: port, enabled: true,
    backends: backends.filter((b) => b.host.trim() !== ""),
    waf_profile_id: mode === "off" ? null : profileID,
    waf_mode: mode === "off" ? "inactive" : mode,
    ssl_forced: sslForced,
  } as any);

  return (
    <Drawer title="New proxy host" onClose={onCancel} footer={<>
      <button className="btn" onClick={step === 0 ? onCancel : () => setStep(step - 1)} disabled={busy}>
        {step === 0 ? "Cancel" : "Back"}
      </button>
      {step < STEPS.length - 1 ? (
        <button className="btn primary" disabled={!canNext || busy} onClick={() => setStep(step + 1)}>
          Continue
        </button>
      ) : (
        <button className="btn primary" disabled={busy || !okName || !okBack} onClick={create}>
          Create — not live until you apply
        </button>
      )}
    </>}>
      <div className="steps">
        {STEPS.map((s, i) => (
          <span key={s} className={`sp${i === step ? " on" : i < step && done[i] ? " done" : ""}`}>
            {i < step && done[i] ? TICK : <span>{i + 1}</span>}{s}
          </span>
        ))}
      </div>

      <div className="stepbody">
        {step === 2 && (checking || pre) && (
          <div className="card" style={{ padding: 13, marginBottom: 15 }}>
            <div className="dsh" style={{ marginTop: 0 }}>Checked before it exists</div>
            {checking && <p className="hint" style={{ margin: 0 }}>Probing the backend and the name…</p>}
            {pre?.backend && (
              <div className="tog">
                <div><div className="tl">Backend</div>
                  <div className="th">{pre.backend.ok
                    ? `Answered ${pre.backend.status} in ${pre.backend.ms}ms.`
                    : pre.backend.detail || "Did not answer."}</div></div>
                <StatusIcon sign={pre.backend.ok ? "tick" : "cross"}
                  tone={pre.backend.ok ? "ok" : "crit"}
                  title={pre.backend.ok
                    ? "Reachable now. The site will serve as soon as you apply."
                    : "Not reachable. You can still create the site, but it will serve 502 until this answers."} />
              </div>)}
            {pre?.dns && (
              <div className="tog">
                <div><div className="tl">Name</div>
                  <div className="th">{pre.dns.detail
                    || (pre.dns.resolved?.length ? pre.dns.resolved.join(", ") : "No answer.")}</div></div>
                <StatusIcon sign={pre.dns.state === "ours" ? "tick"
                  : pre.dns.state === "missing" ? "cross" : "warn"}
                  tone={pre.dns.state === "ours" ? "ok"
                    : pre.dns.state === "missing" ? "crit" : "warn"}
                  title={pre.dns.state === "ours"
                    ? "Points at these proxies. Visitors will arrive here."
                    : "Does not point at these proxies yet. The site will work once the record is changed — a certificate request will fail until then."} />
              </div>)}
          </div>)}
        {step === 0 && (<>
          <h4>What name will visitors use?</h4>
          <p className="lead">One per line or separated by commas. These are the names this
            proxy will answer for.</p>
          <label className="fld"><span>Domains</span>
            <input value={domainText} autoFocus placeholder="shop.example.com, www.shop.example.com"
              onChange={(e) => setDomainText(e.target.value)} /></label>
          <label className="fld"><span>Listening on port</span>
            <input type="number" value={port} onChange={(e) => setPort(+e.target.value)} /></label>
        </>)}

        {step === 1 && (<>
          <h4>Where should the traffic go?</h4>
          <p className="lead">Add more than one and they become a pool, with failover between
            them. You can change the weighting later.</p>
          {backends.map((b, i) => (
            <div className="row" key={i} style={{ marginBottom: 7 }}>
              <input className="inp grow" value={b.host} autoFocus={i === 0}
                placeholder="10.0.0.11 or a container name"
                onChange={(e) => setB(i, { host: e.target.value })} />
              <input className="inp" style={{ width: 92 }} type="number" value={b.port}
                onChange={(e) => setB(i, { port: +e.target.value })} />
              {backends.length > 1 && (
                <button className="x" type="button"
                  onClick={() => setBackends(backends.filter((_, j) => j !== i))}>✕</button>)}
            </div>
          ))}
          <div className="row">
            <button className="btn sm" type="button"
              onClick={() => setBackends([...backends, { host: "", port: 80, weight: 1, backup: false, down: false }])}>
              Add another backend</button>
            <select value={scheme} onChange={(e) => setScheme(e.target.value)}>
              <option value="http">reach them over http</option>
              <option value="https">reach them over https</option>
            </select>
          </div>
        </>)}

        {step === 2 && (<>
          <h4>How should this site be protected?</h4>
          <p className="lead">This is the step that gets skipped when it is a tab. You can
            change it later; it takes effect at the next apply.</p>
          <div className={`opt${mode === "prevent" ? " on" : ""}`} onClick={() => setMode("prevent")}>
            <div className="ol"><Pill k="ok">Blocking attacks</Pill></div>
            <div className="od">Refuse anything the rules match. Recommended for anything
              reachable from the internet.</div>
          </div>
          <div className={`opt${mode === "detect" ? " on" : ""}`} onClick={() => setMode("detect")}>
            <div className="ol"><Pill k="warn">Watching only</Pill></div>
            <div className="od">Record attacks and let them through, while you see what a real
              day looks like and tune the exceptions.</div>
          </div>
          <div className={`opt${mode === "off" ? " on" : ""}`} onClick={() => setMode("off")}>
            <div className="ol"><Pill k="crit">Not protected</Pill></div>
            <div className="od">No inspection at all. The host list will show this site in red
              for as long as it stays this way.</div>
          </div>
          {mode !== "off" && profiles.length > 1 && (
            <label className="fld" style={{ marginTop: 11 }}><span>Using profile</span>
              <select value={profileID ?? ""} onChange={(e) => setProfileID(+e.target.value)}>
                {profiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select></label>
          )}
        </>)}

        {step === 3 && (<>
          <h4>TLS</h4>
          <p className="lead">A certificate is requested separately, once the name resolves to
            this proxy — so this is the one thing that cannot be finished here.</p>
          <label className="tog">
            <div><div className="tl">Redirect http to https</div>
              <div className="th">Turn this on after a certificate is attached. With none, it
                would make the site unreachable.</div></div>
            <input className="sw" type="checkbox" checked={sslForced}
              onChange={(e) => setSSL(e.target.checked)} />
          </label>
          <fieldset className="fs" style={{ marginTop: 13 }}>
            <legend>about to be created</legend>
            <div className="kv"><span className="k">Names</span>
              <span className="v">{domains.join(", ") || "—"}</span></div>
            <div className="kv"><span className="k">Backends</span>
              <span className="v">{backends.filter((b) => b.host).map((b) => `${b.host}:${b.port}`).join(", ") || "—"}</span></div>
            <div className="kv"><span className="k">Protection</span>
              <span className="v">{mode === "prevent" ? "Blocking attacks"
                : mode === "detect" ? "Watching only" : "Not protected"}</span></div>
          </fieldset>
        </>)}
      </div>
    </Drawer>
  );
}
