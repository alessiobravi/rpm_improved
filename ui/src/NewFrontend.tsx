import { useState } from "react";
import { Drawer } from "./ui";
import { post, put } from "./api";

const STEPS = ["Name it", "Prepare the host", "Reach it", "Add it"];
/** One command. The proxy makes its own key, asks to have a
 *  certificate signed, and starts — so nothing secret is ever shown
 *  here to be copied, pasted or left in a scrollback. */
const RUN = (e: Enrol, agentURL: string, core: string) => {
  let port = "9443";
  try { port = new URL(agentURL).port || "9443"; } catch { /* keep the default */ }
  return [
    "docker run -d --name rpm-proxy --restart unless-stopped \\",
    "  -p 80:80 -p 443:443 -p 443:443/udp \\",
    `  -p ${port}:9443 \\`,
    "  -v rpm-agent:/etc/rpm/agent \\",
    `  -e RPM_ENROL_CORE=${core} \\`,
    `  -e RPM_ENROL_TOKEN=${e.token} \\`,
    "  -e RPM_AGENT_CA=/etc/rpm/agent/ca.crt \\",
    "  -e RPM_AGENT_CERT=/etc/rpm/agent/tls.crt \\",
    "  -e RPM_AGENT_KEY=/etc/rpm/agent/tls.key \\",
    `  ghcr.io/alessiobravi/rpm-proxy:${e.version}`,
  ].join("\n");
};

const TICK = <span aria-hidden="true">✓</span>;

type Enrol = {
  token: string; expires_at: string; minutes: number; version: string;
};

type TestResult = {
  ok: boolean; error?: string; hint?: string;
  nginx_version?: string; agent_version?: string; node_id?: string; current_rev?: number;
};

/** Adding a proxy frontend.
 *
 *  Three steps because the middle one is the whole point: a frontend
 *  enrolled at an address nobody can answer looks perfectly correct in
 *  the table and fails at the next apply. Testing while the field is
 *  still in front of you turns that into a typo you fix in a second.
 */
export function NewFrontend({ onCancel, onAdded }: {
  onCancel: () => void;
  onAdded: (msg: string) => void;
}) {
  const [step, setStep] = useState(0);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [test, setTest] = useState<TestResult | null>(null);
  const [enrol, setEnrol] = useState<Enrol | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState("");

  const copy = (what: string, text: string) => {
    navigator.clipboard?.writeText(text).then(
      () => { setCopied(what); setTimeout(() => setCopied(""), 1600); },
      () => undefined);
  };

  // Issued before the frontend exists, because the frontend cannot
  // answer until it has been given these.
  const prepare = async () => {
    setBusy(true); setErr(null);
    try {
      setEnrol(await post<Enrol>("/nodes/enrol-token",
        { name: name.trim(), agent_url: url.trim() }));
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  const okName = name.trim().length > 0 && name.trim().length <= 64;
  const okUrl = /^https?:\/\/[^/\s]+\/?$/.test(url.trim());
  const reached = test?.ok === true;

  const runTest = async () => {
    setBusy(true); setErr(null); setTest(null);
    try {
      setTest(await post<TestResult>("/nodes/test", { agent_url: url.trim() }));
    } catch (e: any) {
      setTest({ ok: false, error: e.message });
    } finally { setBusy(false); }
  };

  const create = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await post<{ message?: string }>("/nodes",
        { name: name.trim(), agent_url: url.trim(), enabled: true });
      onAdded(r.message || `${name.trim()} added.`);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <Drawer title="Add a proxy frontend" onClose={onCancel} footer={<>
      <button className="btn" disabled={busy}
        onClick={step === 0 ? onCancel : () => setStep(step - 1)}>
        {step === 0 ? "Cancel" : "Back"}
      </button>
      {step === 0 && (
        <button className="btn primary" disabled={!okName || !okUrl}
          onClick={() => { setStep(1); prepare(); }}>Continue</button>
      )}
      {step === 1 && (
        <button className="btn primary" disabled={busy || !enrol}
          onClick={() => { setStep(2); runTest(); }}>
          I have done this — test it
        </button>
      )}
      {step === 2 && (
        <button className="btn primary" disabled={!reached || busy}
          onClick={() => setStep(3)}>Continue</button>
      )}
      {step === 3 && (
        <button className="btn primary" disabled={busy} onClick={create}>
          Add — not serving until you apply
        </button>
      )}
    </>}>
      <div className="steps">
        {STEPS.map((s, i) => (
          <span key={s} className={`sp${i === step ? " on" : i < step ? " done" : ""}`}>
            {i < step ? TICK : <span>{i + 1}</span>}{s}
          </span>
        ))}
      </div>

      {step === 0 && (<>
        <label className="lbl">Name</label>
        <input className="inp" value={name} autoFocus placeholder="edge-2"
          onChange={(e) => setName(e.target.value)} />
        <p className="hint">What you will call it on this screen and in revision
          history. It does not have to match the hostname.</p>

        <label className="lbl" style={{ marginTop: 14 }}>Agent address</label>
        <input className="inp" value={url} placeholder="https://edge-2.example.net:9443"
          style={{ fontFamily: "var(--mono)" }}
          onChange={(e) => setUrl(e.target.value)} />
        <p className="hint">
          Where this control plane reaches the proxy&rsquo;s agent — the root of
          the agent, no path. The agent listens on 9443 by default, and the
          connection is made <b>from here to there</b>, so that port has to accept
          it. A frontend behind NAT cannot be reached this way yet.
        </p>
        {!okUrl && url.trim() !== "" && (
          <p className="hint" style={{ color: "var(--warn)" }}>
            That should look like <span className="mono">https://host:9443</span>.
          </p>
        )}
      </>)}

      {step === 1 && (<>
        <p className="note" style={{ marginTop: 0 }}>
          Run this on <b>{(() => { try { return new URL(url.trim()).hostname; }
            catch { return "the new host"; } })()}</b>. It fetches its own
          certificate and starts. Nothing secret is shown here: the proxy makes
          its own key and never sends it anywhere.
        </p>
        {busy && <p className="hint">Minting a token…</p>}
        {err && <p className="hint" style={{ color: "var(--crit)" }}>{err}</p>}

        {enrol && (<>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 10 }}>
            <button className="btn sm"
              onClick={() => copy("cmd", RUN(enrol, url.trim(), window.location.origin))}>
              {copied === "cmd" ? "Copied" : "Copy the command"}
            </button>
            <span className="hint" style={{ margin: 0 }}>
              Good for {enrol.minutes} minutes, once.
            </span>
          </div>
          <textarea className="cmdbox" readOnly spellCheck={false} rows={10}
            aria-label="Command to run on the new host"
            value={RUN(enrol, url.trim(), window.location.origin)}
            onFocus={(e) => e.currentTarget.select()} />

          <p className="hint">
            The token is spent the moment it is used and is bound to this name and
            address, so it cannot enrol a different machine. If it expires before
            you get there, go back a step and return — you will get another.
          </p>
          <p className="hint">
            Two things the machine needs: it must be able to reach this control
            plane to redeem the token, and port 9443 on it must accept a
            connection <b>from here</b> afterwards.
          </p>
        </>)}
      </>)}

      {step === 2 && (<>
        <p className="note" style={{ marginTop: 0 }}>
          Asking <span className="mono">{url.trim()}</span> who it is, before it is
          stored. Nothing is written until the last step.
        </p>
        {busy && <p className="hint">Waiting for an answer…</p>}
        {test && test.ok && (
          <div className="card" style={{ marginTop: 10 }}>
            <div className="th" style={{ color: "var(--ok)" }}>It answered.</div>
            <div style={{ marginTop: 8 }}>
              <div className="kv"><span className="k">nginx</span>
                <span className="v mono">{test.nginx_version || "—"}</span></div>
              <div className="kv"><span className="k">agent</span>
                <span className="v mono">{test.agent_version || "—"}</span></div>
              <div className="kv"><span className="k">reports itself as</span>
                <span className="v mono">{test.node_id || "—"}</span></div>
              <div className="kv"><span className="k">serving revision</span>
                <span className="v mono">{test.current_rev ?? "none yet"}</span></div>
            </div>
          </div>
        )}
        {test && !test.ok && (
          <div className="card" style={{ marginTop: 10 }}>
            <div className="th" style={{ color: "var(--crit)" }}>No answer.</div>
            <p className="hint" style={{ marginTop: 6 }}>{test.error}</p>
            {test.hint && <p className="hint">{test.hint}</p>}
          </div>
        )}
        <button className="btn" style={{ marginTop: 12 }} disabled={busy} onClick={runTest}>
          Test again
        </button>
      </>)}

      {step === 3 && (<>
        <p className="note" style={{ marginTop: 0 }}>
          <b>{name.trim()}</b> at <span className="mono">{url.trim()}</span>, running
          nginx {test?.nginx_version}.
        </p>
        <p className="hint">
          It joins the fleet enabled but with nothing on it. Sites reach it when you
          place them and press <b>Apply</b>; until then it serves nothing and changes
          nothing.
        </p>
        {err && <p className="hint" style={{ color: "var(--crit)" }}>{err}</p>}
      </>)}
    </Drawer>
  );
}

/** Changing a frontend's name or address.
 *
 *  Separate from the wizard: enrolling is a guided thing you do once,
 *  editing is a field you correct. The address is re-tested on save
 *  unless the frontend is being taken out of service, because pointing
 *  a disabled node at an address that is down may be exactly why it is
 *  disabled.
 */
export function EditFrontend({ node, onCancel, onSaved }: {
  node: { id: number; name: string; agent_url: string };
  onCancel: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(node.name);
  const [url, setUrl] = useState(node.agent_url);
  const [enabled, setEnabled] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const save = async () => {
    setBusy(true); setErr(null);
    try {
      await put(`/nodes/${node.id}`,
        { name: name.trim(), agent_url: url.trim(), enabled });
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <Drawer title={`Edit ${node.name}`} onClose={onCancel} footer={<>
      <button className="btn" onClick={onCancel} disabled={busy}>Cancel</button>
      <button className="btn primary" onClick={save}
        disabled={busy || !name.trim() || !url.trim()}>Save changes</button>
    </>}>
      <label className="lbl">Name</label>
      <input className="inp" value={name} onChange={(e) => setName(e.target.value)} />

      <label className="lbl" style={{ marginTop: 14 }}>Agent address</label>
      <input className="inp" value={url} style={{ fontFamily: "var(--mono)" }}
        onChange={(e) => setUrl(e.target.value)} />

      <div className="tog" style={{ marginTop: 14 }}>
        <div>
          <div className="th">Serving traffic</div>
          <div className="hint" style={{ margin: 0 }}>
            {enabled
              ? "On. It takes the sites placed on it."
              : "Off. It stays in the fleet but gets nothing, and its address is not tested."}
          </div>
        </div>
        <input className="sw" type="checkbox" checked={enabled}
          aria-label="Serving traffic"
          onChange={(e) => setEnabled(e.target.checked)} />
      </div>

      {enabled && (
        <p className="hint" style={{ marginTop: 10 }}>
          Saving checks the address answers before it is stored.
        </p>
      )}
      {err && <p className="hint" style={{ color: "var(--crit)" }}>{err}</p>}
    </Drawer>
  );
}
