import { useEffect, useRef, useState } from "react";
import { get, post, put, del } from "./api";
import { Sec, Drawer, Field, Loading, Pill } from "./ui";
import { StatusIcon } from "./StatusIcon";
import { Help } from "./Tip";
import { notify } from "./Toasts";
import { useNewAction } from "./NewAction";
import { useSaver } from "./Dirty";
import { useAsk } from "./Ask";

type Target = {
  id: number; name: string; kind: string; target: string;
  has_secret: boolean; enabled: boolean; events: string[];
  last_ok_at?: string | null; last_error?: string; last_error_at?: string | null;
};
type Kind = { kind: string; label: string; detail: string };
type Smtp = {
  host: string; port: number; username: string; has_password: boolean;
  from_addr: string; security: string; skip_verify: boolean; helo: string;
  updated_at?: string;
};

const BLANK: Target = {
  id: 0, name: "", kind: "email", target: "", has_secret: false,
  enabled: true, events: [],
};

const WHERE: Record<string, { label: string; field: string; ph: string; secret?: string }> = {
  email:    { label: "Email",    field: "Address",  ph: "ops@example.com" },
  telegram: { label: "Telegram", field: "Chat id",  ph: "-1001234567890", secret: "Bot token" },
  webhook:  { label: "Webhook",  field: "URL",      ph: "https://example.com/hook", secret: "Signing secret" },
};

/** One glyph per kind, so the choice is readable before the label. */
const KICON: Record<string, JSX.Element> = {
  email: <><rect x="1.8" y="3.4" width="12.4" height="9.2" rx="1.6" /><path d="m2.4 4.6 5.6 4 5.6-4" /></>,
  telegram: <><path d="M14.2 2.4 1.9 7.2l3.5 1.2 1.3 4 2-2.4 3.4 2.5z" /><path d="m5.4 8.4 6.5-4" /></>,
  webhook: <><circle cx="4.4" cy="11.4" r="2.2" /><circle cx="11.6" cy="11.4" r="2.2" /><circle cx="8" cy="4.4" r="2.2" /><path d="M6.6 6.2 5.2 9.3" /><path d="M9.4 6.2l1.4 3.1" /><path d="M6.6 11.4h2.8" /></>,
};

/** Where alerts go, and which ones.
 *
 *  This lived inside the settings screen, under everything else, which
 *  put the one thing that tells you a certificate is about to expire
 *  below the fields for changing a page title.
 */
export function Alerts() {
  const ask = useAsk();
  const [rows, setRows] = useState<Target[] | null>(null);
  const [kinds, setKinds] = useState<Kind[]>([]);
  const [edit, setEdit] = useState<Target | null>(null);
  const [secret, setSecret] = useState("");
  const [testTo, setTestTo] = useState("");
  const [busy, setBusy] = useState(false);


  const load = () => {
    get<Target[]>("/notifications").then(setRows).catch(() => setRows([]));
    get<Kind[]>("/alerts/kinds").then(setKinds).catch(() => setKinds([]));
  };
  useEffect(() => { load(); }, []);
  useNewAction("New destination", () => { setSecret(""); setEdit({ ...BLANK }); });
  if (rows === null) return <Loading rows={3} />;

  const saveTarget = async () => {
    if (!edit) return;
    setBusy(true);
    try {
      const body: any = { ...edit };
      if (secret) body.secret = secret;
      if (edit.id) await put(`/notifications/${edit.id}`, body);
      else await post("/notifications", body);
      notify("ok", "Saved.");
      setEdit(null); setSecret(""); load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };



  const w = edit ? WHERE[edit.kind] : null;

  return (<>
    <Sec t="Destinations" n={`${rows.length}`} />
      {rows.length === 0 ? (
        <p className="state" style={{ marginBottom: 20 }}>
          No destination, so no alert leaves this installation.
        </p>
      ) : (
      <div className="card" style={{ padding: 15, marginBottom: 20 }}>
        {rows.map((t) => (
            <div className="tog" key={t.id}>
              <div style={{ minWidth: 0 }}>
                <div className="tl">{t.name}
                  <Pill k="mute" nb>{WHERE[t.kind]?.label ?? t.kind}</Pill>
                  {!t.enabled && <Pill k="mute" nb>off</Pill>}
                </div>
                <div className="th" style={{ wordBreak: "break-all" }}>
                  {t.last_error
                    ? <span style={{ color: "var(--crit)" }}>{t.last_error}</span>
                    : t.events.length
                      ? `${t.events.length} alert type${t.events.length === 1 ? "" : "s"}`
                      : "every alert"}
                  {t.last_ok_at && ` · last delivered ${t.last_ok_at}`}
                </div>
              </div>
              <StatusIcon
                sign={t.last_error ? "cross" : !t.enabled ? "slash" : t.last_ok_at ? "tick" : "dash"}
                tone={t.last_error ? "crit" : !t.enabled ? "mute" : t.last_ok_at ? "ok" : "warn"}
                title={t.last_error ? `Last attempt failed: ${t.last_error}`
                  : !t.enabled ? "Switched off — nothing is sent here."
                  : t.last_ok_at ? `Delivered successfully at ${t.last_ok_at}.`
                  : "Nothing has been sent here yet, so it is unproven. Use Test."} />
              <button className="btn sm" disabled={busy} onClick={async () => {
                setBusy(true);
                try { await post(`/notifications/${t.id}/test`, {}); notify("ok", `Sent to ${t.name}.`); load(); }
                catch (e: any) { notify("err", e.message); load(); } finally { setBusy(false); }
              }}>Test</button>
              <button className="btn sm" onClick={() => { setSecret(""); setEdit(t); }}>Edit</button>
              <button className="btn sm danger" onClick={async () => {
                if (!await ask({ title: `Remove "${t.name}"?`, danger: true, confirm: "Remove",
                  body: "Alerts will stop going there." })) return;
                await del(`/notifications/${t.id}`); notify("ok", "Removed."); load();
              }}>Remove</button>
            </div>))}
    </div>)}

    {edit && w && (
      <Drawer title={edit.id ? `Edit ${edit.name}` : "New alert destination"}
        onClose={() => setEdit(null)}
        footer={<>
          <button className="btn" onClick={() => setEdit(null)}>Cancel</button>
          <button className="btn primary" onClick={saveTarget} disabled={busy}>Save</button>
        </>}>
          {/* Kind first and as a choice you can see, because it
              decides what every field below it means. A dropdown hid
              that behind one line of text. */}
          <div className="kindpick">
            {Object.entries(WHERE).map(([k, v]) => (
              <button key={k} type="button"
                className={edit.kind === k ? "on" : undefined}
                onClick={() => setEdit({ ...edit, kind: k })}>
                <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6"
                  strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{KICON[k]}</svg>
                {v.label}
              </button>))}
          </div>

          <div className="grid2">
            <Field label="Name"><input value={edit.name} placeholder="On-call Slack"
              onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></Field>
            <Field label={w.field}><input value={edit.target} placeholder={w.ph}
              onChange={(e) => setEdit({ ...edit, target: e.target.value })} /></Field>
          </div>
          {w.secret && (
            <Field label={w.secret}>
              <input type="password" value={secret} autoComplete="new-password"
                placeholder={edit.has_secret ? "stored — leave blank to keep" : ""}
                onChange={(e) => setSecret(e.target.value)} /></Field>)}

          <div className="dsh">Which alerts</div>
          <div className="pickgrid">
            {kinds.map((k) => {
              const on = edit.events.includes(k.kind);
              return (
                <button type="button" key={k.kind} title={k.detail}
                  className={`pick${on ? " on" : ""}`}
                  onClick={() => setEdit({ ...edit,
                    events: on ? edit.events.filter((x) => x !== k.kind)
                               : [...edit.events, k.kind] })}>
                  <span className="tick" aria-hidden="true">{on ? "✓" : ""}</span>
                  {k.label}
                </button>);
            })}
          </div>
          <p className="state" style={{ marginTop: 8 }}>
            {edit.events.length === 0
              ? "Nothing picked — this destination gets every alert."
              : `${edit.events.length} of ${kinds.length} selected.`}
          </p>

          <div className="tog" style={{ marginTop: 14 }}>
            <div><div className="tl">Enabled</div></div>
            <input className="sw" type="checkbox" checked={edit.enabled}
              aria-label="Enabled"
              onChange={(e) => setEdit({ ...edit, enabled: e.target.checked })} />
          </div>
      </Drawer>)}
  </>);
}

/** The mail relay every email destination uses.
 *
 *  It lives under Settings rather than beside the destinations: it is
 *  one credential for the whole installation, not a property of any
 *  one alert, and it was the only thing on the Alerts screen that
 *  was not a destination.
 */
export function MailRelay() {
  const [smtp, setSmtp] = useState<Smtp | null>(null);
  const [pw, setPw] = useState("");
  const [busy, setBusy] = useState(false);
  const [testTo, setTestTo] = useState("");
  const [dirty, setDirty] = useState(false);
  const load = () => get<Smtp>("/alerts/smtp").then(setSmtp).catch(() => setSmtp(null));
  useEffect(() => { load(); }, []);
  // Above the guard: a hook below an early return runs on some
  // renders and not others, which blanks the page.
  const smtpRef = useRef<Smtp | null>(null);
  smtpRef.current = smtp;
  const pwRef = useRef("");
  pwRef.current = pw;
  useSaver("mail-relay", dirty, async () => {
    const cur = smtpRef.current;
    if (!cur) return;
    const body: any = { ...cur };
    if (pwRef.current) body.password = pwRef.current;
    await put("/alerts/smtp", body);
    setDirty(false); setPw("");
  });
  if (!smtp) return <Loading rows={2} />;
  const saveSmtp = async () => {
    setBusy(true);
    try {
      await put("/alerts/smtp", { ...smtp, password: pw || undefined });
      setPw(""); notify("ok", "Relay saved. It applies to the next alert.");
      load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };
  return (<>
    <Sec t="Mail relay" n={smtp.updated_at ? `saved ${smtp.updated_at}` : "not set up"} />
    <div className="card" style={{ padding: 15 }}>
      <p className="hint" style={{ marginTop: 0 }}>
        Used by every email destination. Without it they fail, and the failure is
        recorded against each one.
        <Help text="The password is stored in this database beside the ACME account key and every uploaded certificate private key, and is never sent back to a browser." />
      </p>
      <div className="grid2">
        <Field label="Server"><input value={smtp.host} placeholder="smtp.example.net"
          onChange={(e) => { setDirty(true); setSmtp({ ...smtp, host: e.target.value }); }} /></Field>
        <Field label="Port"><input type="number" value={smtp.port}
          onChange={(e) => { setDirty(true); setSmtp({ ...smtp, port: Number(e.target.value) }); }} /></Field>
      </div>
      <Field label="Security"
        hint="STARTTLS upgrades a plaintext connection, usually on 587. Implicit is TLS from the first byte, usually 465.">
        <select className="sel" value={smtp.security}
          onChange={(e) => { setDirty(true); setSmtp({ ...smtp, security: e.target.value }); }}>
          <option value="starttls">STARTTLS (587)</option>
          <option value="implicit">Implicit TLS (465)</option>
          <option value="none">None — only for a relay on this machine</option>
        </select>
      </Field>
      <div className="grid2">
        <Field label="Username" hint="Leave empty for a relay that does not authenticate.">
          <input value={smtp.username} autoComplete="off"
            onChange={(e) => { setDirty(true); setSmtp({ ...smtp, username: e.target.value }); }} /></Field>
        <Field label="Password"
          hint={smtp.has_password ? "One is stored. Leave empty to keep it." : "Not set."}>
          <input type="password" value={pw} autoComplete="new-password"
            placeholder={smtp.has_password ? "unchanged" : ""}
            onChange={(e) => { setDirty(true); setPw(e.target.value); }} /></Field>
      </div>
      <Field label="From" hint="Must be an address the relay will accept, or every message is refused.">
        <input value={smtp.from_addr} placeholder="rpm@example.net"
          onChange={(e) => { setDirty(true); setSmtp({ ...smtp, from_addr: e.target.value }); }} /></Field>

      <div className="tog">
        <div><div className="tl">Accept a certificate this machine does not trust</div>
          <div className="th">{smtp.skip_verify
            ? "The relay's certificate is not checked. Anyone on the path can read these messages."
            : "The relay's certificate must be valid."}</div></div>
        <input className="sw" type="checkbox" checked={smtp.skip_verify}
          aria-label="Accept an untrusted certificate"
          onChange={(e) => { setDirty(true); setSmtp({ ...smtp, skip_verify: e.target.checked }); }} />
      </div>

      <div className="row" style={{ gap: 10, marginTop: 12, flexWrap: "wrap" }}>
        <span style={{ flex: 1 }} />
        <input className="inp" style={{ maxWidth: 230 }} value={testTo} type="email"
          placeholder="send a test to…" onChange={(e) => setTestTo(e.target.value)} />
        <button className="btn" disabled={busy || !testTo} onClick={async () => {
          setBusy(true);
          try { await post("/alerts/smtp/test", { to: testTo }); notify("ok", `Sent to ${testTo}.`); }
          catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
        }}>Send a test</button>
      </div>
    </div>

  </>);
}
