import { useEffect, useState } from "react";
import { get, post, put, del } from "./api";
import { Sec, Pill, Loading, Field } from "./ui";
import { Help } from "./Tip";
import { notify, useErrorToast } from "./Toasts";
import { tipsOn, setTips as setTipsPref } from "./Settings";
import { SaveBar } from "./Dirty";

type P = {
  name: string; email: string; phone: string; roles: string[];
  totp_enrolled: boolean; passkeys: number;
  last_login_at?: string | null; last_login_ip?: string;
};
type Key = { id: number; name: string; created_at: string; last_used_at?: string | null };

const b64url = (b: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const toBuf = (s: string) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

/** A person's own account.
 *
 *  There was nowhere to change your own name, add a phone number for an
 *  incident, turn on a second factor or register a passkey — an
 *  administrator could edit other people and nobody could edit
 *  themselves.
 */
export function AccountScreen({ onChanged }: { onChanged: () => void }) {
  const [p, setP] = useState<P | null>(null);
  const [keys, setKeys] = useState<Key[]>([]);
  const [err, setErr] = useState("");
  useErrorToast(err, () => setErr(""));
  const [pw, setPw] = useState({ current: "", next: "", again: "" });
  const [totp, setTotp] = useState<{ uri: string; secret: string } | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [tips, setTips] = useState(tipsOn());
  // The account is the authority; the browser copy is a cache so the
  // interface does not flicker between loads.
  useEffect(() => {
    get<any>("/auth/profile").then((d) => {
      if (typeof d?.show_tips === "boolean") { setTips(d.show_tips); setTipsPref(d.show_tips); }
    }).catch(() => {});
  }, []);

  const load = () => {
    get<P>("/auth/profile").then(setP).catch((e) => setErr(e.message));
    get<Key[]>("/auth/passkeys").then(setKeys).catch(() => setKeys([]));
  };
  useEffect(load, []);
  // The identity fields, so leaving the page with an edited name or
  // address asks rather than dropping it.
  const save = async () => {
    if (!p) return;
    setBusy(true); setErr("");
    try {
      await put("/auth/profile", { name: p.name, email: p.email, phone: p.phone });
      notify("ok", "Saved."); onChanged();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  // Registered by the bar at the foot of the page, so one button
  // saves everything here and the baseline resets with it.

  if (!p) return <Loading />;

  const secure = typeof window !== "undefined" && window.isSecureContext;
  const canPasskey = secure && !!window.PublicKeyCredential;



  const changePw = async () => {
    if (pw.next !== pw.again) { setErr("The two new passwords do not match."); return; }
    setBusy(true); setErr("");
    try {
      // The field is "new". It read "next" -- the name this component
      // uses for its own state -- and the server dropped the unknown key
      // without a word, so every attempt reached SetPassword with an
      // empty string and came back "password must be at least 12
      // characters" however long the password typed had been. The
      // sign-in screen's copy of this form had it right all along.
      await post("/auth/password", { current: pw.current, new: pw.next });
      setPw({ current: "", next: "", again: "" });
      // Nor does it leave other sessions alone: changing a password ends
      // every session, this one included, which is rather the point.
      notify("ok", "Password changed. Every session was ended, including this one.");
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  const addKey = async () => {
    setBusy(true); setErr("");
    try {
      const begin = await post<any>("/auth/passkeys/register/begin", {});
      const o = begin.publicKey ?? begin;
      const cred = await navigator.credentials.create({
        publicKey: {
          ...o,
          challenge: toBuf(o.challenge),
          user: { ...o.user, id: toBuf(o.user.id) },
          excludeCredentials: (o.excludeCredentials ?? []).map((c: any) => ({ ...c, id: toBuf(c.id) })),
        },
      }) as PublicKeyCredential;
      const r = cred.response as AuthenticatorAttestationResponse;
      await post("/auth/passkeys/register/finish", {
        id: cred.id, rawId: b64url(cred.rawId), type: cred.type,
        response: {
          clientDataJSON: b64url(r.clientDataJSON),
          attestationObject: b64url(r.attestationObject),
        },
      });
      notify("ok", "Passkey registered."); load();
    } catch (e: any) { setErr(e.message || "The browser refused to create a passkey."); }
    finally { setBusy(false); }
  };

  return (<>
    

    <Sec t="You" />
    <div className="card" style={{ padding: 15, marginBottom: 20 }}>
      <div className="grid2">
        <Field label="Name"><input value={p.name} onChange={(e) => setP({ ...p, name: e.target.value })} /></Field>
        <Field label="Email"><input value={p.email} type="email"
          onChange={(e) => setP({ ...p, email: e.target.value })} /></Field>
      </div>
      <Field label="Phone" hint="Reached during an incident. Never used for sign-in.">
        <input value={p.phone} onChange={(e) => setP({ ...p, phone: e.target.value })}
          placeholder="+39 ..." />
      </Field>
      <div className="row" style={{ marginTop: 11, gap: 12 }}>
        <span className="sub">Roles: {p.roles.join(", ") || "none"} — only an owner can change these.</span>
      </div>
      {p.last_login_at && (
        <p className="hint" style={{ marginBottom: 0 }}>
          Last signed in {p.last_login_at}{p.last_login_ip ? ` from ${p.last_login_ip}` : ""}.
        </p>)}
    </div>

    <Sec t="Preferences" />
    <div className="card" style={{ padding: 15, marginBottom: 20 }}>
      <div className="tog">
        <div>
          <div className="tl">Show tips and suggestions
            <Help text="The short explanations above each screen and the hints under settings. Turning them off leaves the controls and the data exactly as they are." /></div>
          <div className="th">{tips
            ? "Explanations appear above each screen and under settings."
            : "Hidden. Only the controls and the data are shown."}</div>
        </div>
        <input className="sw" type="checkbox" checked={tips}
          aria-label="Show tips and suggestions"
          onChange={(e) => {
            const on = e.target.checked;
            // Written to the account so it follows the person to another
            // machine, and to this browser so the change shows at once
            // rather than after the next load.
            setTipsPref(on); setTips(on);
            put("/auth/profile", { show_tips: on }).catch(() => {});
          }} />
      </div>
      <p className="hint" style={{ marginBottom: 0 }}>
        Kept on your account, so it follows you to another machine.
      </p>
    </div>

    <Sec t="Password" />
    <div className="card" style={{ padding: 15, marginBottom: 20 }}>
      <div className="grid2">
        <Field label="Current password"><input type="password" value={pw.current}
          onChange={(e) => setPw({ ...pw, current: e.target.value })} /></Field>
        <div />
        <Field label="New password"><input type="password" value={pw.next}
          onChange={(e) => setPw({ ...pw, next: e.target.value })} /></Field>
        <Field label="New password again"><input type="password" value={pw.again}
          onChange={(e) => setPw({ ...pw, again: e.target.value })} /></Field>
      </div>
      <button className="btn" onClick={changePw} style={{ marginTop: 11 }}
        disabled={busy || !pw.current || !pw.next}>Change password</button>
    </div>

    <Sec t="Second factor" />
    <div className="card" style={{ padding: 15, marginBottom: 20 }}>
      <div className="tog">
        <div>
          <div className="tl">Authenticator app
            <Help text="A six-digit code from an app on your phone, asked for after your password. It works offline and does not depend on the browser." /></div>
          <div className="th">{p.totp_enrolled
            ? "Enrolled. A code is asked for at every sign-in."
            : "Not enrolled. Your password is the only thing in the way."}</div>
        </div>
        {p.totp_enrolled
          ? <Pill k="ok">On</Pill>
          : <button className="btn sm" disabled={busy} onClick={async () => {
              setErr("");
              try { setTotp(await post<any>("/auth/totp/enrol", {})); }
              catch (e: any) { setErr(e.message); }
            }}>Set up</button>}
      </div>
      {totp && !p.totp_enrolled && (
        <div style={{ marginTop: 13 }}>
          <p className="hint" style={{ marginTop: 0 }}>
            Add this secret to your authenticator, then type the code it shows to confirm
            the clock agrees. Nothing is enrolled until that works.
          </p>
          <div className="mono" style={{ wordBreak: "break-all", marginBottom: 9 }}>{totp.secret}</div>
          <div className="row">
            <input className="inp" style={{ width: 130 }} value={code} placeholder="000000"
              onChange={(e) => setCode(e.target.value)} />
            <button className="btn primary" disabled={busy || code.length < 6} onClick={async () => {
              setBusy(true); setErr("");
              try {
                await post("/auth/totp/confirm", { code });
                setTotp(null); setCode(""); notify("ok", "Authenticator enrolled."); load();
              } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
            }}>Confirm</button>
          </div>
        </div>
      )}
    </div>

    <Sec t="Passkeys" />
    <div className="card" style={{ padding: 15 }}>
      {!secure && (
        <div className="banner b-info"><span className="ic">i</span>
          <div>Passkeys need a secure context. This panel is being served over plain
            http, so the browser will not create or use one. Put the admin interface
            behind TLS and this becomes available.</div></div>
      )}
      {keys.length === 0
        ? <p className="hint" style={{ marginTop: 0 }}>
            None registered. A passkey signs you in with the device you already unlock —
            no password and no code to type.</p>
        : keys.map((k) => (
            <div className="tog" key={k.id}>
              <div><div className="tl">{k.name || "Passkey"}</div>
                <div className="th">added {k.created_at}
                  {k.last_used_at ? ` · last used ${k.last_used_at}` : " · never used"}</div></div>
              <button className="btn sm danger" disabled={busy}
                onClick={async () => { await del(`/auth/passkeys/${k.id}`); load(); }}>Remove</button>
            </div>))}
      <button className="btn primary" style={{ marginTop: 12 }}
        disabled={busy || !canPasskey} onClick={addKey}>
        {canPasskey ? "Register a passkey" : "Not available over plain http"}
      </button>
    </div>
      <SaveBar formKey="profile" ownSave={save} busy={busy}
        values={p && { name: p.name, email: p.email, phone: p.phone }} />

  </>);
}
