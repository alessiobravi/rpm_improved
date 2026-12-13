import { useEffect, useState } from "react";
import { Lockup } from "./brand";
// The byline under every sign-in card. The version is fetched rather than
// compiled in, so a panel served by an older binary cannot claim to be a
// newer one.
function SSOButton() {
  const [sso, setSSO] = useState<{ enabled: boolean; label?: string } | null>(null);
  useEffect(() => {
    fetch("/api/v1/auth/oidc/status").then((r) => r.json()).then(setSSO).catch(() => {});
  }, []);
  if (!sso?.enabled) return null;
  return (<>
    <div className="or">or</div>
    {/* A plain link, not fetch. The flow is a browser redirect to another
        origin; an XHR cannot follow it and would fail in a way that looks
        like the provider being down. */}
    <a className="btn block" href="/api/v1/auth/oidc/start"
       style={{ textAlign: "center", textDecoration: "none" }}>
      Continue with {sso.label || "single sign-on"}
    </a>
  </>);
}

// An error carried back from the provider, in the query string. Shown
// rather than swallowed: "nothing happened" is the worst possible outcome
// of pressing a sign-in button.
function SSOError() {
  const [msg, setMsg] = useState("");
  useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    const e = p.get("oidc_error");
    if (!e) return;
    setMsg(e);
    p.delete("oidc_error");
    const q = p.toString();
    window.history.replaceState({}, "", window.location.pathname + (q ? "?" + q : ""));
  }, []);
  if (!msg) return null;
  return <div className="banner b-err"><span className="ic">!</span><div>{msg}</div></div>;
}

function AuthByline() {
  const [d, setD] = useState<any>(null);
  useEffect(() => {
    fetch("/api/v1/about").then((r) => r.json()).then(setD).catch(() => {});
  }, []);
  if (!d) return <div className="authfoot" />;
  if (d.brand_name) {
    return (
      <div className="authfoot">
        {d.brand_name}{d.version && <> · v{d.version}</>}
        {!d.brand_hide_author && <><br />on RPM Improved by {d.author}</>}
      </div>
    );
  }
  return (
    <div className="authfoot">
      <b>RPM</b> (Reverse Proxy Manager Improved) by {d.author}{d.version && <> · v{d.version}</>}
    </div>
  );
}

export type AuthState = {
  needs_bootstrap: boolean;
  authenticated: boolean;
  mfa_pending: boolean;
  totp_enrolled?: boolean;
  user?: { name: string; email: string; must_change_password?: boolean; totp_enrolled?: boolean };
};

async function getJSON<T>(path: string): Promise<T> {
  const r = await fetch("/api/v1" + path, { headers: { Accept: "application/json" } });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error((j as any).error || r.statusText);
  return j as T;
}

async function post<T>(path: string, body?: object): Promise<T> {
  const r = await fetch("/api/v1" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-RPM-CSRF": "1" },
    body: JSON.stringify(body ?? {}),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error((j as any).error || r.statusText);
  return j as T;
}

const b64urlToBuf = (s: string) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const bufToB64url = (b: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// Shown when an account was reset from the command line. The session that got
// you here is deliberately killed on success, so the new password is proved by
// using it rather than assumed.
export function ChangePassword({ email, onDone }: { email: string; onDone: () => void }) {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const mismatch = again.length > 0 && next !== again;

  const submit = async () => {
    setBusy(true); setErr(null);
    try {
      await post("/auth/password", { current: cur, new: next });
      setDone(true);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <div className="auth"><div className="authbox">
      <div className="authlogo"><Lockup size={38} /></div>
      <div className="authcard">
        {done ? (<>
          <h2>Password changed</h2>
          <p className="hint">Every session was ended, including this one. Sign in with the new password.</p>
          <button className="btn primary block" onClick={onDone}>Go to sign in</button>
        </>) : (<>
          <h2>Choose a new password</h2>
          <p className="hint">This account was reset from the host, so it needs a password only you know.</p>
          <form onSubmit={(e) => { e.preventDefault(); submit(); }}>
            <input type="text" name="username" value={email} readOnly hidden autoComplete="username" />
            <div className="field"><label className="lab" htmlFor="c">Current password</label>
              <input id="c" className="inp" type="password" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" required autoFocus /></div>
            <div className="field"><label className="lab" htmlFor="n1">New password</label>
              <input id="n1" className="inp" type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" minLength={12} required /></div>
            <div className="field"><label className="lab" htmlFor="n2">Repeat it</label>
              <input id="n2" className="inp" type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" required />
              {mismatch && <p className="note" style={{ marginTop: 6, color: "var(--crit)" }}>These do not match.</p>}</div>
            {err && <div className="banner b-err"><span className="ic">!</span><div>{err}</div></div>}
            <button className="btn primary block" disabled={busy || mismatch || next.length < 12}>{busy ? "Saving…" : "Set password"}</button>
          </form>
        </>)}
      </div>
    </div></div>
  );
}

export function AuthScreen({ state, onDone }: { state: AuthState; onDone: () => void }) {
  const [mode, setMode] = useState<"login" | "totp" | "bootstrap">(
    state.needs_bootstrap ? "bootstrap" : state.mfa_pending ? "totp" : "login");
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [pw, setPw] = useState("");
  const [code, setCode] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pkBusy, setPkBusy] = useState(false);
  const [pkOffered, setPkOffered] = useState(false);
  useEffect(() => {
    getJSON<{ passkey_offered?: boolean }>("/auth/state")
      .then((r) => setPkOffered(!!r.passkey_offered))
      .catch(() => setPkOffered(false));
  }, []);
  const hasPasskeys = typeof window !== "undefined"
    && !!window.PublicKeyCredential
    && window.isSecureContext
    && pkOffered;

  useEffect(() => { setErr(null); }, [mode]);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setErr(null);
    try { await fn(); } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  const login = () => run(async () => {
    const r = await post<{ mfa_required: boolean }>("/auth/login", { email, password: pw });
    setPw("");
    if (r.mfa_required) setMode("totp"); else onDone();
  });

  const verify = () => run(async () => {
    await post("/auth/totp", { code });
    onDone();
  });

  const bootstrap = () => run(async () => {
    await post("/auth/bootstrap", { name, email, password: pw });
    setPw(""); onDone();
  });

  const passkey = async () => {
    setPkBusy(true); setErr(null);
    try {
      const begin = await post<any>("/auth/passkey/login/begin");
      const pub = begin.options.publicKey;
      const cred = (await navigator.credentials.get({
        publicKey: {
          ...pub,
          challenge: b64urlToBuf(pub.challenge),
          allowCredentials: (pub.allowCredentials || []).map((c: any) => ({ ...c, id: b64urlToBuf(c.id) })),
        },
      })) as PublicKeyCredential;
      const resp = cred.response as AuthenticatorAssertionResponse;
      await post("/auth/passkey/login/finish", {
        key: begin.key,
        response: {
          id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
          response: {
            clientDataJSON: bufToB64url(resp.clientDataJSON),
            authenticatorData: bufToB64url(resp.authenticatorData),
            signature: bufToB64url(resp.signature),
            userHandle: resp.userHandle ? bufToB64url(resp.userHandle) : null,
          },
        },
      });
      onDone();
    } catch (e: any) {
      // A cancelled prompt is not an error worth shouting about.
      if (e?.name !== "NotAllowedError" && e?.name !== "AbortError") setErr(e.message || String(e));
    } finally { setPkBusy(false); }
  };

  return (
    <div className="auth">
      <div className="authbox">
        <div className="authlogo"><Lockup size={38} /></div>
        <div className="authcard">
          {mode === "bootstrap" && (
            <>
              <h2>Set up the first account</h2>
              <p className="hint">This installation has no users yet. The account you create here owns it.</p>
              <form onSubmit={(e) => { e.preventDefault(); bootstrap(); }}>
                <div className="field"><label className="lab" htmlFor="n">Name</label>
                  <input id="n" className="inp" value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" required /></div>
                <div className="field"><label className="lab" htmlFor="e">Email</label>
                  <input id="e" className="inp" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required /></div>
                <div className="field"><label className="lab" htmlFor="p">Password</label>
                  <input id="p" className="inp" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" minLength={12} required />
                  <p className="note" style={{ marginTop: 6 }}>At least 12 characters. Length is what costs an attacker; a long phrase beats a short puzzle.</p></div>
                {err && <div className="banner b-err"><span className="ic">!</span><div>{err}</div></div>}
                <button className="btn primary block" disabled={busy}>{busy ? "Creating…" : "Create account"}</button>
              </form>
            </>
          )}

          {mode === "login" && (
            <>
              <h2>Sign in</h2>
              <SSOError />
              <p className="hint">Manage proxies, protection and certificates.</p>
              <form onSubmit={(e) => { e.preventDefault(); login(); }}>
                <div className="field"><label className="lab" htmlFor="le">Email</label>
                  <input id="le" className="inp" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required autoFocus /></div>
                <div className="field"><label className="lab" htmlFor="lp">Password</label>
                  <input id="lp" className="inp" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required /></div>
                {err && <div className="banner b-err"><span className="ic">!</span><div>{err}</div></div>}
                <button className="btn primary block" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
              </form>
              {hasPasskeys && (
                <>
                  <div className="or">or</div>
                  <button className="btn block" onClick={passkey} disabled={pkBusy}>
                    {pkBusy ? "Waiting for your device…" : "Use a passkey"}
                  </button>
                </>
              )}
              <SSOButton />
            </>
          )}

          {mode === "totp" && (
            <>
              <h2>Two-step verification</h2>
              <p className="hint">Enter the six-digit code from your authenticator.</p>
              <form onSubmit={(e) => { e.preventDefault(); verify(); }}>
                <div className="field">
                  <input className="inp code" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    inputMode="numeric" autoComplete="one-time-code" placeholder="000000" maxLength={6} required autoFocus />
                </div>
                {err && <div className="banner b-err"><span className="ic">!</span><div>{err}</div></div>}
                <button className="btn primary block" disabled={busy || code.length < 6}>{busy ? "Checking…" : "Verify"}</button>
              </form>
              <div className="authfoot">
                <a href="#" onClick={(e) => { e.preventDefault(); fetch("/api/v1/auth/logout", { method: "POST", headers: { "X-RPM-CSRF": "1" } }).then(onDone); }}>
                  use a different account
                </a>
              </div>
            </>
          )}
        </div>
        <AuthByline />
      </div>
    </div>
  );
}
