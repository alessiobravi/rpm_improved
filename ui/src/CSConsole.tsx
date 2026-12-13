import { useEffect, useState } from "react";
import { get, put, post, del } from "./api";
import { Field, Pill } from "./ui";
import { useDirtyForm } from "./Dirty";
import { notify } from "./Toasts";

/** CrowdSec console enrollment and the collections to install.
 *
 *  Both were variables in the compose file, which meant changing
 *  either was an edit and a restart — and the enrollment key, which is
 *  a credential, sat in plaintext in .env. It is stored encrypted
 *  here like the MaxMind licence key beside it.
 *
 *  cscli only runs inside the CrowdSec container and there is no API
 *  for enrolling or installing, so what this saves is a request: the
 *  core writes it to a shared volume and the container's watcher
 *  applies it, then writes back what actually happened. That is why
 *  this reports a result rather than claiming success on save.
 */
type State = {
  has_key: boolean;
  enroll_name: string;
  collections: string[];
  enrolled_at?: string;
  applied_at?: string;
  last_error?: string;
  enrolled: boolean;
  quick_url?: string;
  quick_until?: string;
  controllable: boolean;
  available?: { name: string; description: string; installed: boolean }[];
};

export function CSConsole() {
  const [d, setD] = useState<State | null>(null);
  const [name, setName] = useState("");
  const [key, setKey] = useState("");
  const [cols, setCols] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [waiting, setWaiting] = useState(false);
  const [stuck, setStuck] = useState(false);
  const [filter, setFilter] = useState("");
  const [refreshing, setRefreshing] = useState(false);

  const load = () =>
    get<State>("/crowdsec/console").then((s) => {
      setD(s);
      setName(s.enroll_name || "rpm-improved");
      setCols(s.collections || []);
    }).catch(() => setD(null));
  useEffect(() => { void load(); }, []);


  const save = async () => {
    setBusy(true);
    try {
      await put("/crowdsec/console", {
        enroll_key: key, enroll_name: name, collections: cols,
      });
      setKey("");
      notify("ok", "Saved. The CrowdSec container applies it within a few seconds.");
      // The watcher polls, so the result is not ready immediately.
      setTimeout(() => { void load(); }, 7000);
    } catch (e: any) {
      notify("err", e.message);
    } finally {
      setBusy(false);
    }
  };

  // here. Two save buttons on one page is a question nobody should
  // have to answer.
  useDirtyForm("crowdsec-console", d ? { key, name, cols } : null, save);

  if (!d) return null;


  // Saved by the page's own Save changes, like every other section

  return (
    <div className="card" style={{ padding: 15, margin: "0 0 14px" }}>
      {!d.controllable && (
        <p className="state" style={{ marginTop: 0 }}>
          This installation has no control volume mounted, so these cannot be
          applied from here. Add <span className="mono">csctl:/ext/crowdsec</span> to
          both services and set{" "}
          <span className="mono">RPM_CROWDSEC_CTL_DIR=/ext/crowdsec</span> on the
          core — the shipped compose does.
        </p>
      )}

      {/* The path that needs nothing copied anywhere. cscli asks the
          console for a one-time link; opening it and accepting is the
          whole enrollment. */}
      {/* Not once a key is stored: offering to enroll again, beside a field
          that already says "stored", asks the reader to work out which of
          the two the installation is actually using. */}
      {!d.enrolled && !d.has_key && (
        <div style={{ marginBottom: 14 }}>
          <p style={{ marginTop: 0 }}>
            <b>Easiest:</b> enroll without a key. This asks CrowdSec for a
            one-time link; you open it, accept, and that is the enrollment.
          </p>
          {d.quick_url ? (<>
            <p style={{ margin: "0 0 8px" }}>
              <a className="btn primary" href={d.quick_url}
                target="_blank" rel="noreferrer noopener"
                style={{ textDecoration: "none" }}>
                Open CrowdSec and accept →
              </a>
            </p>
            <p className="hint" style={{ marginTop: 0 }}>
              {d.quick_until
                ? <>The link expires at {d.quick_until.replace("T", " ").slice(0, 16)} UTC. </>
                : <>The link is valid for about fifteen minutes. </>}
              Accept it there and nothing else is needed here: CrowdSec notices
              within a few seconds and restarts itself to pick it up.
            </p>
          </>) : (
            <button className="btn primary" disabled={busy || waiting} onClick={async () => {
              setWaiting(true);
              try {
                await post("/crowdsec/console/quick", {});
                notify("ok", "Asking CrowdSec for a link…");
                // The watcher polls every five seconds, so the link is
                // not there the moment this returns.
                let got = false;
                for (let i = 0; i < 10; i++) {
                  await new Promise((r) => setTimeout(r, 3000));
                  const s2 = await get<State>("/crowdsec/console");
                  if (s2.quick_url || s2.last_error) { setD(s2); got = true; break; }
                }
                if (!got) setStuck(true);
              } catch (e: any) {
                notify("err", e.message);
              } finally { setWaiting(false); }
            }}>
              {waiting ? "Asking CrowdSec…" : "Enroll without a key"}
            </button>)}
          {/* Beside the button that failed, not at the foot of the
              card. An error somewhere else on the page is an error
              nobody reads, and this one was being reported as
              "nothing happens". */}
          {d.last_error && !d.quick_url && (
            <p className="state" style={{ marginBottom: 0 }}>
              <b>CrowdSec refused:</b> {d.last_error}
              {/403|Forbidden/i.test(d.last_error) && (
                <> — CrowdSec's Central API refused this engine's own
                credentials. That is separate from being signed in to the
                console in a browser: the engine authenticates on its own
                behalf before it can ask for a link. Check it directly with{" "}
                <span className="mono">cscli capi status</span> inside the
                CrowdSec container.</>)}
            </p>)}
          {stuck && (
            <p className="state" style={{ marginBottom: 0 }}>
              <b>The CrowdSec container did not answer.</b> The request was
              recorded, so the button worked — nothing read it. Almost always
              this is the shared volume: the CrowdSec service needs{" "}
              <span className="mono">csctl:/ext/crowdsec</span> mounted, the same
              one the core writes to. Check with{" "}
              <span className="mono">docker inspect</span> that both have it.
            </p>)}
        </div>)}

      {d.enrolled && (
        <p className="state" style={{ marginTop: 0 }}>
          <b>Enrolled.</b> Subscribe blocklists at{" "}
          <a href="https://app.crowdsec.net" target="_blank" rel="noreferrer noopener">
            app.crowdsec.net</a>; this engine pulls them automatically.
        </p>)}

      <p className="hint" style={{ marginTop: 0 }}>
        CrowdSec already pulls the <b>community blocklist</b> without an account.
        A free console account at <span className="mono">app.crowdsec.net</span>{" "}
        additionally unlocks the <b>blocklist catalogue</b> — the third-party
        lists you subscribe to there — which is considerably more than the one.
        {d.has_key && <> A key is already stored — leave it blank to keep it.</>}
      </p>

      {/* The other way in. Both land on the same cscli command; this
          one passes the key the console gave you, the button above
          asks cscli to fetch a link instead. Either is fine, and an
          engine that cannot reach the Central API will fail at both,
          because the key is still presented over that connection. */}
      <div className="grid2">
        <Field label="Enrollment key"
          hint={d.has_key
            ? "Blank keeps the stored one."
            : "From app.crowdsec.net → Security Engines → Enroll."}>
          <input type="password" autoComplete="off" value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder={d.has_key ? "•••••••• stored" : "paste the key"} />
        </Field>
        <Field label="Name in the console" hint="How this installation is listed there.">
          <input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
      </div>

      <div className="updh" style={{ margin: "0 0 8px" }}>Hub collections</div>
      <p className="hint" style={{ marginTop: 0 }}>
        Parsers and scenarios from the CrowdSec hub — what the engine knows how
        to recognise. These are <b>free and need no account</b>, which is why
        they are listed before you enroll. Only the ones this deployment can
        feed are shown: a parser needs the log it was written for, and a reverse
        proxy produces the requests it forwards for inspection and its own access
        log — not an sshd, database or mail log. The rest of the hub is still
        there; it would simply never see a line. They are also not the console's
        blocklist catalogue: that needs enrolling, and those lists show up on the
        CrowdSec screen as decision sources once they start arriving. Removing one
        here stops it being installed on a fresh container but does not uninstall
        it from a running one.
      </p>
      {!d.available?.length ? (
        <p className="state">
          The container has not reported the hub yet — it publishes the list a
          few seconds after it starts.
        </p>
      ) : (<>
        <details className="fold">
        <summary>
          {cols.length} selected of {d.available.length} available
        </summary>
        <label className="srch" style={{ maxWidth: 360, margin: "8px 0" }}>
          <input value={filter} onChange={(e) => setFilter(e.target.value)}
            placeholder={`Filter ${d.available.length} collections…`} />
        </label>
        <div className="scrollbox" style={{ maxHeight: 280, height: 280 }}>
          {d.available
            .filter((c) => !filter
              || c.name.toLowerCase().includes(filter.toLowerCase())
              || (c.description || "").toLowerCase().includes(filter.toLowerCase()))
            .map((c) => (
              <div className="tog" key={c.name}>
                <div style={{ minWidth: 0 }}>
                  <div className="tl mono" style={{ fontSize: 12.5 }}>{c.name}</div>
                  <div className="th">{c.description || "No description published."}</div>
                </div>
                <input className="sw" type="checkbox" checked={cols.includes(c.name)}
                  aria-label={c.name}
                  onChange={(e) => setCols(e.target.checked
                    ? [...cols, c.name]
                    : cols.filter((x) => x !== c.name))} />
              </div>))}
        </div>
        </details>
      </>)}

      <div className="row" style={{ gap: 10, marginTop: 12, alignItems: "center" }}>
        <button className="btn" disabled={busy || refreshing} title="Asks the container to fetch the hub index again, then re-reads it. Use it when a collection you expect is missing from the list above."
          onClick={async () => {
          setRefreshing(true);
          try {
            // The container re-publishes the hub on its next pass; a
            // save is the cheapest way to make it take one now.
            await put("/crowdsec/console", {
              enroll_key: "", enroll_name: name, collections: cols,
            });
            for (let i = 0; i < 8; i++) {
              await new Promise((r) => setTimeout(r, 2500));
              const s2 = await get<State>("/crowdsec/console");
              if (s2.available?.length) { setD(s2); break; }
            }
          } catch (e: any) { notify("err", e.message); }
          finally { setRefreshing(false); }
        }}>{refreshing ? "Refreshing…" : "Refresh the collection list"}</button>

        <button className="btn"
          disabled={busy || !(d.has_key || d.quick_url)}
          onClick={async () => {
            setBusy(true);
            try {
              await post("/crowdsec/restart", {});
              notify("ok", "CrowdSec is restarting itself.");
            } catch (e: any) { notify("err", e.message); }
            finally { setBusy(false); }
          }}
          title={d.has_key || d.quick_url
            ? "Ends the container's main process; the restart policy brings it back"
            : "Nothing to pick up yet — submit a key, or generate a link, first"}>
          Restart CrowdSec
        </button>
        {d.has_key && (
          <button className="btn danger" disabled={busy} onClick={async () => {
            setBusy(true);
            try { await del("/crowdsec/console"); await load(); }
            catch (e: any) { notify("err", e.message); }
            finally { setBusy(false); }
          }}>Forget the key</button>)}
        {d.enrolled_at && <Pill k="ok" nb>enrolled</Pill>}
        {d.applied_at && (
          <span className="sub">applied {d.applied_at.replace("T", " ").slice(0, 16)}</span>)}
      </div>

      {d.last_error && d.enrolled && (
        <p className="state" style={{ marginBottom: 0 }}>
          <b>The container reported:</b> {d.last_error}
        </p>)}
      {d.has_key && !d.enrolled_at && !d.last_error && (
        <p className="hint" style={{ marginBottom: 0 }}>
          Saved, not yet confirmed by the container. Forgetting the key here does
          not un-enrol the machine at CrowdSec's end — that is done in the console.
        </p>)}
    </div>
  );
}
