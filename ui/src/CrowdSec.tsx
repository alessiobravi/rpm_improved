import { useEffect, useState } from "react";
import { WhyBanned } from "./WhyBanned";
import { DataTable, Pill, Drawer, Field, Empty, Loading, Sec, type Col } from "./ui";
import { notify, useErrorToast } from "./Toasts";
import { get, post, type Decision, type CrowdSecStatus, type Settings } from "./api";

export function CrowdSec() {
  const [why, setWhy] = useState<string | null>(null);
  const [status, setStatus] = useState<CrowdSecStatus | null>(null);
  const [rows, setRows] = useState<Decision[] | null>(null);
  const [allow, setAllow] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [banning, setBanning] = useState(false);
  const [tick, setTick] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));

  const load = async () => {
    try {
      const s = await get<CrowdSecStatus>("/crowdsec/status");
      setStatus(s);
        if (s.can_read && q.trim()) {
          setRows(await get<Decision[]>(`/crowdsec/decisions?q=${encodeURIComponent(q)}`));
        } else setRows([]);
      try { setAllow((await get<Settings>("/settings")).global_allowlist); } catch { /* optional */ }
    } catch (e: any) { setErr(e.message); setRows([]); }
  };
  useEffect(() => {
    const t = setTimeout(load, q.trim() ? 250 : 0);
    return () => clearTimeout(t);
  }, [q]);

  if (!status) return <Loading rows={3} />;

  if (!status.configured) {
    return (
      <Empty title="CrowdSec is not connected to this panel">
        The proxies can still enforce decisions — that is configured separately with
        <span className="mono"> RPM_CROWDSEC_ENABLED</span>. This screen needs
        <span className="mono"> RPM_CROWDSEC_LAPI_URL</span> and
        <span className="mono"> RPM_CROWDSEC_BOUNCER_KEY</span> as well, and
        <span className="mono"> RPM_CROWDSEC_MACHINE</span> plus
        <span className="mono"> RPM_CROWDSEC_PASSWORD</span> to create bans from here.
      </Empty>
    );
  }

  const cols: Col<Decision & { id: number }>[] = [
    { key: "value", head: "address", sort: (a, b) => a.value.localeCompare(b.value),
      cell: (d) => (<>
        <div className="pri mono">{d.value}</div>
        <div className="sec">{d.scope === "Range" ? "range" : "single address"}</div>
      </>) },
    { key: "why", head: "why", cell: (d) => (<>
        <div>
          {d.scenario}{" "}
          <button className="lnk" onClick={(e) => { e.stopPropagation(); setWhy(d.value); }}>
            why?
          </button>
        </div>
        <div className="sec">{d.origin === "rpm-improved" ? "added here, by hand" : `from ${d.origin}`}</div>
      </>) },
    { key: "type", head: "action", width: "100px",
      cell: (d) => <Pill k={d.type === "ban" ? "crit" : "warn"}>{d.type}</Pill> },
    { key: "dur", head: "expires in", width: "130px",
      cell: (d) => <span className="mono">{d.duration}</span> },
    { key: "act", head: "", align: "act", width: "96px",
      cell: (d) => (
        <button className="btn sm" disabled={!status.can_ban}
          title={status.can_ban ? "Remove this decision" : "No machine credentials"}
          onClick={async (e) => {
            e.stopPropagation();
            try { await post("/crowdsec/unban", { value: d.value }); await load(); }
            catch (x: any) { setErr(x.message); }
          }}>Unban</button>) },
  ];

  return (<>
    
    {status.read_error && (
      <div className="banner b-err"><span className="ic">!</span>
        <div><b>Cannot read decisions.</b> {status.read_error}</div></div>
    )}
    {status.can_read && !status.can_ban && (
      <div className="banner b-info"><span className="ic">i</span>
        <div><b>Read-only.</b> Decisions from scenarios still apply on the proxies; this panel just
        cannot add or remove them. {status.ban_error}</div></div>
    )}
    {allow.length > 0 && (
      <div className="banner b-info"><span className="ic">i</span>
        <div>The global allowlist overrides every decision here, including ones from scenarios:
        <span className="mono"> {allow.join(", ")}</span></div></div>
    )}

      {/* Looking something up and banning something are different
          jobs, and they were on one row — so the button read as
          acting on whatever had been typed into the field. */}
      <Sec t="Is this address banned?" />
      <div className="tbar">
        <label className="srch" style={{ flex: 1, maxWidth: 380 }}>
          <svg viewBox="0 0 16 16" width="15" height="15" fill="none"
            stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"
            strokeLinejoin="round" aria-hidden="true">
            <circle cx="7" cy="7" r="4.6" /><path d="M10.4 10.4 14 14" />
          </svg>
          <input value={q} onChange={(e) => setQ(e.target.value)}
            placeholder="An address, scenario or origin…" />
        </label>
        {q && <button className="btn sm" onClick={() => setQ("")}>Clear</button>}
      </div>


    {!q.trim() ? (
      <div className="card" style={{ padding: 18 }}>
        <p className="state" style={{ margin: 0 }}>
          Search above to find whether an address is banned, or what a scenario
          or origin is holding. The list is not loaded on its own: a fleet can
          hold tens of thousands of decisions, and none of them is useful as a
          page to scroll.
        </p>
      </div>
    ) : rows === null ? <Loading rows={4} /> : rows.length === 0 ? (
      <div className="card" style={{ padding: 18 }}>
        <p className="state" style={{ margin: 0 }}>
          Nothing matches <b>{q}</b> — that address is not banned here.
        </p>
      </div>
    ) : (
      <DataTable rows={rows.map((r, i) => ({ ...r, id: r.id || i }))} cols={cols} defaultSort="value"
        empty={<Empty title={q ? "Nothing matches" : "No decisions in force"}>
          {q ? "No decision for that address, scenario or origin."
             : "Nothing is currently banned. Scenarios add decisions as they fire; you can also add one by hand."}
        </Empty>} />
    )}

    <p className="note">
      Decisions reach the proxies on a timer, within a few seconds — they are held in memory there, so a
      check costs a lookup rather than a request. If the decision service goes down the proxies keep the
      decisions they have and stop receiving new ones; they never refuse traffic because it is unreachable.
    </p>


    {banning && <BanDrawer onClose={() => setBanning(false)}
      onDone={() => { setBanning(false); setTick((t) => t + 1); load(); }} />}
    {why && <WhyBanned ip={why} onClose={() => setWhy(null)} />}
  </>);
}

function BanDrawer({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [value, setValue] = useState("");
  const [duration, setDuration] = useState("4h");
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  const [busy, setBusy] = useState(false);

  const go = async () => {
    setBusy(true); setErr(null);
    try { await post("/crowdsec/ban", { value, duration, reason }); onDone(); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <Drawer title="Ban an address" onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={go} disabled={busy || !value.trim() || !reason.trim()}>
          {busy ? "Adding…" : "Ban"}
        </button>
      </>}>
      
      <fieldset className="fs">
        <legend>Who</legend>
        <Field label="Address or range" hint="A single address, or a range in CIDR notation.">
          <input className="inp" value={value} onChange={(e) => setValue(e.target.value)}
            placeholder="198.51.100.7 or 198.51.100.0/24" autoFocus />
        </Field>
      </fieldset>
      <fieldset className="fs">
        <legend>For how long</legend>
        <Field label="Duration"
          hint="Prefer hours to permanence. Addresses are reassigned, and a permanent ban outlives whoever was behind it.">
          <select className="inp" value={duration} onChange={(e) => setDuration(e.target.value)}>
            <option value="15m">15 minutes</option>
            <option value="1h">1 hour</option>
            <option value="4h">4 hours</option>
            <option value="24h">24 hours</option>
            <option value="168h">7 days</option>
            <option value="8760h">a year — effectively permanent</option>
          </select>
        </Field>
      </fieldset>
      <fieldset className="fs">
        <legend>Why</legend>
        <Field label="Reason" hint="Required. The person who has to justify this later is rarely the one who did it.">
          <input className="inp" value={reason} onChange={(e) => setReason(e.target.value)}
            placeholder="probing the admin panel" />
        </Field>
      </fieldset>
      <div className="banner b-info"><span className="ic">i</span>
        <div>The proxies pick this up at their next poll, within a few seconds. An address on the global
        allowlist cannot be banned — the bouncer would ignore it, so the panel refuses rather than
        reporting a block that never happens.</div></div>
    </Drawer>
  );
}


/** Bans added from this panel, and a way to take them back.
 *
 *  Adding one was a button in the search toolbar, which made it look
 *  like it acted on the search box; moving it to the foot of the page
 *  made it invisible instead. It belongs here, beside the list of
 *  what it has already done — a ban you cannot find is a ban you
 *  cannot lift.
 *
 *  Only this panel's own bans. A scenario's decisions are not listed
 *  here because removing one by hand is not how they are managed:
 *  they expire, or the scenario stops firing.
 */
export function ManualBans() {
  const [st, setSt] = useState<CrowdSecStatus | null>(null);
  const [tick, setTick] = useState(0);
  const [adding, setAdding] = useState(false);
  useEffect(() => { get<CrowdSecStatus>("/crowdsec/status").then(setSt).catch(() => setSt(null)); }, []);
  const canBan = !!st?.can_ban;
  const banError = st?.ban_error;
  const onAdd = () => setAdding(true);
  const [rows, setRows] = useState<Decision[] | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const load = () => get<Decision[]>("/crowdsec/decisions?q=rpm-improved")
    .then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, [tick]);

  return (<>
    <Sec t="Manual banned hosts"
      n={rows?.length ? `${rows.length}` : undefined} />
    <div className="card" style={{ padding: 15, marginBottom: 18 }}>
      <div className="row" style={{ gap: 14, alignItems: "center", flexWrap: "wrap" }}>
        <p className="hint" style={{ margin: 0, flex: 1, minWidth: 220 }}>
          Decisions this panel owns, tagged so they can be told apart from one a
          CrowdSec scenario made. They reach the proxies on the same timer as any
          other, and the global allowlist still overrides them.
        </p>
        <button className="btn primary" disabled={!canBan} onClick={onAdd}>
          Ban an address
        </button>
      </div>
      {!canBan && (
        <p className="hint" style={{ marginBottom: 0 }}>
          This panel is connected read-only, so it cannot add or remove
          decisions. {banError}
        </p>)}

      {rows === null ? <Loading rows={2} /> : rows.length === 0 ? (
        <p className="state" style={{ marginBottom: 0 }}>
          None yet. Bans added from here, from the Attacks page, or by pushing a
          blocklist appear in this list.
        </p>
      ) : (
        <div style={{ marginTop: 12 }}>
          {rows.map((r: any, i) => (
            <div className="mixrow" key={r.id ?? i}>
              <span className="nm mono">{r.value}</span>
              <span className="sub">{r.scenario || "no reason given"}</span>
              <span className="sub" style={{ marginLeft: "auto" }}>{r.duration}</span>
              <button className="btn sm danger" disabled={!canBan || busy === r.value}
                onClick={async () => {
                  setBusy(r.value);
                  try {
                    await post("/crowdsec/unban", { value: r.value });
                    notify("ok", `${r.value} is no longer banned.`);
                    load();
                  } catch (e: any) { notify("err", e.message); }
                  finally { setBusy(null); }
                }}>{busy === r.value ? "Lifting…" : "Lift"}</button>
            </div>))}
        </div>)}
    </div>
    {adding && <BanDrawer onClose={() => setAdding(false)}
      onDone={() => { setAdding(false); setTick((t) => t + 1); }} />}
  </>);
}
