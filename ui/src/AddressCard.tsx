import { useEffect, useState } from "react";
import { get } from "./api";
import { Drawer, Loading, Pill } from "./ui";
import { flag, countryName } from "./countries";

/** What the panel can say about one address.
 *
 *  Two halves, because they answer different questions and an operator
 *  needs both before deciding anything: the registry says WHO it is and
 *  where to report it, and this installation's own record says WHAT it
 *  has actually done here. Either one alone is a guess.
 */
type Report = {
  ip: string;
  country?: string;
  activity?: {
    events: number; blocked: number;
    first_seen: string | null; last_seen: string | null;
    top_attack: string; hosts: number;
  };
  whois?: {
    ip: string; server: string; netname?: string; netrange?: string;
    org?: string; asn?: string; country?: string; abuse?: string; raw: string;
  };
  whois_error?: string;
  whois_cached?: boolean;
  whois_fetched?: string;
};

/* A module-level opener, so any address anywhere can raise the drawer
 * without every screen between here and it having to thread a prop
 * down. One drawer exists, mounted once, and this is how it is asked
 * to show something. */
let open: ((ip: string) => void) | null = null;
export const showAddress = (ip: string) => open?.(ip);

/** An address, clickable.
 *
 *  Use this wherever a source address is printed. It keeps the mono
 *  face so columns still line up, and looks like something you can
 *  press, because an address that opens a panel when clicked and gives
 *  no sign of it is a feature nobody finds.
 */
export function IP({ value, className }: { value: string; className?: string }) {
  if (!value) return <span className="mono">—</span>;
  return (
    <button type="button" className={`ipbtn mono ${className || ""}`}
      title={`Look up ${value}`}
      onClick={(e) => { e.stopPropagation(); showAddress(value); }}>
      {value}
    </button>
  );
}

/** Mounted once, near the root. */
export function AddressDrawer() {
  const [ip, setIP] = useState<string | null>(null);
  const [rep, setRep] = useState<Report | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => { open = (v) => { setIP(v); setRep(null); setErr(null); }; return () => { open = null; }; }, []);

  useEffect(() => {
    if (!ip) return;
    let gone = false;
    // The registry query can take seconds the first time and is served
    // from cache afterwards, so the drawer opens immediately and fills.
    get<Report>(`/address?ip=${encodeURIComponent(ip)}`)
      .then((r) => { if (!gone) setRep(r); })
      .catch((e) => { if (!gone) setErr(e.message); });
    return () => { gone = true; };
  }, [ip]);

  if (!ip) return null;
  const a = rep?.activity;
  const w = rep?.whois;

  return (
    <Drawer title={ip} onClose={() => setIP(null)} fit>
      {err && <div className="note err">{err}</div>}
      {!rep && !err && <Loading rows={5} />}

      {rep && (<>
        <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
          {rep.country && (
            <Pill k="mute" nb>
              <span className="flagico">{flag(rep.country)}</span>
              {countryName(rep.country)}
            </Pill>
          )}
          {a && a.events > 0 && (
            <Pill k={a.blocked === a.events ? "crit" : "warn"} nb>
              {a.events} here, {a.blocked} blocked
            </Pill>
          )}
          {a && a.events === 0 && <Pill k="ok" nb>never seen here</Pill>}
        </div>

        {a && a.events > 0 && (<>
          <div className="sub" style={{ marginBottom: 6 }}>Seen on this installation</div>
          <div className="facts" style={{ marginBottom: 14 }}>
            <div><span className="k">first</span><b className="v">{a.first_seen || "—"}</b></div>
            <div><span className="k">last</span><b className="v">{a.last_seen || "—"}</b></div>
            <div><span className="k">sites</span><b className="v">{a.hosts}</b></div>
          </div>
          {a.top_attack && (
            <div className="sub" style={{ marginTop: -8, marginBottom: 14 }}>
              mostly <b>{a.top_attack}</b>
            </div>
          )}
        </>)}

        <div className="sub" style={{ marginBottom: 6 }}>
          {rep.whois_cached
            ? `Registry record · from a copy taken ${rep.whois_fetched}`
            : "Registry record"}
        </div>

        {rep.whois_error && (
          <div className="note" style={{ marginBottom: 12 }}>{rep.whois_error}</div>
        )}

        {w && (<>
          <div className="facts" style={{ marginBottom: 12 }}>
            {w.org && <div><span className="k">owner</span><b className="v">{w.org}</b></div>}
            {w.netrange && <div><span className="k">range</span><b className="v mono">{w.netrange}</b></div>}
            {w.netname && <div><span className="k">network</span><b className="v mono">{w.netname}</b></div>}
            {w.asn && <div><span className="k">as</span><b className="v mono">{w.asn}</b></div>}
          </div>
          {/* The address to write to when reporting this. It is the one
              thing on this panel somebody will want to copy, so it is
              selectable text rather than a truncated label. */}
          {w.abuse && (
            <div className="sub" style={{ marginBottom: 12 }}>
              report abuse to <b className="mono selectable">{w.abuse}</b>
            </div>
          )}
          <details style={{ marginTop: 4 }}>
            <summary className="sub" style={{ cursor: "pointer" }}>
              The whole record, as {w.server} gave it
            </summary>
            <pre className="whoisraw">{w.raw.trim()}</pre>
          </details>
        </>)}
      </>)}
    </Drawer>
  );
}
