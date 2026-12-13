import { useEffect, useState, type ReactNode } from "react";
import { Exemptions } from "./Exemptions";
import { get, post } from "./api";
import { notify } from "./Toasts";
import { Sec, Pill, Drawer } from "./ui";
import { Help } from "./Tip";

type Grp = { name: string; count: number; enabled: boolean; kind: string; note?: string };
type Installed = {
  lists: { name: string; entries: number; bytes: number; kind: string }[];
  available: boolean; note: string;
};
type Lists = { total: number; origins: Grp[]; scenarios: Grp[]; note: string };

/** Where reputation comes from, and how much of it.
 *
 *  CrowdSec's collections are installed with cscli inside its own
 *  container and no LAPI call enables one, so this does not pretend to
 *  offer that. What it does offer is the part the proxies own: which
 *  sources the edge acts on.
 */
export function CSLists({ lead }: { lead?: ReactNode }) {
  const [d, setD] = useState<Lists | null>(null);
  const [inst, setInst] = useState<Installed | null>(null);
  const [clear, setClear] = useState<any | null>(null);
  const [err, setErr] = useState("");
  const load = () => get<Lists>("/crowdsec/lists").then(setD).catch((e) => setErr(e.message));
  useEffect(() => {
    load();
    get<Installed>("/crowdsec/installed").then(setInst).catch(() => setInst(null));
  }, []);
  if (err) return <div className="banner b-err"><span className="ic">!</span><div>{err}</div></div>;
  if (!d) return <p className="hint">Asking CrowdSec…</p>;

  const fmt = (n: number) => n.toLocaleString();

  return (<>
    {clear && (
      <Drawer title={`Remove ${fmt(clear.count)} decisions?`}
        onClose={() => setClear(null)} footer={<>
        <button className="btn" onClick={() => setClear(null)}>Cancel</button>
        <button className="btn danger" onClick={async () => {
          try {
            const r: any = await post("/crowdsec/origin/clear", { origin: clear.name });
            notify("ok", `Removed ${r.removed ?? clear.count}.`);
          } catch (e: any) { notify("err", e.message); }
          setClear(null); load();
        }}>Remove them</button>
      </>}>
        <p style={{ marginTop: 0 }}>
          Every decision CrowdSec holds under <b>{clear.name}</b> is deleted. Those
          addresses stop being blocked at once.
        </p>
        <p className="hint">
          This is not muting. Muting leaves the decisions in place and stops acting
          on them, so they return the moment it is unmuted. Removing them is
          permanent — though if a blocklist still feeds this origin, its next
          refresh pushes them again.
        </p>
      </Drawer>)}
    {/* First on the screen. The question an operator arrives with is
        almost always "is THIS address banned", usually with somebody
        on the phone; it was below a list of fifteen thousand. */}
    {lead}

    <Sec t="Where bans are coming from" n={`${fmt(d.total)} addresses in all`} />
    <p className="hint" style={{ margin: "0 0 10px" }}>
      Each row is a source of addresses CrowdSec is currently refusing, with how
      many it holds. This is not the list of what is switched on: a collection
      chosen in Settings only appears here once something trips it, and a
      collection that has caught nothing yet is working, not missing.
    </p>
    <div className="card" style={{ padding: 15, marginBottom: 20 }}>
      {d.origins.map((o) => (
        <div className="tog" key={o.name}>
          <div>
            <div className="tl">{o.name}
              <span className="cnt">{fmt(o.count)}</span>
              {!o.enabled && <Pill k="mute">muted</Pill>}
            </div>

            <div className="th">{o.note || "a source of decisions reaching this installation"}</div>
          </div>
          <div className="row" style={{ gap: 8 }}>
            <button className={o.enabled ? "btn sm" : "btn sm primary"}
              onClick={async () => {
                await post("/crowdsec/origin", { origin: o.name, enabled: !o.enabled });
                load();
              }}>{o.enabled ? "Mute at the edge" : "Act on it again"}</button>
            {/* Muting stops them being acted on; this deletes them.
                Decisions outlive whatever made them: a blocklist removed
                from this panel leaves its bans running, with nothing left
                here that refers to them. */}
            <button className="btn sm danger" onClick={() => setClear(o)}>
              Remove {fmt(o.count)}
            </button>
          </div>
        </div>))}
      <p className="hint" style={{ marginBottom: 0 }}>{d.note}</p>
    </div>

    <ActivatedCollections />
    {inst && inst.lists.length > 0 && (<>
      <Exemptions />



      <Sec t="Lists CrowdSec has installed" n={`${inst.lists.length}`} />
      <div className="card" style={{ padding: 15, marginBottom: 20 }}>
        <p className="hint" style={{ marginTop: 0 }}>
          The data the installed collections brought with them, and how many
          entries each holds.
          <Help text="Which collections are installed is decided with cscli inside the CrowdSec container; the LAPI offers no way to change it from here. This is a reading, not a switch." />
        </p>
        <table className="tt"><tbody>
          {inst.lists.map((l) => (
            <tr key={l.name}>
              <td className="mono">{l.name}</td>
              <td className="sub">{l.kind}</td>
              <td className="mono dim" style={{ textAlign: "right", width: 92 }}>
                {l.entries.toLocaleString()}</td>
              <td style={{ width: "34%" }}>
                <span className="bar"><i style={{
                  width: `${Math.round((l.entries / Math.max(1, inst.lists[0].entries)) * 100)}%` }} /></span>
              </td>
            </tr>))}
        </tbody></table>
        <p className="hint" style={{ marginBottom: 0 }}>{inst.note}</p>
      </div>
    </>)}

    <Sec t="What these addresses did" n={`${d.scenarios.length} scenarios`} />
    <div className="card" style={{ padding: 15 }}>
      <p className="hint" style={{ marginTop: 0 }}>
        The behaviour that got each address listed, most common first.
        <Help text="A scenario is the pattern CrowdSec matched — a brute-force run, a scan, a known exploit attempt. This is read from the decisions themselves, so it reflects this installation rather than the catalogue." />
      </p>
      <table className="tt"><tbody>
        {d.scenarios.map((s) => (
          <tr key={s.name}>
            <td className="mono">{s.name}</td>
            <td className="mono dim" style={{ textAlign: "right", width: 90 }}>{fmt(s.count)}</td>
            <td style={{ width: "40%" }}>
              <span className="bar"><i style={{
                width: `${Math.round((s.count / Math.max(1, d.scenarios[0].count)) * 100)}%` }} /></span>
            </td>
          </tr>))}
      </tbody></table>
    </div>
  </>);
}

/** The collections turned on in Settings.
 *
 *  "I do not see the enabled lists for activation" — because the only
 *  thing here was a list of files on disk, which is the result rather
 *  than the choice. This is the choice, with a way back to it.
 */
function ActivatedCollections() {
  const [cols, setCols] = useState<string[] | null>(null);
  useEffect(() => {
    get<{ collections: string[] }>("/crowdsec/console")
      .then((d) => setCols(d.collections || []))
      .catch(() => setCols(null));
  }, []);
  if (cols === null) return null;
  return (<>
    <Sec t="What CrowdSec is watching for" />
    <div className="card geocard">
      {cols.length > 0 && (
        <p className="hint" style={{ margin: "8px 10px 2px" }}>
          {cols.length} chosen in Settings.
        </p>)}
      {cols.length === 0 ? (
        <p className="hint" style={{ margin: 8 }}>
          None chosen. Settings → CrowdSec console lists what the hub offers.
        </p>
      ) : cols.map((c) => (
        <div className="mixrow" key={c}>
          <span className="nm mono">{c}</span>
          <span className="sub">active</span>
        </div>))}
      <p className="hint" style={{ margin: "6px 10px 8px" }}>

        Chosen in <a href="#settings">Settings &rarr; CrowdSec console</a>. These are

        detection rules, not lists of addresses: they say what CrowdSec knows how to

        recognise. When one matches real traffic it bans the address, and that ban

        appears above under <i>where bans are coming from</i> as the local source,

        not under the collection&rsquo;s own name. A collection here with nothing

        above it has simply not seen anything worth banning, which is the normal

        state for most of them.

      </p>
    </div>
  </>);
}
