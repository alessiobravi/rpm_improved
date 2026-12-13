import { useEffect, useState } from "react";
import { Action } from "./Actions";
import { get, post, type Host } from "./api";
import { CardList } from "./CardList";
import { StatusIcon } from "./StatusIcon";
import { Drawer } from "./ui";
import { Help } from "./Tip";
import { useErrorToast } from "./Toasts";

type Preset = {
  key: string; name: string; description: string; tradeoff: string;
  exceptions: { url?: string; param_name?: string; protection?: string; why: string }[];
  hosts: { id: number; domain: string }[];
};
type Row = Preset & { id: number };

/** The preset catalogue, managed from one place.
 *
 *  These were tick boxes buried in one host's form, which meant the
 *  question that actually matters — which sites am I exempting, and
 *  from what — could not be asked at all. Here each preset says what
 *  it gives up, which rules it carries, and which sites have it on.
 */
export function Presets({ hosts, onChanged }: { hosts: Host[] | null; onChanged: () => void }) {
  const [ps, setPs] = useState<Row[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [err, setErr] = useState("");
  useErrorToast(err, () => setErr(""));

  const load = () => {
    get<Preset[]>("/waf-presets")
      .then((d) => setPs(d.map((p, i) => ({ ...p, id: i + 1 }))))
      .catch((e) => setErr(e.message));
  };
  useEffect(() => { load(); }, []);

  const toggle = async (key: string, hostID: number, on: boolean) => {
    try {
      await post(`/waf-presets/${key}/hosts/${hostID}`, { enabled: on });
      load(); onChanged();
    } catch (e: any) { setErr(e.message); }
  };

  const cur = ps.find((p) => p.key === open) ?? null;

  return (<>
    

    <CardList<Row>
      rows={ps}
      empty={<p className="hint">No presets are shipped in this build.</p>}
      tone={(p) => (p.hosts.length ? "warn" : null)}
      avatar={(p) => p.name}
      title={(p) => p.name}
      subtitle={(p) => p.description}
      onRow={(p) => setOpen(p.key)}
      columns={[
        { label: "Rules", width: "70px",
          help: "How many exemptions the preset carries. Each is narrow on purpose — a preset that exempts a whole application is protection switched off with a friendlier name.",
          cell: (p) => <span className="mono dim">{p.exceptions.length}</span> },
        { label: "In use", width: "80px",
          help: "Whether any site has this preset switched on. Open the row to change which.",
          cell: (p) => p.hosts.length === 0
            ? <StatusIcon sign="dash" tone="mute" title="Not used by any site. Nothing is exempt." />
            : <StatusIcon sign="warn" tone="warn"
                title={`On for ${p.hosts.map((h) => h.domain).join(", ")} — each of those sites is exempt from the rules this preset carries.`} /> },
        { label: "Sites", width: "minmax(120px,1fr)",
          help: "The sites it is switched on for.",
          cell: (p) => <span className="sub">{p.hosts.length
            ? p.hosts.map((h) => h.domain).join(", ") : "—"}</span> },
      ]}
      actions={(p) => (
        <Action name="edit" title={`Manage ${p.name}`} onClick={() => setOpen(p.key)} />)}
    />

    {cur && (
      <Drawer title={cur.name} onClose={() => setOpen(null)}>
        <div className="banner b-warn" style={{ margin: "0 0 14px" }}>
          <span className="ic">!</span>
          <div><b>What this gives up.</b> {cur.tradeoff}</div>
        </div>

        <div className="dsec">
          <div className="dsh">Exemptions it carries
            <Help text="Each row is one narrow hole. The path or parameter named here stops being inspected; everything else on the site keeps its protection." /></div>
          <table className="tt"><tbody>
            {cur.exceptions.map((e, i) => (
              <tr key={i}>
                <td className="mono" style={{ whiteSpace: "nowrap" }}>
                  {e.url || (e.param_name ? `param ${e.param_name}` : "—")}
                </td>
                <td className="mono dim" style={{ whiteSpace: "nowrap" }}>{e.protection || "all"}</td>
                <td className="sub">{e.why}</td>
              </tr>))}
          </tbody></table>
        </div>

        <div className="dsec">
          <div className="dsh">Sites using it</div>
          {(hosts ?? []).length === 0
            ? <p className="hint" style={{ margin: 0 }}>No sites yet.</p>
            : (hosts ?? []).map((h) => {
                const on = cur.hosts.some((x) => x.id === h.id);
                return (
                  <div className="tog" key={h.id}>
                    <div><div className="tl">{h.domains[0]}</div>
                      <div className="th">{on ? "Exempt from the rules above." : "Fully inspected."}</div></div>
                    <button className={on ? "btn sm danger" : "btn sm"}
                      onClick={() => toggle(cur.key, h.id, !on)}>
                      {on ? "Switch off" : "Switch on"}
                    </button>
                  </div>);
              })}
        </div>
      </Drawer>)}
  </>);
}
