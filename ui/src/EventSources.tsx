import { useEffect, useState } from "react";
import { get, post, type Node } from "./api";
import { Sec } from "./ui";
import { Help } from "./Tip";
import { notify } from "./Toasts";

type Agent = {
  agent_id: string; node_id?: number; node_name?: string;
  first_seen: string; last_seen: string; events: number;
  /** The sites this agent's attacks were for — the only evidence of
   *  what an unbound agent is, short of restarting proxies. */
  sites?: string[];
  /** The proxies that serve every one of those sites. */
  candidates?: string[];
};

/** Which open-appsec agent speaks for which proxy.
 *
 *  Attack events are shipped by the agent, not by nginx, so the sender
 *  address is the agent's and matches no proxy — which is why every
 *  event used to be stored with no proxy against it. A site served by
 *  one proxy proves the binding on its own; where every site is on
 *  several, nothing can prove it and it is set here instead.
 */
export function EventSources({ nodes }: { nodes: Node[] | null }) {
  const [rows, setRows] = useState<Agent[]>([]);
  const load = () => get<Agent[]>("/appsec-agents").then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, []);
  if (!rows.length) return null;

  const bind = async (agent_id: string, node_id: number | null) => {
    try {
      await post("/appsec-agents/bind", { agent_id, node_id });
      notify("ok", node_id ? "Bound. Past events from it have been named too." : "Unbound.");
      load();
    } catch (e: any) { notify("err", e.message); }
  };

  // Almost always empty. The binding is learned from the sites an
  // agent reports, and it only fails when every one of them is served
  // by more than one proxy -- then nothing in the events can say
  // which. Asking about agents that were already identified made a
  // solved problem look like a setting somebody had to attend to.
  const unbound = rows.filter((a) => !a.node_name);
  const bound = rows.filter((a) => a.node_name);

  return (<>
    <Sec t="Which proxy reported an attack"
      n={unbound.length
        ? `${bound.length} identified, ${unbound.length} to confirm`
        : `${bound.length} agent${bound.length === 1 ? "" : "s"}, all identified`} />

    {/* What is working, stated plainly and without a control. */}
    {bound.length > 0 && (
      <div className="card geocard">
        {bound.map((a) => (
          <div className="mixrow" key={a.agent_id}>
            <span className="nm">{a.node_name}</span>
            <span className="sub mono" style={{ fontSize: 11 }}>{a.agent_id}</span>
            <span className="sub">
              {a.events.toLocaleString()} event{a.events === 1 ? "" : "s"} · last {a.last_seen}
            </span>
          </div>))}
      </div>)}

    {unbound.length === 0 ? null : (
    <div className="card" style={{ padding: 15, marginBottom: 14 }}>
      <div className="infobox">
        <h4>What this is</h4>
        <p>
          Attacks are reported by the <b>protection agent</b>, a separate process that runs
          beside nginx on each proxy. It identifies itself by an id it generates for itself,
          which has nothing to do with the proxy's name or address — so when an attack
          arrives, the record cannot say which proxy saw it.
        </p>
        <h4>What binding does</h4>
        <p>
          Picking a proxy for an agent fills that gap. It names the agent's attacks from then
          on <b>and rewrites the ones already stored</b>, so the per-proxy figures on the
          dashboard and in the attack list stop reading "unknown".
        </p>
        <h4>How to set it</h4>
        <ul>
          <li>
            <b>Read what it is reporting on.</b> Each unbound agent lists the sites its
            attacks were for, and which proxies serve all of them. One name there is the
            answer — the same reasoning the automatic binding uses, shown to you when it
            was not conclusive enough to act on by itself.
          </li>
          <li>
            <b>If no proxy serves all of those sites</b>, do not bind it. Either the sites
            moved since those events were recorded, or something is reporting into your
            installation that should not be — and binding it would file its attacks under
            a proxy of yours.
          </li>
          <li>
            <b>Rebind after replacing a proxy.</b> A rebuilt proxy generates a new agent id,
            so it arrives here unbound while the old one goes quiet.
          </li>
        </ul>
        <p className="fine">
          Binding only labels events. It changes nothing about what is blocked, and getting
          it wrong misattributes attacks rather than letting any through.
        </p>
      </div>
      {unbound.map((a) => (
        <div className="tog" key={a.agent_id}>
          <div style={{ minWidth: 0 }}>
            <div className="tl mono" style={{ fontSize: 12 }}>{a.agent_id}</div>
            <div className="th">
              first heard {a.first_seen} · last {a.last_seen} · {a.events.toLocaleString()} event
              {a.events === 1 ? "" : "s"}
              {a.node_name ? ` · speaking for ${a.node_name}` : " · not bound, so its events show no proxy"}
            </div>
            {!a.node_name && (a.sites?.length ? (
              <div className="th" style={{ marginTop: 3 }}>
                reporting on <b className="mono">{a.sites.slice(0, 4).join(", ")}</b>
                {a.sites.length > 4 && ` and ${a.sites.length - 4} more`}
                {" — "}
                {a.candidates?.length === 1
                  ? <>only <b>{a.candidates[0]}</b> serves all of those</>
                  : a.candidates?.length
                    ? <>served by <b>{a.candidates.join(" or ")}</b></>
                    : <>no proxy here serves all of those, which is worth looking into</>}
              </div>
            ) : (
              <div className="th" style={{ marginTop: 3 }}>
                nothing reported yet, so there is nothing to identify it by — leave it
                unbound until it sends something.
              </div>
            ))}
          </div>
          <select className="sel" value={a.node_id ?? ""}
            aria-label={`Proxy for agent ${a.agent_id}`}
            onChange={(e) => bind(a.agent_id, e.target.value ? Number(e.target.value) : null)}>
            <option value="">not bound</option>
            {(nodes ?? []).map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
          </select>
        </div>))}
    </div>)}
  </>);
}
