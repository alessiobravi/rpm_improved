import { useEffect, useState } from "react";
import { IP } from "./AddressCard";
import { WhyBanned } from "./WhyBanned";
import { DataTable, Pill, Empty, Loading, Seg, type Col } from "./ui";
import { get, post } from "./api";
import { useAsk } from "./Ask";

type UnblockReq = {
  id: number; ip: string; incident_id: string; contact: string; reason: string;
  state: string; decided_by?: string; decided_at?: string; created_at: string;
  still_banned?: boolean;
};

/*
 * The queue of people asking to be let back in.
 *
 * Granting lifts the ban for real. A queue that records a decision without
 * acting on it is a queue that quietly does nothing, and the operator finds
 * out when the person writes again.
 */
export function Unblock() {
  const [why, setWhy] = useState<string | null>(null);
  const ask = useAsk();
  const [rows, setRows] = useState<UnblockReq[] | null>(null);
  const [state, setState] = useState("open");
  const [busy, setBusy] = useState(0);
  const [warn, setWarn] = useState("");

  const load = () => get<UnblockReq[]>(`/unblock-requests?state=${state}`)
    .then(setRows).catch(() => setRows([]));
  useEffect(() => { setRows(null); load(); }, [state]);

  async function decide(u: UnblockReq, d: "granted" | "refused") {
    if (d === "granted" && !await ask({
      title: `Lift the block on ${u.ip}?`, danger: true, confirm: "Lift it",
      body: "This removes the CrowdSec decision immediately." })) return;
    setBusy(u.id); setWarn("");
    try {
      const r = await post<{ ok: boolean; lifted: boolean; warning?: string }>(
        `/unblock-requests/${u.id}/decide`, { state: d });
      if (r.warning) setWarn(r.warning);
      load();
    } catch (e) {
      setWarn(String(e));
    } finally { setBusy(0); }
  }

  if (!rows) return <Loading />;

  const cols: Col<UnblockReq>[] = [
    { key: "ip", head: "address", width: "190px",
      cell: (u) => (<>
        <div className="pri"><IP value={u.ip} /></div>
        <div className="sec">
          {new Date(u.created_at).toLocaleString()}{" "}
          <button className="lnk" onClick={(e) => { e.stopPropagation(); setWhy(u.ip); }}>
            why banned?
          </button>
        </div>
      </>) },
    { key: "who", head: "who, and why",
      cell: (u) => (<>
        <div>{u.contact || <span className="sec">no contact given</span>}</div>
        {u.reason && <div className="sec">{u.reason}</div>}
        {u.incident_id && <Pill k="mute" nb>incident {u.incident_id}</Pill>}
      </>) },
    { key: "banned", head: "still blocked", width: "130px",
      cell: (u) => u.still_banned === undefined
        ? <span className="sec">not checked</span>
        : u.still_banned
          ? <Pill k="crit">yes</Pill>
          : <Pill k="ok">no longer</Pill> },
    { key: "act", head: "", width: "180px",
      cell: (u) => u.state !== "open"
        ? <span className="sec">{u.state}{u.decided_by ? ` by ${u.decided_by}` : ""}</span>
        : (<div className="row" style={{ gap: 6 }}>
            <button className="btn sm primary" disabled={busy === u.id}
                    onClick={(e) => { e.stopPropagation(); decide(u, "granted"); }}>
              {u.still_banned === false ? "Close" : "Unblock"}
            </button>
            <button className="btn sm" disabled={busy === u.id}
                    onClick={(e) => { e.stopPropagation(); decide(u, "refused"); }}>Refuse</button>
          </div>) },
  ];

  return (<>
    <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
      <div>
        <h2 style={{ margin: 0 }}>Unblock requests</h2>
        <div className="sec">People who say they were blocked by mistake</div>
      </div>
      <Seg value={state} set={setState}
           options={[{ v: "open", l: "Open" }, { v: "granted", l: "Granted" },
                     { v: "refused", l: "Refused" }, { v: "all", l: "All" }]} />
    </div>

    {warn && (
      <div className="banner b-warn"><span className="ic">!</span><div>{warn}</div></div>
    )}

    <DataTable rows={rows} cols={cols}
      empty={<Empty title={state === "open" ? "Nothing waiting" : "Nothing here"}>
        {state === "open"
          ? "Requests appear here when someone uses the form on the refusal page."
          : "No requests in this state."}
      </Empty>} />

    <p className="note" style={{ marginTop: 12 }}>
      <b>Unblock</b> removes the CrowdSec decision immediately. If the behaviour that caused the
      block continues, the address will be blocked again — this lifts the current decision, it does
      not add an exemption. For that, add the address to an allow list.
    </p>
    {why && <WhyBanned ip={why} onClose={() => setWhy(null)} />}
  </>);
}
