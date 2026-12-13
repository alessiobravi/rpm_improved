import { useEffect, useState } from "react";
import { get, del } from "./api";
import { Sec, Pill, Empty } from "./ui";
import { notify } from "./Toasts";
import { useAsk } from "./Ask";

/** The holes somebody has deliberately made, and how old they are.
 *
 *  An exemption is a hole. The incident that produced this feature
 *  made a correct, narrow one — and a correct hole with nobody
 *  reviewing it is still a hole in a year. Each carries who, when,
 *  why, and a date by which somebody should look again.
 */
type Exemption = {
  id: number; rule_id: string; band: string; host: string;
  path_prefix: string; reason: string; created_by: string;
  created_at: string; review_after?: string; enabled: boolean; stale: boolean;
};

export function Exemptions() {
  const ask = useAsk();
  const [rows, setRows] = useState<Exemption[] | null>(null);
  const load = () => get<Exemption[]>("/crowdsec/exemptions").then(setRows).catch(() => setRows([]));
  useEffect(() => { void load(); }, []);
  if (rows === null || rows.length === 0) return null;

  const stale = rows.filter((r) => r.stale).length;
  return (<>
    {/* No count beside the heading. How many exemptions exist is not
        worth a glance; whether any are overdue is, and that is the
        only number here that asks somebody to do something. */}
    <Sec t="Rule exemptions" n={stale ? `${stale} due for review` : ""} />
    <div className="card geocard">
      {rows.map((x) => (
        <div className="mixrow" key={x.id}>
          <span className="nm mono">{x.rule_id}</span>
          <span className="sub">
            {x.host
              ? <b className="mono">{x.host}</b>
              : <Pill k="crit" nb>every host</Pill>}
            {x.path_prefix && <span className="mono"> {x.path_prefix}</span>}
          </span>
          <span className="sub">
            {x.band === "inband" ? "inline" : "out of band"}
            {x.reason ? ` · ${x.reason}` : ""}
          </span>
          {x.stale && <Pill k="warn" nb>review overdue</Pill>}
          <span className="sub">
            {x.created_by || "—"}
            {x.review_after && <> · review {x.review_after.slice(0, 10)}</>}
          </span>
          <button className="btn sm danger" onClick={async () => {
            if (!(await ask({
              title: `Remove the exemption on rule ${x.rule_id}?`,
              body: `${x.rule_id} will apply again on ${x.host || "every host"}`
                + `${x.path_prefix ? " under " + x.path_prefix : ""}. `
                + "If the traffic that tripped it is still legitimate, it will be refused again.",
              confirm: "Remove it",
            }))) return;
            try {
              await del(`/crowdsec/exemptions/${x.id}`);
              notify("ok", "Removed. CrowdSec picks it up within a few seconds.");
              void load();
            } catch (e: any) { notify("err", e.message); }
          }}>Remove</button>
        </div>))}
      <p className="hint" style={{ margin: "6px 10px 8px" }}>
        Each stops <b>one rule</b> firing where it says, and nothing else — every
        other rule, every other host and path, and IP banning all still apply.
        Written as a local config, so a CrowdSec hub upgrade cannot revert them.
      </p>
    </div>
  </>);
}

/** What happens when CrowdSec cannot be reached.
 *
 *  Stated rather than configurable, because it is already decided and
 *  the decision is visible in one line of crowdsec.js. Operators
 *  arriving from a stack that fails closed will assume this one does
 *  too, and find out during an outage.
 */
export function FailMode() {
  return (<>
    <Sec t="If CrowdSec stops answering" n="what the edge does" />
    <div className="card geocard">
      <div className="mixrow">
        <span className="nm">Requests are served</span>
        <span className="sub">
          The proxies keep the decisions they already have and stop receiving
          new ones. They never refuse traffic because a lookup failed.
        </span>
      </div>
      <p className="hint" style={{ margin: "6px 10px 8px" }}>
        So a CrowdSec outage costs IP protection, not availability — the WAF,
        access lists, country rules and everything else still apply.
        <b> This differs from stacks that fail closed</b>, where the same outage
        refuses every request on every site until CrowdSec is back. That is a
        deliberate choice here, not a default nobody looked at.
      </p>
    </div>
  </>);
}
