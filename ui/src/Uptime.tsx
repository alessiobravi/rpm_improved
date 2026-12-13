import { useEffect, useState } from "react";
import { Pill, Empty, Loading } from "./ui";
import { get } from "./api";

type UptimeDay = {
  day: string; samples: number; failures: number;
  percent: number | null; avg_ms: number | null;
};
type Outage = {
  host_id: number; domain: string; started_at: string; ended_at?: string;
  minutes: number; ongoing: boolean; detail: string;
};

/*
 * Uptime.
 *
 * A percentage says how much, an outage list says when. Both, because
 * "99.2% last week" and "down for 80 minutes on Tuesday morning" are the
 * same fact and only the second one can be acted on.
 */
export function Uptime({ hostID }: { hostID?: number }) {
  const [days, setDays] = useState<UptimeDay[] | null>(null);
  const [outs, setOuts] = useState<Outage[] | null>(null);
  const [window, setWindow] = useState(30);

  useEffect(() => {
    const q = hostID ? `&host=${hostID}` : "";
    get<{ days: UptimeDay[] }>(`/uptime?days=${window}${q}`)
      .then((r) => setDays(r.days)).catch(() => setDays([]));
    get<Outage[]>(`/outages?days=${window}`).then(setOuts).catch(() => setOuts([]));
  }, [window, hostID]);

  if (!days) return <Loading />;

  const sampled = days.filter((d) => d.samples > 0);
  const totalS = sampled.reduce((a, d) => a + d.samples, 0);
  const totalF = sampled.reduce((a, d) => a + d.failures, 0);
  const overall = totalS > 0 ? ((totalS - totalF) * 100) / totalS : null;

  const shown = hostID ? (outs ?? []).filter((o) => o.host_id === hostID) : (outs ?? []);

  return (<>
    <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
      <div>
        <h2 style={{ margin: 0 }}>Uptime</h2>
        <div className="sec">Measured from the proxy, every two minutes</div>
      </div>
      <div className="row" style={{ gap: 9 }}>
        <div className="seg">
          {[7, 30, 90].map((d) => (
            <button key={d} className={window === d ? "on" : ""} onClick={() => setWindow(d)}>{d}d</button>
          ))}
        </div>
        <a className="btn sm primary" href={`/api/v1/usage.csv?days=${window}`} download>
          Export CSV
        </a>
      </div>
    </div>

    <div className="card" style={{ padding: 16 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
        <div>
          <div style={{ fontSize: 30, fontWeight: 600, letterSpacing: "-.02em" }}>
            {overall === null ? "—" : `${overall.toFixed(2)}%`}
          </div>
          <div className="sec">
            {totalS === 0
              ? "nothing sampled yet"
              : `${totalS.toLocaleString()} checks, ${totalF.toLocaleString()} failed`}
          </div>
        </div>
        {shown.some((o) => o.ongoing) && <Pill k="crit">an outage is ongoing</Pill>}
      </div>

      {/* One cell per day. Grey is a day with no samples, which is not the
          same as a day at 100% and is never drawn as one. */}
      <div style={{ display: "flex", gap: 2, marginTop: 14, height: 34 }}>
        {days.map((d) => (
          <div key={d.day} style={{ flex: 1, minWidth: 0, borderRadius: 2,
                 background: d.percent === null ? "var(--rule)"
                   : d.percent >= 99.9 ? "var(--ok)"
                   : d.percent >= 95 ? "var(--warn)" : "var(--crit)",
                 opacity: d.percent === null ? .5 : 1 }}
               title={d.percent === null
                 ? `${d.day}\nnot sampled`
                 : `${d.day}\n${d.percent.toFixed(2)}% of ${d.samples} checks` +
                   (d.avg_ms !== null ? `\n${d.avg_ms} ms average` : "")} />
        ))}
      </div>
      <div className="row" style={{ justifyContent: "space-between", marginTop: 7 }}>
        <span className="mono">{days[0]?.day}</span>
        <span className="mono">{days[days.length - 1]?.day}</span>
      </div>
    </div>

    <h3 style={{ margin: "20px 0 9px", fontSize: 14 }}>Outages</h3>
    {shown.length === 0
      ? <Empty title="No outages recorded">
          Nothing has failed a check in this window.
        </Empty>
      : <div className="card">
          <table className="tbl">
            <thead><tr><th>host</th><th>began</th><th>lasted</th><th>what the check saw</th></tr></thead>
            <tbody>
              {shown.map((o, i) => (
                <tr key={i}>
                  <td className="mono">{o.domain}</td>
                  <td className="mono">{new Date(o.started_at).toLocaleString()}</td>
                  <td>{o.ongoing
                    ? <Pill k="crit">ongoing · {fmtMinutes(o.minutes)}</Pill>
                    : fmtMinutes(o.minutes)}</td>
                  <td className="sec">{o.detail || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>}

    <p className="note" style={{ marginTop: 12 }}>
      These checks run from the proxy, so they measure what the proxy can reach — not what a
      visitor on the internet can. A host can be green here and unreachable from outside if DNS
      or a firewall in front is wrong.
    </p>
  </>);
}

function fmtMinutes(m: number): string {
  if (m < 1) return "under a minute";
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60), r = m % 60;
  if (h < 24) return r ? `${h}h ${r}m` : `${h}h`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}
