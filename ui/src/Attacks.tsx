import { useCallback, useEffect, useMemo, useState } from "react";
import { IP } from "./AddressCard";
import { flag, countryName } from "./countries";
import { useAutoReload, AutoReloadToggle } from "./AutoReload";
import { DataTable, Pill, Sec, Empty, Loading, type Col , ScrollBox} from "./ui";
import { get, type WAFEvent, type Daily, type Host } from "./api";
import { EventDetail } from "./Exceptions";

/* A small inline chart. A charting library for two series is weight the page
   does not need, and bars are the honest shape here: these are counts per
   day, not a continuous signal that can be interpolated between points. */
function Trend({ daily }: { daily: Daily }) {
  const days = daily.days;
  const changes = new Map(daily.changes.map((c) => [c.day, c]));
  const max = Math.max(1, ...days.map((d) => d.blocked + d.detected));
  const total = days.reduce((a, d) => a + d.blocked + d.detected, 0);

  if (total === 0) {
    return (
      <Empty title="No attacks recorded yet">
        Either nothing has been tried, or events are not reaching the control plane.
        Check <span className="mono">RPM_EVENTS_TARGET</span> is set and apply.
      </Empty>
    );
  }

  return (
    <div className="card">
      <div style={{ display: "flex", alignItems: "flex-end", gap: 2, height: 132 }}>
        {days.map((d) => {
          const h = ((d.blocked + d.detected) / max) * 100;
          const bh = (d.blocked + d.detected) > 0 ? (d.blocked / (d.blocked + d.detected)) * 100 : 0;
          const change = changes.get(d.day);
          return (
            <div key={d.day} style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column",
                                      justifyContent: "flex-end", height: "100%", position: "relative" }}
                 title={`${d.day}\n${d.blocked} blocked, ${d.detected} detected only` +
                        (change ? `\n${change.count} change(s): ${change.message}` : "")}>
              {change && (
                /* Where configuration changed. Without it a rise or a fall
                   invites a story and none of them can be checked. */
                <div style={{ position: "absolute", top: 0, left: "50%", width: 1, height: "100%",
                              background: "var(--accent)", opacity: .45 }} />
              )}
              <div style={{ height: `${Math.max(h, total > 0 ? 1.5 : 0)}%`, background: "var(--warn)",
                            borderRadius: "2px 2px 0 0", position: "relative", overflow: "hidden" }}>
                <div style={{ position: "absolute", inset: `${100 - bh}% 0 0 0`, background: "var(--accent)" }} />
              </div>
            </div>
          );
        })}
      </div>
      {/* The rate, where it exists. Counts alone cannot tell a successful
          tuning change from a quiet week; this can. */}
      {days.some((d) => d.per_1000 !== null) && (
        <div style={{ display: "flex", alignItems: "flex-end", gap: 2, height: 46, marginTop: 10 }}>
          {days.map((d) => {
            const maxRate = Math.max(...days.map((x) => x.per_1000 ?? 0), 0.001);
            const h = ((d.per_1000 ?? 0) / maxRate) * 100;
            return (
              <div key={d.day} style={{ flex: 1, minWidth: 0, display: "flex",
                                        flexDirection: "column", justifyContent: "flex-end", height: "100%" }}
                   title={d.per_1000 === null
                     ? `${d.day}\n${d.requests} requests — too few to rate`
                     : `${d.day}\n${d.per_1000.toFixed(1)} attacks per 1000 of ${d.requests} requests`}>
                <div style={{ height: `${Math.max(h, d.per_1000 ? 2 : 0)}%`,
                              background: d.per_1000 === null ? "var(--rule-2)" : "var(--navy)",
                              borderRadius: "2px 2px 0 0", opacity: d.per_1000 === null ? .35 : 1 }} />
              </div>
            );
          })}
        </div>
      )}
      <div className="row" style={{ marginTop: 11, justifyContent: "space-between" }}>
        <span className="mono">{days[0]?.day}</span>
        <span className="row" style={{ gap: 14 }}>
          <span className="mono"><span style={{ color: "var(--accent)" }}>■</span> blocked</span>
          <span className="mono"><span style={{ color: "var(--warn)" }}>■</span> detected only</span>
          <span className="mono"><span style={{ color: "var(--navy)" }}>■</span> per 1000 requests</span>
          <span className="mono"><span style={{ color: "var(--accent)", opacity: .45 }}>│</span> a change was applied</span>
        </span>
        <span className="mono">{days[days.length - 1]?.day}</span>
      </div>
    </div>
  );
}

/* Did the change help? Compares the window before each change day with the
   window after it. This is the question nobody measures, and the reason the
   daily counts are stored rather than only streamed. */
function Effect({ daily }: { daily: Daily }) {
  const rows = useMemo(() => {
    const idx = new Map(daily.days.map((d, i) => [d.day, i]));
    return daily.changes.map((c) => {
      const i = idx.get(c.day);
      if (i === undefined) return null;
      const win = 7;
      const sum = (from: number, to: number) =>
        daily.days.slice(Math.max(0, from), Math.max(0, to))
          .reduce((a, d) => a + d.blocked + d.detected, 0);
      const before = sum(i - win, i);
      const after = sum(i + 1, i + 1 + win);
      const daysAfter = Math.min(win, daily.days.length - i - 1);
      return { ...c, before, after, daysAfter };
    }).filter(Boolean) as Array<typeof daily.changes[0] & { before: number; after: number; daysAfter: number }>;
  }, [daily]);

  const settled = rows.filter((r) => r.daysAfter >= 7);
  const waiting = rows.filter((r) => r.daysAfter < 7).length;
  // Nothing to compare yet is a sentence, not a table of zeroes.
  if (!settled.length) {
    if (!rows.length) return null;
    return (<>
      <Sec t="Attacks before and after each change" />
      <p className="state">
        {waiting === 1 ? "One change is" : `${waiting} changes are`} too recent to
        compare. Each needs seven full days after it before the attack volume
        either side means anything; until then the figure would only say how
        little time has passed.
      </p>
    </>);
  }

  return (<>
    <Sec t="Attacks before and after each change"
      n={waiting ? `${waiting} too recent to compare` : undefined} />
    <div className="dtwrap">
      <table className="dt">
        <thead><tr><th>when</th><th>change</th><th>7 days before</th><th>7 days after</th><th>effect</th></tr></thead>
        <tbody>
          {settled.slice(-8).reverse().map((r) => {
            const delta = r.after - r.before;
            return (
              <tr key={r.day}>
                <td className="mono">{r.day}</td>
                <td>{r.message || `${r.count} change(s)`}</td>
                <td className="num mono">{r.before}</td>
                <td className="num mono">{r.after}</td>
                <td>
                  {delta === 0 ? <Pill k="mute" nb>no change</Pill>
                    : delta < 0 ? <Pill k="ok">{delta} fewer</Pill>
                    : <Pill k="warn">+{delta} more</Pill>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
    <p className="note">
      The <b>per-1000 rate</b> is what makes these comparable across weeks: a fall in the count alone
      can just as easily mean traffic fell. Days with fewer than 100 requests are left unrated —
      a rate computed from nine requests is noise wearing a decimal point.
    </p>
  </>);
}

export function Attacks({ hosts, onChanged, initialQuery }: {
  hosts: Host[] | null; onChanged: () => void; initialQuery?: string;
}) {
  const [events, setEvents] = useState<WAFEvent[] | null>(null);
  const [daily, setDaily] = useState<Daily | null>(null);
  const [hostID, setHostID] = useState<string>("");
  const [action, setAction] = useState<string>("");
  // High and above by default. A detect profile records every request
  // the engine finds faintly odd -- a single-page application makes
  // thousands, and they bury the handful that matter. The quieter
  // ones are one selection away; they are not what this screen is for.
  const [minSev, setMinSev] = useState<string>("High");
  // Arrives pre-filled when something linked here with an incident id.
  const [q, setQ] = useState(initialQuery ?? "");
  const [open, setOpen] = useState<WAFEvent | null>(null);

  // Named so it can be called on a timer as well as on a filter change.
  const load = useCallback(() => {
    const p = new URLSearchParams();
    if (hostID) p.set("host_id", hostID);
    if (action) p.set("action", action);
    if (minSev) p.set("min_severity", minSev);
    if (q.trim()) p.set(/^[0-9a-f-]{8,}$/i.test(q.trim()) ? "event_id" : "source_ip", q.trim());
    p.set("limit", "200");
    get<WAFEvent[]>(`/events?${p}`).then(setEvents).catch(() => setEvents([]));
    const d = new URLSearchParams({ days: "30" });
    if (hostID) d.set("host_id", hostID);
    get<Daily>(`/events/daily?${d}`).then(setDaily).catch(() => setDaily(null));
  }, [hostID, action, q, minSev]);

  useEffect(load, [load]);
  const auto = useAutoReload(load, [load]);

  const cols: Col<WAFEvent>[] = [
    { key: "at", head: "when", width: "150px", cell: (e) => <span className="mono">{e.at}</span> },
    { key: "action", head: "", width: "92px",
      cell: (e) => <Pill k={e.action === "Prevent" ? "acc" : "warn"}>
        {e.action === "Prevent" ? "blocked" : "logged"}</Pill> },
    { key: "host", head: "host", cell: (e) => (<>
        <div className="pri">{e.host || "—"}</div>
        <div className="sec">{e.method} {e.uri.slice(0, 60)}</div>
      </>) },
    // The address alone left "is this our Milan office, or a host in a
    // country we never serve?" to be answered by copying it somewhere
    // else. The map knew; the list, for the same events, did not.
    { key: "src", head: "from", width: "168px", cell: (e) => (<>
        <div><IP value={e.source_ip} /></div>
        {e.country && (
          <div className="sec geoline" title={countryName(e.country)}>
            <span className="flagico">{flag(e.country)}</span>
            {countryName(e.country)}
          </div>
        )}
      </>) },
    { key: "type", head: "what", width: "170px", cell: (e) => (<>
        <div>{e.attack_type || "—"}</div>
        {e.matched && <div className="sec">{e.matched.slice(0, 40)}</div>}
      </>) },
    { key: "node", head: "seen by", width: "100px", cell: (e) => <span className="mono">{e.node || "—"}</span> },
  ];

  return (<>
    {daily && <Trend daily={daily} />}
    {daily && <Effect daily={daily} />}

    <Sec t="Recent attacks">
      <AutoReloadToggle on={auto.on} setOn={auto.setOn} />
    </Sec>
    <div className="row filterbar" style={{ gap: 10, marginBottom: 13, flexWrap: "wrap" }}>
      <label className="srch" style={{ flex: 1, minWidth: 240, maxWidth: 360 }}>
        <svg viewBox="0 0 16 16" width="15" height="15" fill="none"
          stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"
          strokeLinejoin="round" aria-hidden="true">
          <circle cx="7" cy="7" r="4.6" /><path d="M10.4 10.4 14 14" />
        </svg>
        <input value={q} onChange={(e) => setQ(e.target.value)}
          placeholder="An address, or an incident id from a block page…" />
      </label>
      <select className="sel" value={hostID} onChange={(e) => setHostID(e.target.value)}>
          <option value="">every host</option>
          {(hosts ?? []).map((h) => <option key={h.id} value={h.id}>{h.domains[0]}</option>)}
        </select>
      <select className="sel" value={minSev} onChange={(e) => setMinSev(e.target.value)}
          title="In detect mode the engine records anything it finds faintly odd. This decides what the screen shows.">
          <option value="High">high and critical</option>
          <option value="Critical">critical only</option>
          <option value="Medium">medium and above</option>
          <option value="">everything recorded</option>
        </select>
      <select className="sel" value={action} onChange={(e) => setAction(e.target.value)}>
          <option value="">blocked and logged</option>
          <option value="Prevent">blocked only</option>
          <option value="Detect">logged only</option>
        </select>
    </div>
    {events === null ? <Loading rows={5} /> : (
      <ScrollBox>
        <DataTable rows={events} cols={cols} onRow={(e) => setOpen(e)}
          empty={<Empty title="Nothing matches">
            {q ? "No event with that address or incident id." : "No attacks recorded in this window."}
          </Empty>} />
      </ScrollBox>
    )}
    {open && <EventDetail event={open} hosts={hosts ?? []}
      onClose={() => setOpen(null)} onChanged={onChanged} />}
    <p className="note">
      Open any row for the payload, the rule that applied, and a one-click exception if it turned out to
      be legitimate traffic. An incident id can be pasted into the search above. It is the one thing a
      visitor who was wrongly blocked can quote back to you.
    </p>
  </>);
}
