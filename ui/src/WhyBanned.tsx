import { useEffect, useState } from "react";
import { get } from "./api";
import { Drawer, Pill, Loading } from "./ui";
import { ExemptRule } from "./ExemptRule";

/** Why an address was banned.
 *
 *  A decision says an address is refused. It does not say what it did,
 *  and finding that out meant `cscli alerts inspect <id> -d` in a
 *  shell — the twenty minutes a false positive costs before anybody
 *  can decide anything about it.
 *
 *  The rule a CRS ban names is frequently not a verdict. 942100 is the
 *  most prolific false positive in the rule set, and an operator
 *  reading "SQL Injection Attack Detected" without that context will
 *  reasonably conclude they were attacked.
 */
type Rule = { id: string; name?: string; note?: string };
type Alert = {
  id: number; created_at: string; scenario: string; message: string;
  source_ip: string; source_as?: string; source_cc?: string;
  events_count: number; uri?: string; method?: string; host?: string;
  rules?: Rule[];
};
type Why = { ip: string; alerts: Alert[]; note?: string };

export function WhyBanned({ ip, onClose, onExempt }: {
  ip: string;
  onClose: () => void;
  onExempt?: (a: Alert, r: Rule) => void;
}) {
  const [d, setD] = useState<Why | null>(null);
  // The decision the whole view exists to support.
  const [exempt, setExempt] = useState<{ a: Alert; r: Rule } | null>(null);
  useEffect(() => {
    get<Why>(`/crowdsec/why?ip=${encodeURIComponent(ip)}`)
      .then(setD).catch(() => setD({ ip, alerts: [], note: "Could not ask the local API." }));
  }, [ip]);

  return (
    <Drawer title={`Why ${ip} was banned`} onClose={onClose} fit>
      {!d ? <Loading rows={3} /> : d.note ? (
        <p className="state">{d.note}</p>
      ) : d.alerts.length === 0 ? (
        <p className="state">
          No alert here explains this address. A ban can also arrive from the
          community blocklist or a subscribed list, in which case the reason
          lives with whoever published it rather than with this engine.
        </p>
      ) : d.alerts.map((a) => (
        <section className="updrel" key={a.id}>
          <header>
            <strong>{a.scenario || "alert"}</strong>
            <span className="updwhen">{a.created_at.replace("T", " ").slice(0, 16)}</span>
            {a.events_count > 1 && <Pill k="info" nb>{a.events_count} events</Pill>}
          </header>

          {(a.host || a.uri) && (
            <p className="hint" style={{ margin: "0 0 8px" }}>
              {a.method && <span className="mono">{a.method} </span>}
              {a.host && <b className="mono">{a.host}</b>}
              <span className="mono">{a.uri}</span>
            </p>)}

          {(a.source_as || a.source_cc) && (
            <p className="hint" style={{ margin: "0 0 8px" }}>
              Source: {a.source_as}{a.source_cc ? ` · ${a.source_cc}` : ""}
              {/* Worth saying: a consumer ISP is a different story from a
                  hosting range, and it is the first thing that marks a
                  ban as probably wrong. */}
            </p>)}

          {a.rules?.length ? (
            <div>
              {a.rules.map((r) => (
                <div className="mixrow" key={r.id}>
                  <span className="nm mono">{r.id}</span>
                  <span className="sub">{r.name || "—"}</span>
                  {r.note && <span className="sub" style={{ flexBasis: "100%" }}>{r.note}</span>}
                  <button className="btn sm"
                    onClick={() => (onExempt ? onExempt(a, r) : setExempt({ a, r }))}>
                    Exempt this rule here
                  </button>
                </div>))}
            </div>
          ) : (
            <p className="hint" style={{ margin: 0 }}>
              This alert records no rule ids — it came from a scenario rather
              than the inspection engine.
            </p>)}

          {a.message && <p className="hint" style={{ margin: "8px 0 0" }}>{a.message}</p>}
        </section>))}
      {exempt && (
        <ExemptRule
          ruleID={exempt.r.id} ruleName={exempt.r.name}
          host={exempt.a.host} uri={exempt.a.uri} alertID={exempt.a.id}
          onClose={() => setExempt(null)} />)}
    </Drawer>
  );
}
