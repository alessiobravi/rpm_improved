import { Fragment, useEffect, useState } from "react";
import { Drawer, Pill, Loading, profileTone } from "./ui";
import { post, get, type BackendHealth, type HostDetail, type Placement, type HostHealth, type Protection, type WAFEvent, type Attempt, type Cert, type HistoryEvent } from "./api";

/* One page for one site.
 *
 * The panel could already show every one of these facts, each on a different
 * screen. That is fine until something is wrong, when the question is never
 * "what is this host's WAF mode" but "why is this site misbehaving" -- and
 * answering that by visiting six screens and holding them in your head is
 * how things get missed. */

const Row = ({ k, children }: { k: string; children: React.ReactNode }) => (
  <div className="kv"><span className="k">{k}</span><span className="v">{children}</span></div>
);

/** An audit action in words. Anything unrecognised falls back to the
 *  raw action rather than being dropped — a history that silently
 *  omits what it does not recognise is worse than one that is blunt. */
const SAID: Record<string, string> = {
  "host.create": "Created",
  "host.update": "Settings changed",
  "host.delete": "Deleted",
  "certificate.request": "Certificate requested",
  "certificate.renew": "Certificate renewed",
  "certificate.upload": "Certificate uploaded",
  "certificate.delete": "Certificate removed",
  "import.npm": "Imported from NginxProxyManager",
};
const KIND_TONE: Record<string, string> = {
  certificate: "ok", protection: "warn", lifecycle: "ok", config: "",
};

const FLOW_ICON: Record<string, React.ReactNode> = {
  internet: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"><circle cx="8" cy="8" r="6.1"/><path d="M1.9 8h12.2"/><path d="M8 1.9a10 10 0 0 1 0 12.2"/><path d="M8 1.9a10 10 0 0 0 0 12.2"/></svg>,
  tls: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="7" width="10" height="6.4" rx="1.4"/><path d="M5.4 7V5.2a2.6 2.6 0 0 1 5.2 0V7"/></svg>,
  mtls: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><circle cx="6" cy="5.6" r="2.4"/><path d="M2.2 13.4c.4-2.4 1.9-3.6 3.8-3.6s3.4 1.2 3.8 3.6"/><path d="M11.4 7.6l1.4 1.4 2.2-2.2"/></svg>,
  crowdsec: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><path d="M8 1.9 13.4 4v4c0 3-2.3 5.1-5.4 6.1C4.9 13.1 2.6 11 2.6 8V4z"/><path d="M5.9 8.1 7.4 9.6l2.8-3"/></svg>,
  geo: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"><circle cx="8" cy="8" r="6.1"/><ellipse cx="8" cy="8" rx="2.6" ry="6.1"/><path d="M2.2 6h11.6"/><path d="M2.2 10h11.6"/></svg>,
  maint: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><path d="M10.4 2.6a3.6 3.6 0 0 0-4.6 4.6L2.4 10.6a1.5 1.5 0 0 0 2.1 2.1l3.4-3.4a3.6 3.6 0 0 0 4.6-4.6L10.8 6.4 9.1 4.7z"/></svg>,
  access: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><circle cx="5.6" cy="8" r="2.9"/><path d="M8.5 8H14"/><path d="M11.6 8v2.4"/></svg>,
  shaping: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"><path d="M2.4 4.2h11.2"/><path d="M4.4 8h7.2"/><path d="M6.4 11.8h3.2"/></svg>,
  waf: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><path d="M8 1.9 13.4 4v4c0 3-2.3 5.1-5.4 6.1C4.9 13.1 2.6 11 2.6 8V4z"/><path d="M8 5.6v3"/><path d="M8 10.6v.1"/></svg>,
  cache: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><ellipse cx="8" cy="4.2" rx="5.2" ry="2.1"/><path d="M2.8 4.2v7.6c0 1.1 2.3 2 5.2 2s5.2-.9 5.2-2V4.2"/><path d="M2.8 8c0 1.1 2.3 2 5.2 2s5.2-.9 5.2-2"/></svg>,
  pool: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><rect x="2" y="2.6" width="12" height="4" rx="1.2"/><rect x="2" y="9.4" width="12" height="4" rx="1.2"/><path d="M8 6.6v2.8"/></svg>,
  generic: <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6"><circle cx="8" cy="8" r="5.6"/></svg>,
};

const ICONS: Record<string, React.ReactNode> = {
  serving: <><path d="M2 4.6h12v3.2H2z" /><path d="M2 9.6h12v3.2H2z" /><path d="M4.4 6.2v.1" /><path d="M4.4 11.2v.1" /></>,
  protection: <path d="M8 1.9 13.4 4v4c0 3-2.3 5.1-5.4 6.1C4.9 13.1 2.6 11 2.6 8V4z" />,
  tls: <><rect x="3" y="7" width="10" height="6.4" rx="1.4" /><path d="M5.4 7V5.2a2.6 2.6 0 0 1 5.2 0V7" /></>,
  attacks: <><path d="M8 1.8 15 14H1z" /><path d="M8 6.2v3.4" /><path d="M8 11.5v.1" /></>,
  history: <><circle cx="8" cy="8" r="6" /><path d="M8 4.6V8l2.4 1.6" /></>,
  flow: <><path d="M2.2 8h3.2" /><path d="M10.6 8h3.2" /><circle cx="8" cy="8" r="2.6" />
    <path d="M8 2.2v2.6" /><path d="M8 11.2v2.6" /></>,
};

/** One group of facts, in its own card.
 *
 *  Everything about a site used to arrive as one unbroken column of
 *  label/value pairs. Correct, and hard to find anything in — the eye
 *  has nothing to land on between "listening" and "countries". The
 *  sections were already there as headings; they are containers now.
 *
 *  `i` staggers the reveal so the page assembles in reading order
 *  rather than appearing all at once. It is 40ms a section and it is
 *  over in a third of a second; reduced-motion skips it entirely. */
const Section = ({ icon, title, note, i, children }: {
  icon: keyof typeof ICONS; title: string; note?: React.ReactNode;
  i: number; children: React.ReactNode;
}) => (
  <section className="dsec reveal" style={{ animationDelay: `${i * 40}ms` }}>
    <div className="hd">
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7"
        strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{ICONS[icon]}</svg>
      {title}
      {note && <span className="note">{note}</span>}
    </div>
    {children}
  </section>
);

export function SiteDetail({ hostID, health, protection, onClose, onEdit }: {
  hostID: number; health: HostHealth[]; protection: Protection[];
  onClose: () => void; onEdit: () => void;
}) {
  const [backends, setBackends] = useState<BackendHealth[]>([]);
  const [purging, setPurging] = useState(false);
  const [purged, setPurged] = useState("");
  const [h, setH] = useState<HostDetail | null>(null);
  const [places, setPlaces] = useState<Placement[]>([]);
  const [events, setEvents] = useState<WAFEvent[]>([]);
  const [certAttempts, setCertAttempts] = useState<Attempt[]>([]);
  const [cert, setCert] = useState<Cert | null>(null);
  const [hist, setHist] = useState<HistoryEvent[]>([]);

  useEffect(() => {
    get<BackendHealth[]>(`/hosts/${hostID}/backends`).then(setBackends).catch(() => setBackends([]));
    get<HistoryEvent[]>(`/hosts/${hostID}/history?limit=12`).then(setHist).catch(() => setHist([]));
    get<HostDetail>(`/hosts/${hostID}`).then(async (d) => {
      setH(d);
      if (d.certificate_id) {
        get<Cert[]>("/certificates").then((cs) =>
          setCert(cs.find((c) => c.id === d.certificate_id) ?? null)).catch(() => {});
        get<Attempt[]>(`/certificates/${d.certificate_id}/attempts?limit=3`)
          .then(setCertAttempts).catch(() => {});
      }
    }).catch(() => {});
    get<Placement[]>(`/hosts/${hostID}/placements`).then(setPlaces).catch(() => {});
    get<WAFEvent[]>(`/events?host_id=${hostID}&limit=5`).then(setEvents).catch(() => {});
  }, [hostID]);

  if (!h) return <Drawer title="Loading…" onClose={onClose}><Loading rows={4} /></Drawer>;

  const hp = health.find((x) => x.proxy_host_id === hostID);
  const prot = protection.find((x) => x.host_id === hostID);
  const serving = places.filter((p) => p.in_dns).length;

  return (
    <Drawer title={h.domains[0]} onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>Close</button>
        <button className="btn primary" onClick={onEdit}>Edit this host</button>
      </>}>

      {/* Anything wrong goes first. A detail page that buries the problem
          under correct facts is a page people stop reading. */}
      {prot && !prot.agrees && !prot.unknown && (
        <div className="banner b-err"><span className="ic">!</span>
          <div><b>Not what it says.</b> Set to {prot.intended}, but the nodes report{" "}
            {Object.entries(prot.observed).map(([n, m]) => `${n}=${m}`).join(", ")}.</div></div>
      )}
      {hp?.backend_ok === false && (
        <div className="banner b-err"><span className="ic">!</span>
          <div><b>The backend is not answering.</b> {hp.backend_detail}</div></div>
      )}
      {hp && ["elsewhere", "partial"].includes(hp.dns_state) && (
        <div className="banner b-err"><span className="ic">!</span>
          <div><b>DNS: {hp.dns_state}.</b> {hp.dns_detail}
            {hp.dns_resolved.length > 0 && <> Resolves to <span className="mono">{hp.dns_resolved.join(", ")}</span>.</>}
          </div></div>
      )}
      {/* Observations, not findings. Each is something any visitor could
          see, which is precisely why it is worth knowing it is visible. */}
      {(hp?.tech_notable?.length ?? 0) > 0 && (
        <div className="banner b-warn"><span className="ic">!</span>
          <div><b>Worth a look.</b> {hp!.tech_notable.join(". ")}.
            {" "}Anyone visiting this backend directly can see the same thing.</div></div>
      )}
      {h.maintenance && (
        <div className="banner b-info"><span className="ic">i</span>
          <div><b>Paused for maintenance.</b> Visitors get a holding page; the allowlist still gets through.</div></div>
      )}
      {!h.enabled && (
        <div className="banner b-info"><span className="ic">i</span>
          <div><b>Disabled.</b> This host is not rendered at all, so nothing answers for it.</div></div>
      )}

      {/* The pool, always — a pool of one is still the pool, and hiding
          it meant the commonest case reported nothing at all. It names
          itself, says how it chooses, and gives every member's scheme,
          address, port, weight, role and last check. */}
        <Section icon="pool" title="Backend router" i={0}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
            <span className="sec mono">{`host-${h.id}`} · {h.scheme}</span>
          <span className="sec">
            {backends.length === 1 ? "one backend — nothing to balance"
              : h.balance_method === "sticky" ? "sticky — a session keeps its backend"
              : h.balance_method === "ip_hash" ? "by client address"
              : h.balance_method === "least_conn" ? "fewest connections"
              : "round robin, by weight"}
          </span>
        </div>

        <table className="tbl" style={{ marginTop: 8 }}>
          <thead><tr>
            <th>scheme</th><th>address</th><th>port</th>
            <th>share</th><th>role</th><th>last check</th>
          </tr></thead>
          <tbody>
            {backends.map((b) => (
              <tr key={b.id}>
                <td className="mono dim">{h.scheme}</td>
                <td className="mono" title={hp?.tech_at
                  ? (backends.length > 1
                      ? "Only one member is probed, so what the backend looks like describes "
                        + "whichever answered that request \u2014 see the panel above."
                      : [hp.tech_server && "server " + hp.tech_server, ...(hp.tech_detected || [])]
                          .filter(Boolean).join(", ") + " \u2014 read " + hp.tech_at)
                  : undefined}>{b.host}</td>
                <td className="mono dim">{b.port}</td>
                <td>{b.backup
                  ? <span className="sec">—</span>
                  : backends.filter((x) => !x.backup).length === 1
                    ? <span className="sec">all of it</span>
                    : <>{Math.round((b.weight / Math.max(1, backends.filter((x) => !x.backup)
                        .reduce((a, x) => a + x.weight, 0))) * 100)}%
                      <span className="sec"> · weight {b.weight}</span></>}</td>
                <td>{b.down ? <Pill k="mute">taken out</Pill>
                     : b.backup ? <Pill k="mute">backup</Pill> : <Pill k="ok">serving</Pill>}</td>
                <td>{b.ok === null ? <span className="sec">not checked yet</span>
                     : b.ok ? <Pill k="ok">up{b.ms != null ? ` · ${b.ms} ms` : ""}</Pill>
                     : <Pill k="crit">down{b.detail ? ` · ${b.detail}` : ""}</Pill>}</td>
              </tr>
            ))}
          </tbody>
        </table>

        <div className="row" style={{ gap: 18, marginTop: 9, flexWrap: "wrap" }}>
          <span className="sec">Gives up after <b>{h.max_fails}</b> failure{h.max_fails === 1 ? "" : "s"},
            retries in <b>{h.fail_timeout_s}s</b></span>
          <span className="sec">Keeps <b>{h.keepalive}</b> idle connection{h.keepalive === 1 ? "" : "s"} open</span>
        </div>

        {backends.length === 1 && (
          <p className="note" style={{ marginTop: 8 }}>
            A single backend is a single point of failure: when it stops answering,
            the site returns 502. Add a second to this pool and requests move over
            on their own.
          </p>
        )}
        {backends.some((b) => b.ok === false && !b.backup) && (
          <p className="note" style={{ marginTop: 8 }}>
            A failing backend is skipped and the request retried on the next one, so visitors
            are still served — but the pool is smaller than it looks.
          </p>
        )}
        </Section>

      {h.cache_profile_id ? (
        <div className="card" style={{ padding: "13px 15px", marginTop: 12 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <b style={{ fontSize: 13 }}>Cache</b>
              <div className="sec">Stored copies live on each proxy separately.</div>
            </div>
            <button className="btn sm" disabled={purging} onClick={async () => {
              setPurging(true); setPurged("");
              try {
                const r = await post<{ ok: boolean; purged: number; nodes: any[] }>(
                  `/hosts/${h.id}/purge`, { path: "/*" });
                setPurged(r.ok
                  ? `Emptied on all ${r.nodes.length} proxies.`
                  : `Emptied on ${r.purged} of ${r.nodes.length}. ` +
                    r.nodes.filter((n: any) => !n.ok).map((n: any) => n.node).join(", ") +
                    " still hold a copy.");
              } catch (e) { setPurged(String(e)); }
              finally { setPurging(false); }
            }}>{purging ? "Purging…" : "Purge cache"}</button>
          </div>
          {purged && <p className="note" style={{ marginTop: 8 }}>{purged}</p>}
        </div>
      ) : null}

      {hp?.tech_at && (hp.tech_detected.length > 0 || hp.tech_server || hp.tech_title) && (
          <Section icon="serving" title="What the backend looks like" i={0}>
            <p className="note" style={{ marginTop: 0 }}>
              Read {hp.tech_at} from one ordinary request, not a scan — so it
              describes whichever backend answered that request, not every member
              of the pool.
            </p>
            {hp.tech_title && <div style={{ marginTop: 5 }}>{hp.tech_title}</div>}
            <div className="row" style={{ gap: 5, flexWrap: "wrap", marginTop: 7 }}>
              {hp.tech_detected.map((t) => <Pill key={t} k="mute" nb>{t}</Pill>)}
              {hp.tech_server && <Pill k="mute" nb>server {hp.tech_server}</Pill>}
              {hp.tech_powered && <Pill k="mute" nb>{hp.tech_powered}</Pill>}
            </div>
            <p className="note" style={{ marginTop: 9 }}>
              Useful for deciding which WAF exceptions a site needs, and for
              noticing when a backend starts serving something nobody expected.
            </p>
          </Section>
        )}

      <Section icon="serving" title="Serving" i={0}>
      <Row k="domains">{h.domains.join(", ")}</Row>
      <Row k="listening">
        <span className="mono">:{h.listen_port}</span>
        {h.certificate_id && <> · <span className="mono">:443</span> TLS</>}
      </Row>
      <Row k="proxies">
        {places.length === 0 ? <span className="mono">none</span> : (
          <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
            {places.map((p) => (
              <Pill key={p.id} k={p.drift ? "crit" : p.in_dns ? "ok" : "warn"}>
                {p.node_name}{p.in_dns ? "" : " · draining"}{p.drift ? " · changed" : ""}
              </Pill>
            ))}
          </div>
        )}
        {serving > 1 && <div className="sec" style={{ marginTop: 4 }}>
          load balanced across {serving} proxies</div>}
      </Row>
      <Row k="backends">
        {h.backends.map((b, i) => (
          <div key={i} className="mono">
            {b.host}:{b.port}
            {b.weight !== 1 && ` weight ${b.weight}`}
            {b.backup && " · backup only"}
            {b.down && " · out of rotation"}
          </div>
        ))}
        {h.backends.length > 1 && <div className="sec">{h.balance_method.replace("_", " ")}</div>}
      </Row>
      <Row k="backend health">
        {!hp || hp.backend_ok === null ? <span className="mono">not checked yet</span>
          : hp.backend_ok ? <Pill k="ok">{hp.backend_status} in {hp.backend_ms} ms</Pill>
          : <Pill k="crit">down</Pill>}
        {hp?.backend_at && <div className="sec">checked {hp.backend_at}</div>}
      </Row>
      <Row k="dns">
        {!hp?.dns_state ? <span className="mono">not checked yet</span> : (<>
          <Pill k={hp.dns_state === "ok" ? "ok" : hp.dns_state === "unknown" ? "mute" : "warn"}>
            {hp.dns_state}</Pill>
          {hp.dns_detail && <div className="sec">{hp.dns_detail}</div>}
        </>)}
      </Row>

      </Section>
      <Section icon="protection" title="Protection" i={1}>
      <Row k="profile">
        <Pill k={profileTone(h.waf_mode)}>{h.waf_profile_name || h.waf_mode || "none"}</Pill>
      </Row>
      <Row k="in force on the node">
        {!prot ? <span className="mono">unknown</span>
          : prot.unknown ? <Pill k="mute" nb>could not read the node</Pill>
          : <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
              {Object.entries(prot.observed).map(([n, m]) => (
                <Pill key={n} k={m === prot.intended ? "ok" : "crit"}>{n}: {m}</Pill>
              ))}
            </div>}
      </Row>
      <Row k="confidence">
        <span className="mono">{h.effective_confidence}</span>
        {h.min_confidence_override && <span className="sec"> overriding the profile</span>}
      </Row>
      <Row k="presets">
        {h.waf_presets.length === 0 ? <span className="mono">none</span>
          : h.waf_presets.map((p) => <Pill key={p} k="warn" nb>{p}</Pill>)}
      </Row>
      <Row k="access list">{h.access_list_name || <span className="mono">open to everyone</span>}</Row>
      <Row k="countries">
        {h.country_mode === "off" ? <span className="mono">not considered</span>
          : <>{h.country_mode === "allow" ? "only " : "blocking "}{h.countries.join(", ")}</>}
      </Row>

      </Section>
      <Section icon="tls" title="TLS" i={2}>
      <Row k="certificate">
        {!cert ? <span className="mono">none — plain HTTP</span> : (<>
          <div>{cert.nice_name}</div>
          <div className="sec">
            {cert.days_left != null && (cert.days_left < 0
              ? `expired ${-cert.days_left} days ago`
              : `${cert.days_left} days left`)} · {cert.issuer || cert.provider}
          </div>
        </>)}
      </Row>
      <Row k="behaviour">
        <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
          {h.ssl_forced && <Pill k="ok" nb>force SSL</Pill>}
          {h.http2_support && <Pill k="mute" nb>HTTP/2</Pill>}
          {h.hsts_enabled && <Pill k="warn" nb>HSTS{h.hsts_subdomains ? " + subdomains" : ""}</Pill>}
          {!h.ssl_forced && !h.hsts_enabled && <span className="mono">nothing enforced</span>}
        </div>
      </Row>
      {certAttempts.length > 0 && (
        <Row k="last issuance">
          <Pill k={certAttempts[0].ok ? "ok" : "crit"}>
            {certAttempts[0].ok ? "succeeded" : "failed"}</Pill>
          <div className="sec">{certAttempts[0].started_at}
            {certAttempts[0].error && ` — ${certAttempts[0].error.slice(0, 70)}`}</div>
        </Row>
      )}

      </Section>

      <Section icon="attacks" title="Recent attacks" i={3} note={events.length ? `${events.length} most recent` : undefined}>
      {events.length === 0 ? (
        <div className="kv"><span className="v" style={{ color: "var(--dim)" }}>
          Nothing recorded for this host.</span></div>
      ) : (
        /* A rail with a dot per event. Rows separated by rules said nothing
           about sequence; this says "most recent first" before a word is
           read, and the dot colour says whether it was stopped or watched. */
        <div className="tline">
          {events.map((e) => {
            const blocked = e.action === "Prevent";
            // The dot carries severity, not merely the outcome: five
            // identical green dots said only "these were blocked",
            // which is the one thing the word beside them already said.
            const sev = (e.severity || "").toLowerCase();
            const tone = sev.startsWith("crit") ? "s-crit"
              : sev.startsWith("high") ? "s-high"
              : sev.startsWith("med") ? "s-med" : "s-low";
            return (
              <div className={`ev clickable ${blocked ? "blocked" : "logged"} ${tone}`} key={e.id}
                role="button" tabIndex={0} title="Open this attack in the feed"
                onClick={() => {
                  // The incident id, not the row id: the feed matches on
                  // event_id, so passing the row number searched for an
                  // address that does not exist and found nothing.
                  const ref = e.event_id || e.source_ip;
                  location.hash = `attacks?q=${encodeURIComponent(ref)}`;
                }}
                onKeyDown={(k) => {
                  if (k.key === "Enter" || k.key === " ") {
                    k.preventDefault();
                    location.hash = `attacks?q=${encodeURIComponent(e.event_id || e.source_ip)}`;
                  }
                }}>
                <div className="hd">
                  <span className="what">{blocked ? "blocked" : "logged only"}</span>
                  <span className="when">{e.at}</span>
                </div>
                <div className="det">
                  {e.attack_type} from {e.source_ip}
                  {e.matched_location ? ` · ${e.matched_location} ${e.matched}` : ""}
                </div>
              </div>
            );
          })}
        </div>
      )}
      </Section>

      <Section icon="history" title="What changed" i={4}
        note={hist.length ? `last ${hist.length}` : undefined}>
        {hist.length === 0 ? (
          <div className="kv"><span className="v" style={{ color: "var(--dim)" }}>
            Nothing recorded for this host yet.</span></div>
        ) : (
          <div className="tline">
            {hist.map((e, n) => (
              <div className={`ev ${KIND_TONE[e.kind] || ""}`} key={n}>
                <div className="hd">
                  <span className="what">{SAID[e.action] || e.action}</span>
                  <span className="when">{e.at}</span>
                </div>
                <div className="det">
                  {e.actor}{e.detail ? ` · ${e.detail}` : ""}
                </div>
              </div>
            ))}
          </div>
        )}
      </Section>
    </Drawer>
  );
}
