import { useEffect, useMemo, useRef, useState } from "react";
import { IP } from "./AddressCard";
import { get, type WAFEvent, type Host } from "./api";
import { useAutoReload, AutoReloadToggle } from "./AutoReload";
import { EventDetail } from "./Exceptions";
import { Sec, Pill, Loading, ScrollBox } from "./ui";
import { Help } from "./Tip";
import { CENTROID, countryName, flag } from "./countries";
import { WORLD } from "./world";

type Country = { country: string; blocked: number; detected: number; sources: number };
type Geo = { ready: boolean; hours: number; countries: Country[]; unplaced: number; note?: string };
type HostOpt = { id: number; domain: string; count: number };
type Live = {
  at: string; host: string; source_ip: string; action: string;
  attack_type: string; severity: string; uri: string; event_id: string; matched: string;
  country?: string;
};

/* Equirectangular, matching the projection the outlines were
   generated in. Natural Earth 1:110m, public domain. */
const W = 1000, H = 500;
const px = (lon: number) => ((lon + 180) / 360) * W;
const py = (lat: number) => ((90 - lat) / 180) * H;

export function LiveAttacks({ initialHost }: { initialHost?: string }) {
  const [geo, setGeo] = useState<Geo | null>(null);
  const [hosts, setHosts] = useState<HostOpt[]>([]);
  const [host, setHost] = useState(initialHost || "all");
  const [hours, setHours] = useState(24);
  const [feed, setFeed] = useState<Live[]>([]);
  const [paused, setPaused] = useState(false);
  /* The map showed an attack and then had nothing to say about it. The
     Attacks screen opens the payload, the rule that matched and a
     one-click exception for a false positive; a row here is the same
     event, so it opens the same thing. The feed carries only what the
     map needs to draw, so the full event is fetched by its id. */
  const [open, setOpen] = useState<WAFEvent | null>(null);
  const [opening, setOpening] = useState<string | null>(null);
  const [full, setFull] = useState<Host[]>([]);

  async function openEvent(eventID: string) {
    if (!eventID || opening) return;
    setOpening(eventID);
    try {
      const [ev, hs] = await Promise.all([
        get<WAFEvent[]>(`/events?event_id=${encodeURIComponent(eventID)}&limit=1&internal=true`),
        full.length ? Promise.resolve(full) : get<Host[]>("/hosts"),
      ]);
      if (!full.length) setFull(hs);
      if (ev && ev.length) setOpen(ev[0]);
    } catch { /* the toast from api.ts has already said so */ }
    finally { setOpening(null); }
  }
  // What the attacks are a fraction OF. A count of attacks with no
  // denominator cannot say whether a site is under attack or merely
  // busy: two hundred blocks against a million requests is noise,
  // against four hundred it is an incident.
  const [traffic, setTraffic] = useState<{ requests: number; blocked: number; detected: number } | null>(null);
  useEffect(() => {
    const read = () => get<{ days: any[] }>("/dashboard/trend?days=7").then((d) => {
      const days = d.days ?? [];
      const sum = (k: string) => days.reduce((a: number, x: any) => a + (Number(x[k]) || 0), 0);
      setTraffic({ requests: sum("requests"), blocked: sum("blocked"), detected: sum("detected") });
    }).catch(() => setTraffic(null));
    read();
    const t = setInterval(read, 60000);
    return () => clearInterval(t);
  }, []);
  // Zoom as a viewBox, not a CSS transform: strokes and hit areas
  // scale with it, and the arcs stay one pixel wide at any depth
  // because of vector-effect below.
  const [view, setView] = useState({ x: 0, y: 0, w: W, h: H });
  const [pick, setPick] = useState<string | null>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBy = (f: number, cx = view.x + view.w / 2, cy = view.y + view.h / 2) => {
    setView((v) => {
      const w = Math.min(W, Math.max(W / 14, v.w * f));
      const h = w * (H / W);
      return {
        w, h,
        x: Math.min(W - w, Math.max(0, cx - (cx - v.x) * (w / v.w))),
        y: Math.min(H - h, Math.max(0, cy - (cy - v.y) * (h / v.h))),
      };
    });
  };
  // Where the fleet is. Arcs converging on an arbitrary point are a
  // picture; converging on where the proxies actually are is a map.
  const [home, setHome] = useState<[number, number] | null>(null);
  const pausedRef = useRef(false);
  pausedRef.current = paused;

  const loadGeo = () => {
    get<Geo>(`/attacks/geo?hours=${hours}&host=${host}`).then(setGeo).catch(() => setGeo(null));
  };
  useEffect(loadGeo, [hours, host]);
  // The map counts a window that keeps moving, so its own numbers age
  // even while the live feed below it fills. Both follow the same
  // switch, so "live" means one thing on this screen.
  const auto = useAutoReload(loadGeo, [hours, host]);
  useEffect(() => { get<HostOpt[]>("/attacks/hosts").then(setHosts).catch(() => setHosts([])); }, []);
  useEffect(() => {
    get<{ lat: number | null; lon: number | null; country: string; source: string }>("/fleet/location")
      .then((l) => { if (l.lat != null && l.lon != null) setHome([l.lat, l.lon]); })
      .catch(() => {});
  }, []);

  // A tail shows the end of the file before it follows it. Without
  // this the feed sat empty next to a map full of attacks, which
  // reads as broken rather than as "nothing since you opened this".
  // Attacks, or everything the engine wrote down.
  //
  // A host in a detect profile records whatever it finds faintly odd,
  // which for this panel is its own API calls -- they arrived here as
  // a live tail of "attacks" that were nothing of the sort. High and
  // critical is what the engine was confident about, and that is the
  // default; the rest is one selection away and still recorded.
  const [onlyAttacks, setOnlyAttacks] = useState(true);
  const onlyAttacksRef = useRef(onlyAttacks);
  useEffect(() => { onlyAttacksRef.current = onlyAttacks; }, [onlyAttacks]);
  const bySeverity = (f: Live) =>
    !onlyAttacks || ['high', 'critical'].includes((f.severity || '').toLowerCase());
  useEffect(() => {
    get<Live[]>(`/events?limit=60${onlyAttacks ? "&min_severity=High" : ""}`)
      .then((rows) => setFeed(rows.filter((r) => !!r.source_ip)))
      .catch(() => {});
  }, []);

  // …then follows it. The stream carries every attack as it is stored.
  useEffect(() => {
    const es = new EventSource("/api/v1/stream");
    es.onmessage = (m) => {
      try {
        const env = JSON.parse(m.data);
        if (env.kind !== "attack" || pausedRef.current) return;
        const p: Live = env.payload;
        // The stream carries everything the engine recorded. Filtering
        // only the rendered list would leave the 300-row cap full of
        // detections nobody asked to see, pushing the real ones out.
        if (onlyAttacksRef.current &&
            !["high", "critical"].includes((p.severity || "").toLowerCase())) return;
        setFeed((f) => {
          // Capped: a scanner can produce thousands a minute, and a
          // browser holding all of them stops being a browser.
          const next = [p, ...f];
          return next.length > 300 ? next.slice(0, 300) : next;
        });
      } catch { /* a frame we do not understand is not worth a crash */ }
    };
    return () => es.close();
  }, []);

  // The map redraws from the server every half minute; the feed is
  // instant. Two different jobs: one is a tally, the other is a tail.
  useEffect(() => {
    const t = setInterval(loadGeo, 30000);
    return () => clearInterval(t);
  }, [hours, host]);

  const shown = useMemo(
    () => (host === "all" ? feed
      : feed.filter((f) => f.host === hosts.find((h) => String(h.id) === host)?.domain)),
    [feed, host, hosts]);

  const placed = (geo?.countries ?? []).filter((c) => CENTROID[c.country]);
  const byCC: Record<string, Country> = {};
  for (const c of geo?.countries ?? []) byCC[c.country] = c;
  const peak = Math.max(1, ...placed.map((c) => c.blocked + c.detected));
  // Everything converges on the fleet. Where it sits is not meaningful,
  // so it is drawn where the arcs read best rather than claimed as a
  // location.
  const hub = home
    ? { x: px(home[1]), y: py(home[0]) }
    : { x: W * 0.5, y: H * 0.42 };

  return (<>
    <div className="row filterbar" style={{ gap: 10, marginBottom: 13, flexWrap: "wrap", alignItems: "center" }}>
      <label className="sortwrap">Site
        <select className="sel" value={host} onChange={(e) => setHost(e.target.value)}>
          <option value="all">Every site</option>
          {hosts.map((h) => <option key={h.id} value={h.id}>{h.domain} ({h.count})</option>)}
        </select>
      </label>
      <label className="sortwrap">Window
        <select className="sel" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
          <option value={1}>Last hour</option>
          <option value={24}>Last 24 hours</option>
          <option value={168}>Last 7 days</option>
          <option value={720}>Last 30 days</option>
        </select>
      </label>
      <span style={{ flex: 1 }} />
      <button className={`selall${paused ? " on" : ""}`} onClick={() => setPaused((v) => !v)}>
        {paused ? "Paused — resume" : "Pause the feed"}
      </button>
    </div>

    {traffic && (
      <div className="card tstrip">
        <div><span className="k">requests served</span>
          <b className="v">{traffic.requests.toLocaleString()}</b>
          <span className="sub">last 7 days</span></div>
        <div><span className="k">refused</span>
          <b className="v crit">{traffic.blocked.toLocaleString()}</b>
          <span className="sub">stopped before the backend</span></div>
        <div><span className="k">recorded only</span>
          <b className="v warn">{traffic.detected.toLocaleString()}</b>
          <span className="sub">let through, written down</span></div>
        <div><span className="k">of all traffic</span>
          <b className="v">{traffic.requests
            ? `${((traffic.blocked + traffic.detected) / (traffic.requests + traffic.blocked + traffic.detected) * 100).toFixed(1)}%`
            : "—"}</b>
          <span className="sub">
            {traffic.requests ? "was an attack" : "no legitimate traffic counted yet"}</span></div>
      </div>)}

    <Sec t="Where it comes from"
      n={geo ? `${placed.length} countries` : undefined}>
      <AutoReloadToggle on={auto.on} setOn={auto.setOn} />
    </Sec>
    <div className="card" style={{ padding: 14, marginBottom: 20 }}>
      {!geo?.ready ? (
        <p className="hint" style={{ margin: 0 }}>
          {geo?.note ?? "Reading…"}
        </p>
      ) : placed.length === 0 ? (
        <p className="state" style={{ margin: 0 }}>
          Nothing placed on the map in this window.
          {geo.unplaced > 0 && ` ${geo.unplaced} attack${geo.unplaced === 1 ? "" : "s"} came from addresses the database does not place — a private range, usually.`}
        </p>
      ) : (<>
        <div className="amapwrap">
          <svg ref={svgRef} className="amap" viewBox={`${view.x} ${view.y} ${view.w} ${view.h}`}
            role="img" aria-label="Where attacks came from"
            onWheel={(e) => {
              e.preventDefault();
              const r = svgRef.current!.getBoundingClientRect();
              const cx = view.x + ((e.clientX - r.left) / r.width) * view.w;
              const cy = view.y + ((e.clientY - r.top) / r.height) * view.h;
              zoomBy(e.deltaY > 0 ? 1.18 : 1 / 1.18, cx, cy);
            }}
            onPointerDown={(e) => {
              drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
              (e.target as Element).setPointerCapture?.(e.pointerId);
            }}
            onPointerMove={(e) => {
              const d = drag.current; if (!d) return;
              const r = svgRef.current!.getBoundingClientRect();
              const nx = d.vx - ((e.clientX - d.x) / r.width) * view.w;
              const ny = d.vy - ((e.clientY - d.y) / r.height) * view.h;
              setView((v) => ({ ...v,
                x: Math.min(W - v.w, Math.max(0, nx)),
                y: Math.min(H - v.h, Math.max(0, ny)) }));
            }}
            onPointerUp={() => { drag.current = null; }}
            onPointerLeave={() => { drag.current = null; }}>

            {/* Every country, so a mark lands on real ground. Ones that
                attacked are filled by what happened to their traffic. */}
            {Object.entries(WORLD).map(([cc, g]) => {
              const hit = byCC[cc];
              const cls = !hit ? "c" : hit.blocked >= hit.detected ? "c on blocked" : "c on detected";
              return (
                <path key={cc} d={g.d} className={pick === cc ? cls + " picked" : cls}
                  onClick={(e) => { e.stopPropagation(); if (hit) setPick(pick === cc ? null : cc); }}>
                  <title>{hit
                    ? `${g.n} — ${hit.blocked} blocked, ${hit.detected} recorded only, from ${hit.sources} address${hit.sources === 1 ? "" : "es"}`
                    : g.n}</title>
                </path>);
            })}

            {placed.map((c) => {
              const [lat, lon] = CENTROID[c.country];
              const x = px(lon), y = py(lat);
              const total = c.blocked + c.detected;
              const stopped = c.blocked >= c.detected;
              const mid = { x: (x + hub.x) / 2, y: Math.min(y, hub.y) - 60 - (total / peak) * 40 };
              return (
                <g key={c.country}
                  className={`arc ${stopped ? "blocked" : "detected"}${pick && pick !== c.country ? " dim" : ""}`}
                  onClick={(e) => { e.stopPropagation(); setPick(pick === c.country ? null : c.country); }}>
                  <path d={`M${x},${y} Q${mid.x},${mid.y} ${hub.x},${hub.y}`}
                    strokeWidth={1 + (total / peak) * 3} vectorEffect="non-scaling-stroke" />
                  <circle cx={x} cy={y} r={3 + (total / peak) * 5}
                    vectorEffect="non-scaling-stroke" />
                  <title>{countryName(c.country)} — {c.blocked} blocked, {c.detected} recorded only,
                    from {c.sources} address{c.sources === 1 ? "" : "es"}. Click for the list.</title>
                </g>);
            })}
            <circle cx={hub.x} cy={hub.y} r={5} className="hub" vectorEffect="non-scaling-stroke">
              <title>{home ? "Your proxies" : "Your proxies — set their location under Settings"}</title>
            </circle>
          </svg>

          <div className="amapzoom">
            <button className="iconbtn" title="Zoom in" onClick={() => zoomBy(1 / 1.4)}>+</button>
            <button className="iconbtn" title="Zoom out" onClick={() => zoomBy(1.4)}>−</button>
            <button className="iconbtn wide"
              title={pick ? "Whole world, and clear the selected country" : "Whole world"}
              onClick={() => { setView({ x: 0, y: 0, w: W, h: H }); setPick(null); }}>
              Reset
            </button>
          </div>
        </div>

        {pick && <CountryAttacks cc={pick} hours={hours} host={host} onOpen={openEvent}
          onClose={() => setPick(null)} />}

        <div className="row" style={{ gap: 16, marginTop: 8, flexWrap: "wrap" }}>
          <span className="sub"><i className="lgd blocked" /> mostly blocked</span>
          <span className="sub"><i className="lgd detected" /> mostly recorded only</span>
          <span className="sub" style={{ marginLeft: "auto" }}>
            Coastlines are coarse — a backdrop for the marks, not a chart to
            measure against. The positions themselves are real.
            {geo.unplaced > 0 && ` ${geo.unplaced} unplaced.`}
          </span>
        </div>
      </>)}
    </div>

    <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
      <Sec t="As it happens" n={shown.length ? `${shown.length} held` : "waiting"} />
      <select className="sel" value={onlyAttacks ? "attacks" : "all"}
        onChange={(e) => setOnlyAttacks(e.target.value === "attacks")}
        title="A host set to detect records anything it finds faintly odd, including ordinary application traffic. This chooses which of it appears here.">
        <option value="attacks">identified as an attack</option>
        <option value="all">everything recorded</option>
      </select>
    </div>
    <div className="card" style={{ padding: 0, overflow: "hidden" }}>
      {shown.length === 0 ? (
        <p className="state" style={{ margin: 0, padding: 16 }}>
          Nothing yet. This is a live tail — attacks appear here the moment they are
          recorded, newest first.
          <Help text="Pushed from the server as each event is stored, not polled. The last 300 are kept in the browser; the full history is under Attacks." />
        </p>
      ) : (
        <ScrollBox min={300}><div className="tailf full">
          {shown.map((f, i) => (
            <div className={`tl-row click ${f.action === "Prevent" ? "blocked" : "detected"}`}
              key={`${f.event_id}-${i}`} role="button" tabIndex={0}
              title="Open this attack"
              onClick={() => openEvent(f.event_id)}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openEvent(f.event_id); } }}>
              <span className="tl-when">{(f.at || "").replace("T", " ").slice(0, 19)}</span>
              <Pill k={f.action === "Prevent" ? "crit" : "warn"} nb>
                {f.action === "Prevent" ? "blocked" : "recorded"}</Pill>
              <span className="tl-what">{f.attack_type}</span>
              <span className="tl-from mono">
                {f.country && (
                  <span className="flagico" title={countryName(f.country)}>
                    {flag(f.country)}</span>
                )}<IP value={f.source_ip} /></span>
              <span className="tl-host">{f.host}</span>
              <span className="tl-uri mono" title={f.uri}>{f.uri}</span>
            </div>))}
        </div></ScrollBox>)}
    </div>
    {open && <EventDetail event={open} hosts={full}
      onClose={() => setOpen(null)} onChanged={() => {}} />}
  </>);
}


/** The attacks behind one country on the map.
 *
 *  Opened by clicking its shape or its arc. Fetched rather than
 *  filtered from the feed in the browser, because the feed holds
 *  only what arrived since the page opened while the map counts the
 *  whole window — filtering locally would show an empty list under a
 *  country the map says has two hundred.
 */
function CountryAttacks({ cc, hours, host, onClose, onOpen }: {
  cc: string; hours: number; host: string; onClose: () => void;
  onOpen: (eventID: string) => void;
}) {
  const [d, setD] = useState<{ ready: boolean; rows: any[]; note?: string } | null>(null);
  useEffect(() => {
    setD(null);
    get<any>(`/attacks/by-country?cc=${encodeURIComponent(cc)}&hours=${hours}&host=${host}`)
      .then(setD).catch(() => setD({ ready: true, rows: [] }));
  }, [cc, hours, host]);
  return (
    <div className="card" style={{ marginTop: 14, padding: 0, overflow: "hidden" }}>
      <div className="fmhead" style={{ padding: "12px 15px" }}>
        <div>
          <h3 style={{ margin: 0 }}>{countryName(cc)}</h3>
          <p style={{ margin: "3px 0 0" }}>
            {d ? `${d.rows.length} attack${d.rows.length === 1 ? "" : "s"} in this window` : "Reading…"}
            {d && d.rows.length >= 300 && " (first 300)"}
          </p>
        </div>
<button className="btn sm" onClick={onClose} style={{ marginLeft: "auto" }}>
          Clear selection
        </button>
      </div>
      {!d ? <Loading rows={3} /> : d.rows.length === 0 ? (
        <p className="hint" style={{ padding: 15, margin: 0 }}>
          {d.note ?? "Nothing recorded from here in this window."}
        </p>
      ) : (
        <div className="tailf" style={{ maxHeight: 320 }}>
          {d.rows.map((f) => (
            <div className={`tl-row click ${f.action === "Prevent" ? "blocked" : "detected"}`}
              role="button" tabIndex={0} title="Open this attack"
              onClick={() => onOpen(f.event_id)}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onOpen(f.event_id); } }}
              key={f.id}>
              <span className="tl-when">{(f.at || "").replace("T", " ").slice(0, 19)}</span>
              <Pill k={f.action === "Prevent" ? "crit" : "warn"} nb>
                {f.action === "Prevent" ? "blocked" : "recorded"}</Pill>
              <span className="tl-what">{f.attack_type}</span>
              <span className="tl-from mono">{f.source_ip}</span>
              <span className="tl-host">{f.host}</span>
              <span className="tl-uri mono" title={f.uri}>{f.uri}</span>
            </div>))}
        </div>)}
    </div>
  );
}
