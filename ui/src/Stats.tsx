import { useEffect, useState } from "react";
import { get } from "./api";
import { CardList, type Column } from "./CardList";
import { Pill, Sec, Loading, Empty, LineChart } from "./ui";
import type { Node } from "./api";

type Site = {
  host_id: number; domain: string; enabled: boolean;
  cert_name?: string; cert_age_days?: number | null; cert_days_left?: number | null;
  backend_ok?: boolean | null; backend_ms?: number | null;
  cache_hits: number; cache_misses: number; cache_hit_ratio?: number | null;
  requests_24h: number; attacks_24h: number;
};
type CertS = { id: number; name: string; issuer: string; provider: string;
  age_days?: number | null; days_left?: number | null; hosts: number; state: string };
type BackS = { address: string; sites: number; up: number; down: number;
  avg_ms?: number | null; worst_ms?: number | null };
type CacheS = { id: number; name: string; hosts: number; hits: number;
  misses: number; hit_ratio?: number | null };
type Stats = { sites: Site[]; certificates: CertS[]; backends: BackS[]; caches: CacheS[] };
type MetricPoint = { at: string; cpu_percent: number; mem_used_mb: number; mem_total_mb: number;
  disk_used_mb: number; disk_free_mb: number; load1: number };

const pct = (n?: number | null) => n == null ? "—" : `${Math.round(n * 100)}%`;
const ms = (n?: number | null) => n == null ? "—" : `${n} ms`;

/** Numbers across the whole fleet, by site and by object.
 *
 *  The host list answers "is this site all right". This answers the
 *  questions that cut across sites: which backend is slowest and how
 *  many sites it would take with it, which certificate is oldest,
 *  whether the cache is earning its memory, and what the proxies
 *  themselves are costing.
 */
type Trend = { days: { day: string; blocked: number; detected: number }[] };

/** The chart a statistics row opens into.
 *
 *  A table of current values says what is true now and nothing about
 *  whether it is getting better, which is the only question worth
 *  asking of a number you cannot act on directly.
 */
function SiteTrend({ id, name }: { id: number; name: string }) {
  const [t, setT] = useState<Trend | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    get<Trend>(`/stats/site/${id}/trend`).then(setT).catch((e) => setErr(e.message));
  }, [id]);
  if (err) return <p className="nodata bad">{err}</p>;
  if (!t) return <p className="nodata">Reading the last thirty days…</p>;
  const total = t.days.reduce((a, d) => a + d.blocked + d.detected, 0);
  if (!total) {
    return (
      <p className="nodata">
        <b>No data to chart.</b> Nothing was blocked or recorded on {name} in
        the last thirty days — either it was not attacked, or it is not
        inspected.
      </p>
    );
  }
  return (
    <div style={{ padding: "4px 0 2px" }}>
      <LineChart height={120} labels={t.days.map((d) => d.day)} series={[
        { label: "blocked", colour: "var(--crit)", points: t.days.map((d) => d.blocked) },
        { label: "recorded only", colour: "var(--warn)", points: t.days.map((d) => d.detected) },
      ]} />
      <p className="hint" style={{ marginBottom: 0 }}>
        Thirty days, one point a day. Point at the line for the count on a given day.
      </p>
    </div>
  );
}

export function Statistics({ nodes }: { nodes: Node[] | null }) {
  const [openSite, setOpenSite] = useState<number | null>(null);
  const [s, setS] = useState<Stats | null>(null);
  const [hist, setHist] = useState<Record<number, MetricPoint[]>>({});
  const [view, setView] = useState<"sites" | "backends" | "certificates" | "cache" | "proxies">("sites");

  useEffect(() => { get<Stats>("/stats").then(setS).catch(() => setS(null)); }, []);
  useEffect(() => {
    (nodes ?? []).forEach((n) => {
      get<MetricPoint[]>(`/nodes/${n.id}/history?hours=6`)
        .then((p) => setHist((h) => ({ ...h, [n.id]: p }))).catch(() => undefined);
    });
  }, [nodes?.length]);

  if (!s) return <Loading />;

  const siteCols: Column<Site>[] = [
    { label: "Certificate", width: "minmax(96px,1fr)", cell: (x) => !x.cert_name
        ? <span className="tag t-mute">Plain http</span>
        : (<><Pill k={x.cert_days_left == null ? "mute" : x.cert_days_left < 0 ? "crit"
              : x.cert_days_left <= 14 ? "warn" : "ok"}>
              {x.cert_days_left == null ? "Expiry unknown" : `${x.cert_days_left}d left`}</Pill>
            <span className="sub">{x.cert_age_days != null ? `${x.cert_age_days}d old` : ""}</span></>) },
    { label: "Backend", width: "minmax(84px,.8fr)", cell: (x) => x.backend_ok == null
        ? <span className="tag t-mute">Not checked</span>
        : x.backend_ok
          ? (<><Pill k={(x.backend_ms ?? 0) > 500 ? "warn" : "ok"}>{ms(x.backend_ms)}</Pill></>)
          : <Pill k="dead">Down</Pill> },
    { label: "Cache", width: "minmax(84px,.8fr)", cell: (x) => x.cache_hit_ratio == null
        ? <span className="tag t-mute">Not cached</span>
        : (<><Pill k={x.cache_hit_ratio > 0.6 ? "ok" : x.cache_hit_ratio > 0.25 ? "warn" : "high"}>
              {pct(x.cache_hit_ratio)}</Pill>
            <span className="sub">{x.cache_hits}/{x.cache_hits + x.cache_misses}</span></>) },
    { label: "Requests 24h", width: "minmax(76px,.6fr)", cell: (x) => x.requests_24h
        ? <span style={{ fontVariantNumeric: "tabular-nums" }}>{x.requests_24h}</span>
        : <span className="tag t-mute">No traffic</span> },
    { label: "Attacks 24h", width: "minmax(76px,.6fr)", cell: (x) => x.attacks_24h
        ? <span style={{ fontWeight: 600, color: "var(--warn)" }}>{x.attacks_24h}</span>
        : <span className="tag t-mute">none</span> },
  ];

  const backCols: Column<BackS>[] = [
    { label: "Serves", width: "minmax(88px,.6fr)", cell: (b) => (<>
        <span style={{ fontWeight: 600 }}>{b.sites}</span>
        <span className="sub">site{b.sites === 1 ? "" : "s"}</span></>) },
    { label: "State", width: "minmax(104px,.8fr)", cell: (b) => b.down > 0
        ? <Pill k="dead">{b.down} down</Pill>
        : b.up > 0 ? <Pill k="ok">Answering</Pill> : <span className="tag t-mute">Not checked</span> },
    { label: "Average", width: "minmax(88px,.6fr)", cell: (b) => b.avg_ms == null
        ? <span className="tag t-mute">Not measured</span>
        : <Pill k={b.avg_ms > 500 ? "warn" : "ok"}>{ms(b.avg_ms)}</Pill> },
    { label: "Worst", width: "minmax(88px,.6fr)", cell: (b) => b.worst_ms == null
        ? <span className="tag t-mute">Not measured</span>
        : <span className="sub">{ms(b.worst_ms)}</span> },
  ];

  const certCols: Column<CertS & { id: number }>[] = [
    { label: "Age", width: "minmax(84px,.6fr)", cell: (c) => c.age_days != null
        ? <span className="sub">{c.age_days} days</span>
        : <span className="tag t-mute">Not known</span> },
    { label: "Expires", width: "minmax(104px,.8fr)", cell: (c) =>
        <Pill k={c.days_left == null ? "mute" : c.days_left < 0 ? "crit"
          : c.days_left <= 14 ? "warn" : "ok"}>
          {c.days_left == null ? "Unknown" : c.days_left < 0 ? `${-c.days_left}d ago` : `${c.days_left} days`}</Pill> },
    { label: "Issued by", width: "minmax(128px,1fr)", cell: (c) => c.issuer
        ? <span>{c.issuer}</span>
        : <span className="tag t-mute">Not recorded</span> },
    { label: "In use", width: "minmax(80px,.5fr)", cell: (c) => c.hosts
        ? <span style={{ fontWeight: 600 }}>{c.hosts}</span>
        : <span className="tag t-mute">Unused</span> },
  ];

  const cacheCols: Column<CacheS>[] = [
    { label: "Hit ratio", width: "minmax(104px,.8fr)", cell: (c) => c.hit_ratio == null
        ? <span className="tag t-mute">No traffic</span>
        : <Pill k={c.hit_ratio > 0.6 ? "ok" : c.hit_ratio > 0.25 ? "warn" : "high"}>{pct(c.hit_ratio)}</Pill> },
    { label: "Hits", width: "minmax(80px,.5fr)", cell: (c) =>
        <span style={{ fontVariantNumeric: "tabular-nums" }}>{c.hits}</span> },
    { label: "Misses", width: "minmax(80px,.5fr)", cell: (c) =>
        <span style={{ fontVariantNumeric: "tabular-nums" }}>{c.misses}</span> },
    { label: "Sites", width: "minmax(76px,.5fr)", cell: (c) => c.hosts
        ? <span style={{ fontWeight: 600 }}>{c.hosts}</span>
        : <span className="tag t-mute">Unused</span> },
  ];

  const VIEWS = [
    ["sites", "By site", s.sites.length],
    ["backends", "Backends", s.backends.length],
    ["certificates", "Certificates", s.certificates.length],
    ["cache", "Cache", s.caches.length],
    ["proxies", "Proxies", nodes?.length ?? 0],
  ] as const;

  return (<>
    <div className="seg" style={{ marginBottom: 14 }}>
      {VIEWS.map(([k, label, n]) => (
        <button key={k} className={view === k ? "on" : undefined} onClick={() => setView(k as any)}>
          {label}<span className="n">{n}</span>
        </button>))}
    </div>

    {view === "sites" && (
      <CardList rows={s.sites.map((x) => ({ ...x, id: x.host_id }))} columns={siteCols as any}
        onRow={(r: any) => setOpenSite(openSite === r.host_id ? null : r.host_id)}
        expanded={openSite ?? undefined}
        detail={(r: any) => <SiteTrend id={r.host_id} name={r.domain} />}
        title={(x: any) => x.domain}
        subtitle={(x: any) => x.cert_name || (x.enabled ? "no certificate" : "not serving")}
        tone={(x: any) => !x.enabled ? "off" : x.backend_ok === false ? "crit"
          : (x.cert_days_left != null && x.cert_days_left <= 14) ? "warn" : null}
        empty={<Empty title="Nothing to measure yet">Add a proxy host first.</Empty>} />)}

    {view === "backends" && (
      <CardList rows={s.backends.map((b, i) => ({ ...b, id: i }))} columns={backCols as any}
        title={(b: any) => b.address}
        subtitle={(b: any) => b.sites > 1
          ? `shared — losing it takes ${b.sites} sites with it` : "serves one site"}
        tone={(b: any) => b.down > 0 ? "crit" : null}
        empty={<Empty title="No backends measured yet">Health checks run every minute.</Empty>} />)}

    {view === "certificates" && (
      <CardList rows={s.certificates} columns={certCols as any}
        title={(c: any) => c.name}
        subtitle={(c: any) => `${c.provider}${c.state ? ` · ${c.state}` : ""}`}
        tone={(c: any) => c.days_left == null ? null : c.days_left < 0 ? "crit"
          : c.days_left <= 14 ? "warn" : null}
        empty={<Empty title="No certificates">Request one from the Certificates screen.</Empty>} />)}

    {view === "cache" && (
      <CardList rows={s.caches} columns={cacheCols as any}
        title={(c: any) => c.name}
        subtitle={(c: any) => c.hosts ? `${c.hosts} site${c.hosts === 1 ? "" : "s"}` : "attached to nothing"}
        tone={(c: any) => c.hit_ratio != null && c.hit_ratio < 0.25 ? "warn" : null}
        empty={<Empty title="No cache profiles">Create one on the Cache screen.</Empty>} />)}

    {view === "proxies" && (<>
      {(nodes ?? []).map((n) => {
        const h = hist[n.id] ?? [];
        const last = h[h.length - 1];
        return (
          <div className="card" style={{ padding: 15, marginBottom: 12 }} key={n.id}>
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 11 }}>
              <b style={{ fontSize: 15 }}>{n.name}</b>
              <span className="row" style={{ gap: 12 }}>
                <Pill k={n.reachable ? "ok" : "dead"}>{n.reachable ? "Reachable" : "Unreachable"}</Pill>
                <Pill k={n.reachable ? "ok" : "crit"}>{n.reachable ? "Reachable" : "Unreachable"}</Pill>
              </span>
            </div>
            {last ? (<>
              <div className="row" style={{ gap: 22, marginBottom: 11, flexWrap: "wrap" }}>
                <span className="sub">CPU <b style={{ color: "var(--fg)" }}>{last.cpu_percent.toFixed(0)}%</b></span>
                <span className="sub">Load <b style={{ color: "var(--fg)" }}>{last.load1.toFixed(2)}</b></span>
                <span className="sub">Memory <b style={{ color: "var(--fg)" }}>
                  {Math.round(last.mem_used_mb / 1024 * 10) / 10} of {Math.round(last.mem_total_mb / 1024)} GB</b></span>
                <span className="sub">Disk free <b style={{ color: "var(--fg)" }}>
                  {Math.round(last.disk_free_mb / 1024)} GB</b></span>
              </div>
              <LineChart unit="%" yMax={100} yFloor={99} series={[
                { label: "cpu", colour: "var(--accent)", points: h.map((p) => p.cpu_percent) },
                { label: "memory used", colour: "var(--info)",
                  points: h.map((p) => p.mem_total_mb ? (p.mem_used_mb / p.mem_total_mb) * 100 : 0) },
              ]} />
            </>) : <p className="hint" style={{ margin: 0 }}>No samples recorded yet.</p>}
          </div>
        );
      })}
      {!nodes?.length && <Empty title="No proxies">Attach one first.</Empty>}
    </>)}
  </>);
}
