import { useEffect, useRef, useState } from "react";
import { get, post, put, del } from "./api";
import { Sec, Pill, Empty, Loading } from "./ui";
import { notify } from "./Toasts";
import { WORLD } from "./world";
import { countryName } from "./countries";
import { useAsk } from "./Ask";

type Loaded = {
  present: boolean; age_days?: number; built_on?: string; freshness?: string;
  database?: { filename: string; size_bytes: number; uploaded_at: string;
    build_date?: string; origin?: string };
};
type Providers = {
  current: string;
  default?: string;
  options?: { id: string; name: string; available: boolean; detail: string }[];
  crowdsec: { available: boolean; name?: string; bytes?: number; built_on?: string;
    age_days?: number; stale: boolean; detail: string };
  attribution: string | Record<string, string>; note: string;
};

/** What the apply message calls each feed. */
const PROVIDER_NAME: Record<string, string> = {
  dbip: "DB-IP's free edition",
  maxmind: "your MaxMind account",
  crowdsec: "the copy CrowdSec keeps",
};

const ORIGIN: Record<string, string> = {
  dbip: "DB-IP's free edition",
  maxmind: "your MaxMind account",
  crowdsec: "the copy CrowdSec keeps",
  upload: "a file uploaded here",
};

const mb = (n?: number) => (n ? `${(n / 1048576).toFixed(1)} MB` : "");

/** Older builds sent one attribution string; newer ones send a credit
 *  per source, because the required wording differs by licence. */
function attribution(p: Providers, loaded?: string): string {
  const a = p.attribution;
  if (typeof a === "string") return a;
  const which = loaded && a[loaded] ? loaded : p.current;
  return a[which] || Object.values(a).join(" ");
}

/** The country database: what is loaded, where the next one comes
 *  from, and what a given address resolves to.
 *
 *  Three questions that were previously answered by one word. "In
 *  use" sat against both the configured source and the stored file,
 *  and on a real fleet they disagreed — set to MaxMind, serving a
 *  CrowdSec copy fetched months earlier. The licence key itself now
 *  lives under Settings, because entering a credential is not the
 *  same job as choosing which database to serve.
 */
export function GeoIPScreen({ onChanged }: { onChanged: () => void }) {
  const ask = useAsk();
  const [g, setG] = useState<Loaded | null>(null);
  const [p, setP] = useState<Providers | null>(null);
  const [busy, setBusy] = useState(false);
  const [working, setWorking] = useState<string | null>(null);
  // Which part of "use this feed" is happening, so a slow switch says
  // what it is doing rather than sitting on one word for half a minute.
  const [stage, setStage] = useState<string | null>(null);
  const [result, setResult] = useState<any | null>(null);
  const file = useRef<HTMLInputElement | null>(null);

  const load = () => {
    get<Loaded>("/geoip").then(setG).catch(() => setG({ present: false }));
    get<Providers>("/geoip/providers").then(setP).catch(() => setP(null));
  };
  useEffect(load, []);

  // Pull a copy from one feed. This does NOT change which feed the
  // installation uses: an operator comparing them wants to see what a
  // feed holds -- its size, its build date, what it says about an
  // address they know -- before handing everything over to it.
  const fetchFrom = async (provider: string) => {
    setWorking(provider); setResult(null);
    try {
      await post("/geoip/refresh", { provider, force: true });
      setResult({ ok: true, from: provider });
      notify("ok", "Fetched. Apply to send it to the proxies.");
      load(); onChanged();
    } catch (e: any) {
      setResult({ ok: false, error: e.message });
      load();
    } finally { setWorking(null); }
  };

  // Use means IN FORCE, not merely chosen.
  //
  // It used to set the feed and stop, which left the installation
  // still answering from the old database with nothing to say so --
  // naming a feed and then serving a different one's data is a
  // distinction nobody asked for. So it does the whole thing: name the
  // feed, fetch from it, and push it to the proxies.
  //
  // Fetch stays the narrow act, for pulling a copy to look at without
  // handing the installation over to it.
  const useFeed = async (provider: string) => {
    setWorking(provider); setResult(null);
    setStage("switching");
    try {
      await put("/geoip/provider", { provider });
      setStage("fetching");
      // No force: a copy from this feed under a day old is reused, so
      // comparing feeds does not spend MaxMind's download budget.
      await post("/geoip/refresh", { provider });
      load(); onChanged();
      // Stored is not yet in force: the proxies are serving the old
      // database until the bundle reaches them.
      setStage("applying");
      const res = await post<{ skipped?: boolean }>("/apply",
        { message: `GeoIP database from ${PROVIDER_NAME[provider] || provider}` });
      setResult({ ok: true, from: provider });
      notify("ok", res?.skipped
        ? "In use and loaded. The proxies already had this database."
        : "In use, loaded, and live on the proxies.");
      load(); onChanged();
    } catch (e: any) {
      setResult({ ok: false, error: e.message });
      load(); onChanged();
    } finally { setWorking(null); setStage(null); }
  };


  const upload = async (f: File) => {
    setBusy(true);
    try {
      const r = await fetch(`/api/v1/geoip?filename=${encodeURIComponent(f.name)}`, {
        method: "POST", credentials: "same-origin", body: f,
      });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `HTTP ${r.status}`);
      notify("ok", "Stored."); load(); onChanged();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };

  if (!g || !p) return <Loading rows={3} />;
  const db = g.database;
  const stale = (g.age_days ?? 0) > 120;

  return (<>
    {/* First, because this is the question somebody opens this
        screen to ask. Keeping a database current is maintenance,
        and maintenance belongs under the thing it serves. */}
    <Sec t="Check an IP address" n="which country it is in, and whether it is blocked right now" />
    <Lookup ready={!!db} />

    <input ref={file} type="file" accept=".mmdb" hidden
      onChange={(e) => { const f = e.target.files?.[0]; if (f) upload(f); e.target.value = ""; }} />

    <Sec t="Where to get it" />
    <div className="card geocard geocard-rows">
      <Source id="dbip" name="DB-IP free edition"
        detail="No account or key needed · about 8 MB"
        current={p.current} loaded={db?.origin} busy={busy} working={working}
        stage={stage} onFetch={fetchFrom} onUse={useFeed} />
      <Source id="maxmind" name="Your own MaxMind account"
        detail="Licence key under Settings"
        current={p.current} loaded={db?.origin} busy={busy} working={working}
        stage={stage} onFetch={fetchFrom} onUse={useFeed} />
      {/* When this source cannot be used, say WHY. The reason was
          already in the API answer and the screen replaced it with a
          size and a name, so an operator saw a dead row with no way
          to find out what was wrong with it. */}
      <Source id="crowdsec" name="The copy CrowdSec already keeps"
        detail={p.crowdsec.available
          ? `${p.crowdsec.name || "GeoLite2"} · ${mb(p.crowdsec.bytes)}`
          : p.crowdsec.detail}
        warn={p.crowdsec.stale ? `its data is ${p.crowdsec.age_days} days old` : undefined}
        disabled={!p.crowdsec.available}
        current={p.current} loaded={db?.origin} busy={busy} working={working}
        stage={stage} onFetch={fetchFrom} onUse={useFeed} />
      <div className="tog srcrow">
        <div style={{ minWidth: 0 }}>
          <div className="tl">A file you upload{" "}
            {db?.origin === "upload" && <span className="sbadge ok">loaded</span>}</div>
          <div className="th">A MaxMind-format <span className="mono">.mmdb</span></div>
        </div>
        <button className="btn sm" disabled={busy} onClick={() => file.current?.click()}>
          Choose a file
        </button>
      </div>
    </div>
    <Sec t="Loaded now" n="the database answering the check above" />
    {!db ? (
      <Empty title="No country database">
        Country rules are stored but <b>not applied</b> until one is loaded, and the
        attack map cannot place anything. Choose a source below.
      </Empty>
    ) : (
      <div className="card geocard">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline", gap: 12 }}>
          <div style={{ minWidth: 0 }}>
            <div className="dom">{db.filename}</div>
            <div className="sub" style={{ marginTop: 3 }}>
              from <b>{ORIGIN[db.origin || ""] || "an unknown source"}</b>
            </div>
          </div>
          <span className={`sbadge ${stale ? "warn" : "ok"}`}>
            {stale ? "stale" : "current"}
          </span>
        </div>
        {/* Choosing a feed does not download from it, so between
            the two acts the feed in use and the database actually
            answering queries disagree. That gap was invisible: the
            list named one source, this panel named another, and
            nothing said which was in force or what closes it. Say
            both, and name the button that does. */}
        {p && db.origin && p.current !== db.origin && (
          <div className="sub geomismatch">
            This is the database answering queries now. The feed in use is{" "}
            <b>{ORIGIN[p.current] || p.current}</b> — press <b>Fetch</b> on that
            row to replace this copy with one from it.
          </div>
        )}
        <div className="facts">
          <div><span className="k">built</span><b className="v">{db.build_date || "unknown"}</b><span className="sub">{g.age_days != null ? `${g.age_days} days old` : ""}</span></div>
          <div><span className="k">fetched</span><b className="v">{(db.uploaded_at || "").slice(0, 10)}</b><span className="sub">{(db.uploaded_at || "").slice(11, 16)}</span></div>
          <div><span className="k">size</span><b className="v">{mb(db.size_bytes)}</b></div>
        </div>
        <div className="row" style={{ gap: 10, marginTop: 10 }}>
          <button className="btn sm" disabled={busy} onClick={() => file.current?.click()}>
            Replace with a file
          </button>
          <button className="btn sm danger" disabled={busy} onClick={async () => {
            if (!await ask({ title: "Remove the country database?", danger: true,
              confirm: "Remove it",
              body: "Country rules stop being applied until another is loaded." })) return;
            setBusy(true);
            try { await del("/geoip"); notify("ok", "Removed."); load(); onChanged(); }
            catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
          }}>Remove</button>
        </div>
      </div>
    )}


    {/* The credit the licence requires, for whichever database is
        actually loaded. DB-IP's free edition is CC BY 4.0, where
        attribution is a condition rather than a courtesy: shipping
        the data without it puts the operator in breach. */}
    <p className="note">{attribution(p, db?.origin)}</p>
  </>);
}

function Source({ id, name, detail, warn, disabled, current, loaded, busy, working, stage, onFetch, onUse }: {
  id: string; name: string; detail: string; warn?: string; disabled?: boolean;
  current: string; loaded?: string; busy: boolean; working: string | null;
  stage?: string | null;
  onFetch: (id: string) => void; onUse: (id: string) => void;
}) {
  // Two different facts, and the screen used to show only one of
  // them under a word that meant both: which source the loaded file
  // came from, and which one a fetch would use next.
  const isLoaded = loaded === id;
  const isNext = current === id;
  const mine = working === id;
  return (
    <div className={`tog srcrow${isLoaded ? " chosen" : ""}`}>
      <div style={{ minWidth: 0 }}>
        <div className="tl">{name}{" "}
          {isLoaded && <span className="sbadge ok">loaded</span>}
          {isNext && !isLoaded && <span className="sbadge info">selected · fetch to load it</span>}
          {warn && <span className="sbadge warn">{warn}</span>}
          {disabled && <span className="sbadge mute">not available here</span>}
        </div>
        <div className="th">{detail}</div>
        {mine && <div className="prog" style={{ marginBottom: 0 }}><span /></div>}
      </div>
      {/* Two acts, two buttons.
          Fetch pulls a copy from THIS feed and shows what it holds,
          without changing anything the installation relies on. Use is
          the commitment: it names the feed every later refresh and
          every scheduled update reads from.
          They were one button, so the only way to see what a feed
          held was to adopt it first, and the only way back was to
          adopt the old one again and download it a second time. */}
      <div className="srcbtns">
        <button className="btn sm"
          disabled={busy || disabled || !!working}
          onClick={() => onFetch(id)}
          title={`Download a copy from ${name} now, without changing which feed this installation uses`}>
          {mine && !stage ? "Fetching…" : "Fetch"}
        </button>
        <button className={`btn sm${isNext ? " inuse" : " primary"}`}
          disabled={busy || disabled || !!working || isNext}
          onClick={() => onUse(id)}
          title={isNext
            ? `This installation already uses ${name}`
            : `Make ${name} the feed this installation uses from now on`}>
          {mine && stage === "switching" ? "Switching…"
            : mine && stage === "fetching" ? "Fetching…"
            : mine && stage === "applying" ? "Applying…"
            : isNext ? "In use" : "Use"}
        </button>
      </div>
    </div>
  );
}

/** What a given address resolves to, on the same database the rules
 *  use — so a country rule can be checked before it is written
 *  rather than after somebody is wrongly refused. */
function Lookup({ ready }: { ready: boolean }) {
  const [q, setQ] = useState("");
  const [d, setD] = useState<any | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    if (!q.trim()) return;
    setBusy(true); setD(null);
    try { setD(await get<any>(`/geoip/lookup?q=${encodeURIComponent(q.trim())}`)); }
    catch (e: any) { setD({ error: e.message }); } finally { setBusy(false); }
  };
  const placed = (d?.results || []).filter((r: any) => r.lat != null);
  const W = 1000, H = 500;
  const px = (lon: number) => ((lon + 180) / 360) * W;
  const py = (lat: number) => ((90 - lat) / 180) * H;

  return (
    <div className="card geocard">
      <div className="row filterbar" style={{ gap: 10, marginBottom: 12 }}>
        <label className="srch" style={{ flex: 1, maxWidth: 380 }}>
          <svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor"
            strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <circle cx="7" cy="7" r="4.6" /><path d="M10.4 10.4 14 14" />
          </svg>
          <input value={q} onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") run(); }}
            placeholder="An address, or a host name…" />
        </label>
        <button className="btn primary" disabled={busy || !q.trim()} onClick={run}>
          {busy ? "Looking…" : "Look it up"}
        </button>
        {(d || q) && (
          <button className="btn" disabled={busy}
            onClick={() => { setQ(""); setD(null); }}>Clear</button>)}
      </div>

      {!ready && (
        <p className="state">No database loaded — a lookup can resolve the name but not place it.</p>)}

      {d?.error && <p className="state"><b>Failed.</b> {d.error}</p>}
      {d && !d.error && d.resolved === false && <p className="state">{d.note}</p>}

      {d?.results?.length > 0 && (<>
        <div>
          {d.results.map((r: any, i: number) => (
            <div className="mixrow" key={i}>
              <span className="nm mono">{r.address}</span>
              {r.country
                ? <span className="sub">{countryName(r.country)} ({r.country})</span>
                : <span className="sub">{r.note}</span>}
              {r.lat != null && (
                <span className="num mono sub">{r.lat.toFixed(2)}, {r.lon.toFixed(2)}</span>)}
            </div>))}
        </div>
        {placed.length > 0 ? (
          <svg className="amap" viewBox={`0 0 ${W} ${H}`} style={{ marginTop: 12 }}
            role="img" aria-label="Where the address is">
            {Object.entries(WORLD).map(([cc, s]) => (
              <path key={cc} d={s.d}
                className={d.results.some((r: any) => r.country === cc) ? "c on blocked" : "c"} />))}
            {placed.map((r: any, i: number) => (
              <g className="arc blocked" key={i}>
                <circle cx={px(r.lon)} cy={py(r.lat)} r={7} vectorEffect="non-scaling-stroke" />
                <title>{r.address} — {countryName(r.country)}</title>
              </g>))}
          </svg>
        ) : null}
      </>)}
    </div>
  );
}
