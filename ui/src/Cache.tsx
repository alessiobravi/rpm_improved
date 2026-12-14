import { useEffect, useState } from "react";
import { Action, RowOps } from "./Actions";
import { useNewAction } from "./NewAction";
import { Pill, Drawer, Field, Toggle, Empty, Loading, LineChart, Sec } from "./ui";
import { CardList, type Column } from "./CardList";
import { StatusIcon } from "./StatusIcon";
import { get, post, put, del, type CacheProfile } from "./api";
import { useDirtyForm } from "./Dirty";
import { notify } from "./Toasts";
import { useAsk } from "./Ask";

/*
 * Cache profiles.
 *
 * Deliberately a small named set rather than per-host settings. A lifetime
 * chosen once per host cannot be audited: the question people actually ask
 * is "which sites cache for an hour", and that is only answerable if the
 * hour has a name.
 */
type PerfPoint = {
  hour: string; proxy_host_id: number | null; hits: number; misses: number;
  hit_ratio: number; p50_ms_approx: number; p95_ms_approx: number;
  p99_ms_approx: number; requests: number;
};

export function CacheScreen({ onChanged }: { onChanged: () => void }) {
  useNewAction("New cache profile", () => setEdit("new"));
  const ask = useAsk();
  const [rows, setRows] = useState<CacheProfile[] | null>(null);
  const [edit, setEdit] = useState<CacheProfile | "new" | null>(null);
  const [perf, setPerf] = useState<PerfPoint[]>([]);

  const load = () => get<CacheProfile[]>("/cache-profiles").then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, []);
  useEffect(() => { get<PerfPoint[]>("/perf?hours=48").then(setPerf).catch(() => setPerf([])); }, []);


  // One point per hour across every host, so the chart answers "is the
  // cache doing anything" rather than needing a host picked first.
  const byHour = new Map<string, { hits: number; miss: number; p50: number; p95: number; n: number }>();
  for (const p of perf) {
    const e = byHour.get(p.hour) ?? { hits: 0, miss: 0, p50: 0, p95: 0, n: 0 };
    e.hits += p.hits; e.miss += p.misses + p.hits;
    e.p50 += p.p50_ms_approx; e.p95 += p.p95_ms_approx; e.n++;
    byHour.set(p.hour, e);
  }
  const hours = [...byHour.keys()].sort();
  const ratio = hours.map((h) => { const e = byHour.get(h)!; return e.miss ? (e.hits / e.miss) * 100 : 0; });
  const p50 = hours.map((h) => { const e = byHour.get(h)!; return e.n ? e.p50 / e.n : 0; });
  const p95 = hours.map((h) => { const e = byHour.get(h)!; return e.n ? e.p95 / e.n : 0; });

  const cols: Column<CacheProfile>[] = [
    { label: "Keeps for", width: "110px",
      help: "How long a proxy may serve a stored copy of a 200 before asking the backend again.",
      cell: (c) => <span className="mono">{humanSeconds(c.valid_200_s)}</span> },
    { label: "When stale", width: "104px",
      help: "Serving the stale copy answers instantly and refreshes behind the scenes, so one slow backend does not become a slow site. Waiting means every visitor whose copy expired waits for the origin.",
      cell: (c) => c.stale_while_revalidate
        ? <StatusIcon sign="tick" tone="ok"
            title="Serves the stale copy immediately and refreshes behind the scenes." />
        : <StatusIcon sign="warn" tone="warn"
            title="Waits for the origin. Every visitor whose copy has expired waits with it." /> },
    { label: "Used by", width: "76px",
      help: "How many sites use this profile. An unused profile caches nothing.",
      cell: (c) => c.host_count === 0
        ? <StatusIcon sign="dash" tone="mute" title="No site uses this profile, so it caches nothing." />
        : <span className="mono" style={{ fontWeight: 600 }}>{c.host_count}</span> },
  ];

  const cur = edit === "new"
    ? { id: 0, name: "", valid_200_s: 60, stale_while_revalidate: true, host_count: 0 }
    : edit;

  async function save() {
    if (!cur) return;
    const body = {
      name: cur.name,
      valid_200_s: Number(cur.valid_200_s),
      stale_while_revalidate: cur.stale_while_revalidate,
    };
    // Catch it. There was no catch here at all, so a name the
    // server refuses -- and it refuses anything that is not a
    // legal nginx zone name -- rejected the promise, nothing
    // caught it, the drawer stayed open and Save looked broken.
    // The refusal says exactly what is wrong with the name. It
    // was simply never shown to anybody.
    try {
      if (cur.id) await put(`/cache-profiles/${cur.id}`, body);
      else await post("/cache-profiles", body);
    } catch (e) {
      notify("err", e instanceof Error ? e.message : String(e));
      return;
    }
    setEdit(null); load(); onChanged();
  }

  // Declares what this form holds, so closing it with work in hand
  // asks rather than discarding. Above any early return: a hook
  // that runs on some renders and not others blanks the page.
  useDirtyForm(`cache:${cur ? cur.id || "new" : "none"}`, cur, save);

  async function remove() {
    if (!cur || !cur.id) return;
    if (!await ask({ title: `Delete the cache profile "${cur.name}"?`,
      danger: true, confirm: "Delete",
      body: "Sites using it stop being cached; nothing else changes." })) return;
    await del(`/cache-profiles/${cur.id}`);
    setEdit(null); load(); onChanged();
  }

  if (rows === null) return <Loading />;

  return (<>
    {hours.length > 0 && (<>
      <Sec t="Cache hit ratio" />
      <div className="card" style={{ padding: 14, marginBottom: 14 }}>
        <LineChart unit="%" yMax={100} series={[
          { label: "served from cache", colour: "var(--ok)", points: ratio }]} />
      </div>
      <Sec t="Response time" />
      <div className="card" style={{ padding: 14, marginBottom: 14 }}>
        <LineChart unit="ms" series={[
          { label: "median", colour: "var(--accent)", points: p50 },
          { label: "95th percentile", colour: "var(--warn)", points: p95 }]} />
        <p className="hint" style={{ marginBottom: 0 }}>
          Interpolated from latency buckets, so these are <strong>approximate</strong> —
          a 95th percentile of 400&nbsp;ms means "between 250 and 500". Exact percentiles
          would mean recording every request, which costs more than the answer is worth.
        </p>
      </div>
    </>)}

    <CardList rows={[...rows].sort((a, b) => a.name.localeCompare(b.name))}
      columns={cols} onRow={(c) => setEdit(c)}
      tone={(c) => (c.host_count ? "ok" : null)}
      avatar={(c) => c.name}
      title={(c) => c.name}
      subtitle={(c) => `holds a copy for ${humanSeconds(c.valid_200_s)}`}
      actions={(c) => (
        <RowOps label={c.name} kind="cache profile" onEdit={() => setEdit(c)}
          onDelete={async () => { await del(`/cache-profiles/${c.id}`); load(); onChanged(); }} />)}
      empty={<Empty title="No cache profiles">
        Without one nothing is cached, and every request reaches the origin.
      </Empty>} />

    <p className="note" style={{ marginTop: 12 }}>
      <b>Serving a stale copy while revalidating</b> lets a proxy answer from what it has while it
      fetches a fresh version behind the scenes. It keeps a site up when the origin is slow or
      briefly down, at the cost of one visitor in a while seeing content a few seconds old.
    </p>

    {cur && (
      <Drawer title={cur.id ? `Cache profile · ${cur.name}` : "New cache profile"}
              onClose={() => setEdit(null)}
              footer={<>
                {cur.id > 0 && <button className="btn danger" onClick={remove}>Delete</button>}
                <div style={{ flex: 1 }} />
                <button className="btn" onClick={() => setEdit(null)}>Cancel</button>
                <button className="btn primary" onClick={save}>Save</button>
              </>}>
        <Field label="Name"
               hint="Whatever helps you recognise it in a list. Spaces and capitals are fine.">
          <input className="in mono" value={cur.name} placeholder="static-long"
                 onChange={(e) => setEdit({ ...cur, name: e.target.value })} />
        </Field>
        <Field label="Store a successful response for"
               hint="In seconds. Zero stores nothing, which is a tidy way to switch caching off for a group of hosts without unpicking the profile.">
          <input className="in mono" type="number" min={0} value={cur.valid_200_s}
                 onChange={(e) => setEdit({ ...cur, valid_200_s: Number(e.target.value) })} />
          <div className="sec" style={{ marginTop: 4 }}>{humanSeconds(Number(cur.valid_200_s))}</div>
        </Field>
        <Toggle on={cur.stale_while_revalidate}
                set={(v) => setEdit({ ...cur, stale_while_revalidate: v })}
                label="Serve a stale copy while fetching a fresh one"
                hint="Recommended. The alternative makes every visitor wait for the origin the moment an entry expires." />
        {cur.host_count > 0 && (
          <p className="note" style={{ marginTop: 14 }}>
            {cur.host_count} host{cur.host_count === 1 ? "" : "s"} use this profile. A change here
            affects all of them at the next apply.
          </p>
        )}
      </Drawer>
    )}
  </>);
}

function humanSeconds(s: number): string {
  if (!s || s <= 0) return "nothing is stored";
  if (s < 60) return `${s} seconds`;
  if (s < 3600) return `${Math.round(s / 60)} minutes`;
  if (s < 86400) return `${(s / 3600).toFixed(s % 3600 ? 1 : 0)} hours`;
  return `${(s / 86400).toFixed(s % 86400 ? 1 : 0)} days`;
}
