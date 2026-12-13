import { useEffect, useRef, useState } from "react";
import { AlsoEditing } from "./Presence";
import { useDirty, useSaver } from "./Dirty";
import { useAsk } from "./Ask";
import { Drawer, Field, Toggle, Seg, Pill, Sec } from "./ui";
import { countryName, flag, CountryPicker } from "./countries";
import { get, post, put, del, emptyHost, type HostDetail, type Cert, type AccessList, type Profile, type Node, type Placement, type WAFPreset, type CacheProfile, type ClientCA } from "./api";
import { useErrorToast } from "./Toasts";
import { Picker } from "./Picker";

const BALANCE = [
  { v: "round_robin", l: "Round robin", d: "Even distribution, adjusted by weight. The right default." },
  { v: "least_conn", l: "Least connections", d: "Sends to whichever backend is handling fewest requests. Use when requests vary a lot in duration." },
  { v: "ip_hash", l: "IP hash", d: "A client always reaches the same backend. Use only when the application keeps session state locally." },
  { v: "hash", l: "Hash", d: "Keyed on a value you choose." },
];

type SnipState = { ok: true } | { ok: false; msg: string };

function fmtRate(kbps: number): string {
  if (kbps >= 125000) return `${(kbps / 125000).toFixed(2)} Gbit/s`;
  if (kbps >= 1024) return `${(kbps / 1024).toFixed(1)} MB/s`;
  return `${kbps} KB/s`;
}

const TAB_NAME: Record<string, string> = {
  ssl: "TLS", limits: "Rate limits", proxies: "Proxies", routes: "Routes",
  alerts: "Alerts",
};

export function HostEditor({ id, onClose, onSaved, openTab }: {
  id: number | null; onClose: () => void; onSaved: () => void; openTab?: string;
}) {
  const [snip, setSnip] = useState<SnipState | null>(null);
  const [snipBusy, setSnipBusy] = useState(false);
  const [h, setH] = useState<HostDetail | null>(id ? null : emptyHost());
  const [certs, setCerts] = useState<Cert[]>([]);
  const [cas, setCas] = useState<ClientCA[]>([]);
  const [lists, setLists] = useState<AccessList[]>([]);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  // Which channels exist at all. The threshold is useful on its own,
  // but saying where it will go — or that it will go nowhere yet — is
  // the difference between a setting and a promise.
  const [chans, setChans] = useState<{ name: string }[]>([]);
  useEffect(() => {
    get<any[]>("/notifications").then((t) => setChans(t || [])).catch(() => setChans([]));
  }, []);
  // Any edit marks this unsaved, so closing or navigating asks.
  const [dirty, setDirty] = useState(false);
  const { guard } = useDirty();
  const ask = useAsk();
  // Registered above the loading guard, so the hook count is the same
  // whether or not the host has arrived yet.
  const saveRef = useRef<() => Promise<void>>(async () => {});
  useSaver("host-editor", dirty, () => saveRef.current());
  const [tab, setTab] = useState<"general" | "routes" | "proxies" | "ssl" | "security" | "access" | "limits" | "cache" | "alerts" | "advanced">((openTab as any) || "general");
  // Follow openTab after mount. Choosing another stage in the
  // diagram changes it while this editor is already open, and
  // reading it once meant the pencil appeared to do nothing.
  useEffect(() => { if (openTab) setTab(openTab as any); }, [openTab]);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [places, setPlaces] = useState<Placement[]>([]);
  const [chosen, setChosen] = useState<number[]>([]);
  const [presets, setPresets] = useState<WAFPreset[]>([]);
  const [caches, setCaches] = useState<CacheProfile[]>([]);
  const [purging, setPurging] = useState(false);
  const [purged, setPurged] = useState("");
  const [openPreset, setOpenPreset] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  const [busy, setBusy] = useState(false);
  const [domainText, setDomainText] = useState("");

  useEffect(() => {
    (async () => {
      try {
        const [c, l, p, nd, pr] = await Promise.all([
          get<Cert[]>("/certificates"), get<AccessList[]>("/access-lists"),
          get<Profile[]>("/waf-profiles"), get<Node[]>("/nodes"),
          get<WAFPreset[]>("/waf-presets"),
        ]);
        get<CacheProfile[]>("/cache-profiles").then(setCaches).catch(() => setCaches([]));
        get<ClientCA[]>("/client-cas").then(setCas).catch(() => setCas([]));
        setCerts(c); setLists(l); setProfiles(p); setNodes(nd); setPresets(pr);
        if (id) {
          const [d, pl] = await Promise.all([
            get<HostDetail>(`/hosts/${id}`), get<Placement[]>(`/hosts/${id}/placements`)]);
          setH(d); setDomainText(d.domains.join(", "));
          setPlaces(pl); setChosen(pl.map((x) => x.node_id));
        } else {
          // A new host gets the default profile rather than none: a host that
          // silently inspects nothing is the thing this panel exists to prevent.
          const def = p.find((x) => x.is_default);
          setH((cur) => cur && { ...cur, waf_profile_id: def?.id ?? null });
          // A new host defaults to every node, which is what happened before
          // placements existed and so surprises nobody.
          setChosen(nd.map((n) => n.id));
        }
      } catch (e: any) { setErr(e.message); }
    })();
  }, [id]);

  if (!h) return <Drawer title="Loading…" onClose={onClose}><div className="sk" style={{ height: 20 }} /></Drawer>;

  // setH is the one way the host changes, so marking here covers
  // every field, tab and nested editor without touching each one.
  const set = <K extends keyof HostDetail>(k: K, v: HostDetail[K]) => {
    setDirty(true); setH({ ...h, [k]: v });
  };
  const setBackend = (i: number, patch: Partial<HostDetail["backends"][0]>) =>
    set("backends", h.backends.map((b, j) => (j === i ? { ...b, ...patch } : b)));

  const save = async () => {
    setBusy(true); setErr(null);
    const domains = domainText.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
    const body = {
      domains, scheme: h.scheme, listen_port: h.listen_port,
      backends: h.backends.map((b) => ({ host: b.host, port: b.port, weight: b.weight, backup: b.backup, down: b.down })),
      locations: (h.locations ?? []).map((l) => ({
        path: l.path, match_type: l.match_type, scheme: l.scheme,
        balance_method: l.balance_method, websockets: l.websockets,
        connect_timeout_s: l.connect_timeout_s, advanced_config: l.advanced_config,
        backends: l.backends.map((b) => ({ host: b.host, port: b.port, weight: b.weight, backup: b.backup, down: b.down })),
      })),
      cache_profile_id: h.cache_profile_id ?? null,
      balance_method: h.balance_method, keepalive: h.keepalive,
      max_fails: h.max_fails, fail_timeout_s: h.fail_timeout_s,
      certificate_id: h.certificate_id, access_list_id: h.access_list_id,
      waf_profile_id: h.waf_profile_id,
      crowdsec_enabled: h.crowdsec_enabled,
      cs_appsec_enabled: h.cs_appsec_enabled,
      cs_skip_paths: h.cs_skip_paths,
      // The API will not let a PUT drop a profile by omission, since
      // that is how a site silently stops being inspected. Here the
      // absence is a choice the picker spelled out, so confirm it.
      allow_unprotected: h.waf_profile_id == null,
      ssl_forced: h.ssl_forced, http2_support: h.http2_support,
      hsts_enabled: h.hsts_enabled, hsts_subdomains: h.hsts_subdomains,
      websockets: h.websockets, block_exploits: h.block_exploits,
      client_max_body_size: h.client_max_body_size,
      advanced_config: h.advanced_config, enabled: h.enabled,
      country_mode: h.country_mode, countries: h.countries,
      maintenance: h.maintenance, maintenance_message: h.maintenance_message,
      waf_presets: h.waf_presets,
      min_confidence_override: h.min_confidence_override || "",
      ...(id ? {} : { node_ids: chosen }),
    };
    try {
      if (id) {
        await put(`/hosts/${id}`, body);
        // Placements are saved separately so the rails on them -- never zero,
        // never drain the last one serving -- live in one place.
        const before = places.map((p) => p.node_id).sort().join();
        if (chosen.sort().join() !== before) await put(`/hosts/${id}/placements`, { node_ids: chosen });
      } else {
        await post("/hosts", body);
      }
      setDirty(false); onSaved(); onClose();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  saveRef.current = save;

  const multi = h.backends.filter((b) => !b.backup && !b.down).length > 1;
  const method = BALANCE.find((b) => b.v === h.balance_method);

  return (
    <Drawer
      title={id ? h.domains[0] || `Host ${id}` : "New proxy host"}
      onClose={() => guard(onClose)}
      footer={<>
        {id !== null && <AlsoEditing kind="host" id={id} />}
        <button className="btn" onClick={() => guard(onClose)}>Cancel</button>
        <button className="btn primary" onClick={save} disabled={busy}>
          {busy ? "Saving…" : id ? "Save changes" : "Create host"}
        </button>
      </>}
    >
      {id !== null && <AlsoEditing kind="host" id={id} />}
      <div className="tabs">
        {(["general", "routes", "proxies", "ssl", "security", "access", "limits", "cache", "alerts", "advanced"] as const).map((t) => (
          <button key={t} className={tab === t ? "on" : ""} onClick={() => setTab(t)}>
            {TAB_NAME[t] ?? t[0].toUpperCase() + t.slice(1)}
            {t === "access" && h.maintenance && <span className="tdot warn" title="maintenance" />}
          </button>
        ))}
      </div>

      

      {tab === "general" && (<>
        <fieldset className="fs">
          <legend>Domains</legend>
          <Field label="Domain names"
            hint="One or more, separated by commas. The first is used to name the upstream.">
            <input className="inp" value={domainText}
                onChange={(e) => { setDirty(true); setDomainText(e.target.value); }}
              placeholder="example.net, www.example.net" autoFocus={!id} />
          </Field>
          <div className="fr" style={{ marginTop: 11 }}>
            <Field label="Scheme to the backend"
              hint={h.scheme === "https" ? "The backend certificate is not verified; this encrypts the hop, it does not authenticate it." : undefined}>
              <select className="inp" value={h.scheme} onChange={(e) => set("scheme", e.target.value)}>
                <option value="http">http</option><option value="https">https</option>
              </select>
            </Field>
            <Field label="Listen port">
              <input className="inp" type="number" min={1} max={65535} value={h.listen_port}
                onChange={(e) => set("listen_port", Number(e.target.value))} />
            </Field>
          </div>
        </fieldset>

        <fieldset className="fs">
          <legend>Backends {multi && <span style={{ color: "var(--accent)" }}>· load balanced</span>}</legend>
          {h.backends.map((b, i) => (
            <div className="brow" key={i}>
              <input className="inp sm" value={b.host} placeholder="10.0.0.11 or app.internal"
                onChange={(e) => setBackend(i, { host: e.target.value })} />
              <input className="inp sm" type="number" min={1} max={65535} value={b.port}
                onChange={(e) => setBackend(i, { port: Number(e.target.value) })} />
              <input className="inp sm" type="number" min={1} value={b.weight} title="Weight"
                disabled={b.backup || b.down}
                onChange={(e) => setBackend(i, { weight: Number(e.target.value) })} />
              <button className="x" type="button" title="Remove"
                onClick={() => set("backends", h.backends.filter((_, j) => j !== i))}>✕</button>
              <div style={{ gridColumn: "1 / -1", display: "flex", gap: 14, margin: "-2px 0 8px" }}>
                <label style={{ fontSize: 11.5, color: "var(--muted)" }}>
                  <input className="cb" type="checkbox" checked={b.backup}
                    onChange={(e) => setBackend(i, { backup: e.target.checked, down: false })} /> backup only
                </label>
                <label style={{ fontSize: 11.5, color: "var(--muted)" }}>
                  <input className="cb" type="checkbox" checked={b.down}
                    onChange={(e) => setBackend(i, { down: e.target.checked, backup: false })} /> out of rotation
                </label>
              </div>
            </div>
          ))}
          <button className="btn sm" type="button"
            onClick={() => set("backends", [...h.backends, { host: "", port: 80, weight: 1, backup: false, down: false }])}>
            Add backend
          </button>
          <p className="hint">
            A backend marked <b>out of rotation</b> keeps its settings but receives nothing — use it for
            maintenance instead of deleting the row. A <b>backup</b> is used only when every other backend is down.
          </p>
        </fieldset>

        {h.backends.length > 1 && (
          <fieldset className="fs">
            <legend>Balancing</legend>
            <Field label="Method" hint={method?.d}>
              <select className="inp" value={h.balance_method} onChange={(e) => set("balance_method", e.target.value)}>
                {BALANCE.map((b) => <option key={b.v} value={b.v}>{b.l}</option>)}
              </select>
            </Field>
            <div className="fr three" style={{ marginTop: 11 }}>
              <Field label="Failures before removal"><input className="inp" type="number" min={0} value={h.max_fails}
                onChange={(e) => set("max_fails", Number(e.target.value))} /></Field>
              <Field label="Within (s)"><input className="inp" type="number" min={1} value={h.fail_timeout_s}
                onChange={(e) => set("fail_timeout_s", Number(e.target.value))} /></Field>
              <Field label="Keepalive"><input className="inp" type="number" min={0} value={h.keepalive}
                onChange={(e) => set("keepalive", Number(e.target.value))} /></Field>
            </div>
            <p className="hint">
              Health checking is <b>passive</b>: a backend is taken out after this many failed requests and tried
              again later. Active probing is an nginx Plus feature, so this stack does not offer it.
            </p>
          </fieldset>
        )}

        <fieldset className="fs">
          <legend>State</legend>
          <Toggle label="Enabled" hint="A disabled host is not rendered at all." on={h.enabled} set={(v) => set("enabled", v)} />
          <Toggle label="Websockets" hint="Passes Upgrade and Connection through." on={h.websockets} set={(v) => set("websockets", v)} />
        </fieldset>
      </>)}

      {tab === "routes" && (<>
        <p className="hint" style={{ marginTop: 0 }}>
          <b>Routes send one path somewhere else.</b> Everything not matched here goes
          to the backends on the General tab — those are the site&apos;s default pool,
          and a site works with no routes at all. A route matches first: an exact path
          beats a prefix, and a longer prefix beats a shorter one.
        </p>
        {(h.locations ?? []).map((l, i) => {
          const setLoc = (patch: Partial<typeof l>) =>
            set("locations", (h.locations ?? []).map((x, j) => (j === i ? { ...x, ...patch } : x)));
          const setLB = (bi: number, patch: Partial<typeof l.backends[0]>) =>
            setLoc({ backends: l.backends.map((b, j) => (j === bi ? { ...b, ...patch } : b)) });
          return (
            <fieldset className="fs" key={i}>
              <legend>{l.path || "new route"}</legend>
              <div className="grid2">
                <label className="fld"><span>Path</span>
                  <input value={l.path} placeholder="/api"
                    onChange={(e) => setLoc({ path: e.target.value })} /></label>
                <label className="fld"><span>Match</span>
                  <select className="inp" value={l.match_type}
                    onChange={(e) => setLoc({ match_type: e.target.value as any })}>
                    <option value="prefix">starts with</option>
                    <option value="exact">exactly</option>
                    <option value="regex">regex</option>
                  </select></label>
              </div>
              {l.match_type === "prefix" && (
                <p className="hint">
                  nginx picks the longest matching prefix, so /api/v2 wins over /api
                  wherever either appears in this list.
                </p>)}
              {l.backends.map((b, bi) => (
                <div className="row" key={bi} style={{ marginBottom: 6 }}>
                  <input className="inp grow" value={b.host} placeholder="backend host"
                    onChange={(e) => setLB(bi, { host: e.target.value })} />
                  <input className="inp" style={{ width: 86 }} type="number" value={b.port}
                    onChange={(e) => setLB(bi, { port: +e.target.value })} />
                  <input className="inp" style={{ width: 74 }} type="number" value={b.weight}
                    title="weight" onChange={(e) => setLB(bi, { weight: +e.target.value })} />
                  <label className="ck" title="only used when every primary is down">
                    <input type="checkbox" checked={b.backup}
                      onChange={(e) => setLB(bi, { backup: e.target.checked })} /> backup</label>
                  <button className="x" type="button"
                    onClick={() => setLoc({ backends: l.backends.filter((_, j) => j !== bi) })}>✕</button>
                </div>
              ))}
              <div className="row">
                <button className="btn sm" type="button"
                  onClick={() => setLoc({ backends: [...l.backends, { host: "", port: 80, weight: 1, backup: false, down: false }] })}>
                  Add backend</button>
                <select className="inp" value={l.balance_method}
                  onChange={(e) => setLoc({ balance_method: e.target.value })}>
                  <option value="round_robin">round robin</option>
                  <option value="least_conn">least connections</option>
                  <option value="ip_hash">by client address</option>
                  <option value="sticky">sticky sessions</option>
                </select>
                <span style={{ flex: 1 }} />
                <button className="btn sm danger" type="button"
                  onClick={() => set("locations", (h.locations ?? []).filter((_, j) => j !== i))}>
                  Remove route</button>
              </div>
            </fieldset>
          );
        })}
        <button className="btn" type="button"
          onClick={() => set("locations", [...(h.locations ?? []), {
            path: "", match_type: "prefix" as const, scheme: "http" as const,
            balance_method: "round_robin", websockets: true, connect_timeout_s: 5,
            advanced_config: "", backends: [{ host: "", port: 80, weight: 1, backup: false, down: false }],
          }])}>Add a route</button>
      </>)}

      {tab === "proxies" && (<>
        <fieldset className="fs">
          <legend>Proxies serving this site</legend>
          {nodes.map((n) => {
            const pl = places.find((p) => p.node_id === n.id);
            const on = chosen.includes(n.id);
            return (
              <div className="tog" key={n.id}>
                <div style={{ minWidth: 0 }}>
                  <div className="tl">
                    {n.name}
                    {pl?.role === "draining" && <Pill k="warn" nb> draining</Pill>}
                    {pl?.drift && <Pill k="crit" nb> changed on the node</Pill>}
                  </div>
                  <div className="th">
                    {n.reachable ? "reachable" : "unreachable"}
                    {pl?.last_applied_rev ? ` · revision ${pl.last_applied_rev}` : ""}
                  </div>
                </div>
                <input className="sw" type="checkbox" checked={on}
                  onChange={(e) => setChosen(e.target.checked
                    ? [...chosen, n.id]
                    : chosen.filter((x) => x !== n.id))} />
              </div>
            );
          })}
          {chosen.length === 0 && (
            <div className="banner b-err" style={{ marginTop: 11 }}><span className="ic">!</span>
              <div>A site needs at least one proxy. Drain a placement instead of removing the last one —
              draining is reversible in seconds; removing loses the configuration.</div></div>
          )}
          {chosen.length > 1 && (
            <div className="banner b-info" style={{ marginTop: 11 }}><span className="ic">i</span>
              <div><strong>Load balanced across {chosen.length} proxies.</strong> Point one DNS record at each,
              and traffic spreads across them. Protection settings are shared: one profile, one set of rules,
              applied to every proxy — a site cannot be strict on one and open on another.</div></div>
          )}
        </fieldset>

        {places.length > 1 && (
          <fieldset className="fs">
            <legend>Maintenance</legend>
            {places.map((p) => (
              <div className="tog" key={p.id}>
                <div style={{ minWidth: 0 }}>
                  <div className="tl">{p.node_name}</div>
                  <div className="th">{p.in_dns
                    ? "taking traffic"
                    : "out of rotation — still answering what it already has"}</div>
                </div>
                {/* The one control in this drawer that acts at once.
                      Everything else here waits for Save, so a button
                      that records a node as out of rotation the moment
                      it is pressed has to say so and ask.

                      It does NOT touch DNS. There is no DNS integration:
                      this marks the intent, keeps the node serving what
                      it already has, and refuses to drain the last one.
                      The record itself is yours to move. */}
                <button className={`btn sm${p.in_dns ? " danger" : ""}`} type="button"
                  onClick={async () => {
                    const ok = await ask(p.in_dns
                      ? { title: `Mark ${p.node_name} as drained for this site now?`,
                          danger: true, confirm: "Drain it",
                          body: <>This happens immediately, without an apply. It records that the
                            proxy is leaving rotation and keeps it serving what it has. It does{" "}
                            <b>not</b> change DNS &mdash; this panel has no DNS integration.
                            Withdraw the record yourself, wherever you publish it.</> }
                      : { title: `Mark ${p.node_name} as back in rotation now?`,
                          confirm: "Put it back",
                          body: <>This happens immediately, without an apply. Put the DNS record
                            back yourself as well.</> });
                    if (!ok) return;
                    try {
                      await post(`/placements/${p.id}/${p.in_dns ? "drain" : "resume"}`, {});
                      setPlaces(await get<Placement[]>(`/hosts/${id}/placements`));
                    } catch (e: any) { setErr(e.message); }
                  }}>{p.in_dns ? "Drain now" : "Resume now"}</button>
              </div>
            ))}
            <p className="hint">
              <strong>These two act immediately</strong>, unlike everything else in this
              drawer, which waits for Save.{" "}
              Draining <strong>records</strong> that a proxy is leaving rotation. It keeps
                serving what it already has, and this panel refuses to drain the last one
                still carrying the site.{" "}
                <strong>It does not change DNS.</strong> There is no DNS integration here —
                withdraw the record wherever you publish it, then drain. In that order you can
                reload the proxy without any visitor meeting the few seconds where protection
                reloads with it, which a single proxy cannot avoid at any price.
            </p>
          </fieldset>
        )}
      </>)}

      {tab === "ssl" && (<>
        <Sec t="Client certificates" />
        {cas.length === 0 ? (
          <p className="hint">
            Asking visitors for a certificate needs an authority to check it against,
            and none has been added. Add one under <b>Security &rarr; Client CAs</b>
            first; until then this cannot be switched on, which is why the request
            path lists it among what is still available.
          </p>
        ) : (<>
          <Field label="Required from"
            hint="Off asks for nothing. Optional asks, and lets a visitor through either way — useful for logging who has one. Required refuses anyone without a valid certificate from this authority.">
            <select className="sel" value={h.client_cert_mode || "off"}
              onChange={(e) => set("client_cert_mode", e.target.value)}>
              <option value="off">Off — no certificate is asked for</option>
              <option value="optional">Optional — asked for, not required</option>
              <option value="on">Required — refused without one</option>
            </select>
          </Field>
          {h.client_cert_mode && h.client_cert_mode !== "off" && (<>
            <Field label="Authority">
              <select className="sel" value={h.client_ca_id ?? ""}
                onChange={(e) => set("client_ca_id", e.target.value ? Number(e.target.value) : null)}>
                <option value="">Choose one…</option>
                {cas.map((c) => <option key={c.id} value={c.id}>{c.name} — {c.subject}</option>)}
              </select>
            </Field>
            <Field label="Chain depth"
              hint="How many intermediates may sit between the visitor's certificate and the authority. 1 unless you issue through an intermediate.">
              <input type="number" min={1} max={10} value={h.client_cert_depth || 1}
                onChange={(e) => set("client_cert_depth", Number(e.target.value))} />
            </Field>
            {!h.client_ca_id && (
              <div className="banner b-warn"><span className="ic">!</span>
                <div>Choose an authority, or this will not be rendered at all.</div></div>)}
          </>)}
        </>)}
        <fieldset className="fs">
          <legend>Certificate</legend>
          <Field label="Certificate"
            hint={certs.length ? undefined : "No certificates yet. Upload one under Certificates — issuance is not built yet."}>
            <select className="inp" value={h.certificate_id ?? 0}
              onChange={(e) => set("certificate_id", Number(e.target.value) || null)}>
              <option value={0}>— none (plain HTTP) —</option>
              {certs.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.nice_name}{c.days_left != null ? ` — ${c.days_left < 0 ? "expired" : `${c.days_left} days left`}` : ""}
                </option>
              ))}
            </select>
          </Field>
        </fieldset>
        <fieldset className="fs">
          <legend>Behaviour</legend>
          <Toggle label="Force SSL" hint="Plain HTTP is redirected. Needs a certificate."
            on={h.ssl_forced} set={(v) => set("ssl_forced", v)} disabled={!h.certificate_id} />
          <Toggle label="HTTP/2" on={h.http2_support} set={(v) => set("http2_support", v)} />
          <Toggle label="HSTS" disabled={!h.certificate_id}
            hint="Tells browsers never to use plain HTTP for this name again. Hard to undo: a browser that has seen it will refuse HTTP until the max-age expires."
            on={h.hsts_enabled} set={(v) => set("hsts_enabled", v)} />
          <Toggle label="Include subdomains" disabled={!h.hsts_enabled}
            hint="Applies the same rule to every subdomain, including ones that do not exist yet and any that cannot serve TLS."
            on={h.hsts_subdomains} set={(v) => set("hsts_subdomains", v)} />
        </fieldset>
      </>)}

      {tab === "security" && (<>
        <fieldset className="fs">
          <legend>Web application firewall</legend>
          <Sec t="IP reputation" />
          <Toggle label="Check this site's visitors against CrowdSec"
            on={h.crowdsec_enabled !== false}
            set={(v) => set("crowdsec_enabled", v)}
            hint="A banned address is refused before the WAF, the cache or the backend sees it. Turn it off for a site behind a CDN, whose egress addresses collect bans earned by other people's traffic. It cannot turn CrowdSec on when the fleet has it off." />

          <Sec t="Request inspection" />
          <p className="hint" style={{ marginTop: 0 }}>
            What looks at the request itself &mdash; its path, its query, its headers.
            One engine does this, never two: they would both judge the same request,
            double the latency, and give you two places to look for one verdict.
          </p>
          <Picker
            value={h.cs_appsec_enabled ? "crowdsec" : (h.waf_profile_id ? String(h.waf_profile_id) : "")}
            onPick={(v) => {
              // One control, two fields. Choosing an engine turns the other
              // off in the same gesture, so the exclusive rule is something
              // the form cannot break rather than an error it reports.
              if (v === "crowdsec") {
                setH({ ...h, cs_appsec_enabled: true, waf_profile_id: null });
                setDirty(true);
              } else {
                setH({ ...h, cs_appsec_enabled: false,
                        waf_profile_id: v ? Number(v) : null });
                setDirty(true);
              }
            }}
            choices={[
              { value: "", name: "Not inspected", summary: "none",
                desc: "Nothing looks at the content of requests to this site. The address is still checked against CrowdSec above, which judges who is asking rather than what they ask for." },
              { value: "crowdsec", name: "CrowdSec - AppSec", tag: "appsec", tagClass: "m-prevent",
                desc: "CrowdSec's own inspection, using the OWASP core rule set. It is the only one of the two that reads the request BODY, which is where an API's false positives and a real injection both tend to live. Costs about 4 ms a request. A rule that fires on traffic you expect can be exempted per host and path from CrowdSec \u2192 why banned." },
              // ONE way to be off, which is "Not inspected" above.
            //
            // A profile whose mode is inactive is a second one: same
            // effect, different name, and the only difference was that
            // the association survived. Offering both meant choosing
            // between two spellings of nothing, and the one that read
            // like it watched was the quieter path to no protection.
            // Re-enabling picks a profile, which is a click.
            ...profiles.filter((p) => p.mode !== "inactive").map((p) => ({
                value: String(p.id),
                // The engine belongs in the name. A list reading Prevent,
                // Detect, Off said nothing about WHICH engine would be doing
                // it, while the one CrowdSec entry sat among them looking
                // like another profile of the same kind.
                name: "OpenAppSec - " + p.name,
                tag: p.mode,
                tagClass: `m-${p.mode.split("-")[0]}`,
                desc: (p.description || "No description.")
                  + (p.site_count > 0 ? ` \u00b7 used by ${p.site_count} site${p.site_count === 1 ? "" : "s"}` : ""),
              })),
            ]} />
          
          {h.cs_appsec_enabled && (<>
            <div style={{ marginTop: 13 }}>
              <Field label="Paths where the address check does not run"
                hint="One prefix a line, each starting with a slash. For an endpoint polled from an address that collects other people&rsquo;s bans &mdash; a health check behind a shared address, a webhook from a busy provider. Blunter than exempting one rule: nothing is checked here at all, so keep the prefixes narrow.">
                <textarea className="inp" rows={3} spellCheck={false}
                  placeholder={"/healthz\n/api/webhooks/"}
                  value={(h.cs_skip_paths || []).join("\n")}
                  onChange={(e) => set("cs_skip_paths",
                    e.target.value.split("\n").map((x) => x.trim()).filter(Boolean))} />
              </Field>
            </div>
            <p className="hint">
              A rule that fires on traffic you expect is a different problem, and belongs
              in CrowdSec &rarr; why banned &rarr; exempt this rule here. That stops one
              rule on one path and leaves the rest of the inspection on.
            </p>
          </>)}

          {/* open-appsec only: CrowdSec has no confidence dial, and showing
              one under it would promise a control that does nothing. */}
          {!h.cs_appsec_enabled && h.waf_profile_id != null && (<>
          <div style={{ marginTop: 13 }}>
            <Field label="How sure the WAF must be before it acts"
              hint={h.min_confidence_override
                ? "Set for this host alone. Use it for one noisy application rather than moving it to its own profile for a single setting."
                : "Following the profile. Change it here to affect this host only."}>
              <Picker
                value={h.min_confidence_override ?? ""}
                onPick={(v) => set("min_confidence_override", v || null)}
                choices={[
                  { value: "", name: "Follow the profile", summary: h.effective_confidence,
                    desc: `Whatever the profile says, currently ${h.effective_confidence}. Moves with the profile if someone changes it.` },
                  { value: "medium", name: "Medium", summary: "medium",
                    desc: "Acts on weaker signals. Catches more, and misfires more — expect false positives on an application with unusual traffic." },
                  { value: "high", name: "High", summary: "high",
                    desc: "The usual balance, and what most profiles are set to." },
                  { value: "critical", name: "Critical", summary: "critical",
                    desc: "Only the clearest attacks. Fewest false positives, and more gets through." },
                ]} />
            </Field>
          </div></>)}
          {!h.waf_profile_id && (
            <div className="banner b-err" style={{ marginTop: 11 }}>
              <span className="ic">!</span>
              <div>With no profile this host is served without inspection. That is the condition this panel
              exists to make visible, so it will be counted as unprotected on the dashboard.</div>
            </div>
          )}
        </fieldset>
        <fieldset className="fs">
          <legend>Exception presets</legend>
          <details className="fold">
            <summary>
              <span>Exemptions for software that trips the rules on normal use</span>
              <b className={h.waf_presets.length ? "has" : undefined}>
                  {h.waf_presets.length ? `${h.waf_presets.length} on` : "none"}</b>
            </summary>
            <p className="hint" style={{ marginTop: 11, marginBottom: 11 }}>
              Each preset exempts only the specific paths or parameters that misfire — and says
              what it gives up, because every exemption is a hole however small.
            </p>
          {presets.map((p) => {
            const on = h.waf_presets.includes(p.key);
            const open = openPreset === p.key;
            return (
              <div key={p.key} className="tog" style={{ alignItems: "flex-start" }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="tl">{p.name}</div>
                  <div className="th">{p.description}</div>
                  {on && (
                    <div className="th" style={{ color: "var(--warn)", marginTop: 5 }}>
                      <b>Gives up:</b> {p.tradeoff}
                    </div>
                  )}
                  <button type="button" className="btn sm ghost" style={{ marginTop: 6, padding: "3px 8px" }}
                    onClick={() => setOpenPreset(open ? null : p.key)}>
                    {open ? "hide" : `show the ${p.exceptions.length} exemptions`}
                  </button>
                  {open && (
                    <ul style={{ margin: "7px 0 0", paddingLeft: 17, fontSize: 11.8, color: "var(--muted)" }}>
                      {p.exceptions.map((e, i) => (
                        <li key={i} style={{ marginBottom: 3 }}>
                          <span className="mono">{e.url || e.param_name || e.protection}</span> — {e.why}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <input className="sw" type="checkbox" checked={on}
                  onChange={(e) => set("waf_presets", e.target.checked
                    ? [...h.waf_presets, p.key]
                    : h.waf_presets.filter((k) => k !== p.key))} />
              </div>
            );
          })}
          </details>
        </fieldset>

      </>)}

      {tab === "access" && (<>
        <fieldset className="fs">
          <legend>Access</legend>
          <Field label="Access list" hint="Basic authentication and address rules, applied before anything reaches the backend.">
            <select className="inp" value={h.access_list_id ?? 0}
              onChange={(e) => set("access_list_id", Number(e.target.value) || null)}>
              <option value={0}>— open to everyone —</option>
              {lists.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
            </select>
          </Field>
          <div style={{ marginTop: 11 }}>
            <Toggle label="Block common exploits"
              hint="Rejects a short list of obvious probe patterns. Cheap, and not a substitute for the WAF."
              on={h.block_exploits} set={(v) => set("block_exploits", v)} />
          </div>
        </fieldset>
        <fieldset className="fs">
          <legend>Where visitors may come from</legend>
          <Field label="Country rule"
            hint={h.country_mode === "allow"
              ? "Only the countries below are admitted. An address the database cannot place is refused, so an allow-list never admits something it could not identify."
              : h.country_mode === "block"
              ? "Everyone except the countries below is admitted."
              : "Country is not considered."}>
            <Seg value={h.country_mode as "off" | "block" | "allow"}
              set={(v) => set("country_mode", v)}
              options={[{ v: "off", l: "Off" }, { v: "block", l: "Block these" }, { v: "allow", l: "Allow only these" }]} />
          </Field>

          {h.country_mode !== "off" && (<>
            <div style={{ marginTop: 13 }}>
              {h.countries.length > 0 && (
                <div className="chips" style={{ marginBottom: 9 }}>
                  {h.countries.map((c) => (
                    <button key={c} className="chip on" type="button"
                      title="Remove"
                      onClick={() => set("countries", h.countries.filter((x) => x !== c))}>
                      {flag(c)} {countryName(c)} <span className="n">✕</span>
                    </button>
                  ))}
                </div>
              )}
                {/* Type to find one. A dropdown of 249 is a scroll, and the
                    shortlist it replaced simply omitted whatever you needed. */}
                <CountryPicker
                  taken={h.countries}
                  onPick={(c) => set("countries", [...h.countries, c])} />
            </div>
            {h.countries.length === 0 && (
              <div className="banner b-err" style={{ marginTop: 11 }}><span className="ic">!</span>
                <div>Pick at least one country, or set the rule to Off. A rule with no countries cannot be saved.</div></div>
            )}
            <p className="hint">
              Country rules need a GeoIP database, under <b>Settings</b>. Without one the rule is stored
              but not applied — a lookup with no database would stop nginx loading at all, so it is left
              out rather than risking the fleet.
            </p>
          </>)}
        </fieldset>

        <fieldset className="fs">
          <legend>Maintenance</legend>
          <Toggle label="Pause this site" on={h.maintenance} set={(v) => set("maintenance", v)}
            hint="Visitors get a holding page and a 503, which tells search engines to come back rather than to drop the page. Addresses on the global allowlist still reach the site, so you can check it before turning this off." />
          {h.maintenance && (
            <div style={{ marginTop: 11 }}>
              <Field label="Message shown to visitors"
                hint="Plain text. Say roughly when you will be back if you can — it is the only thing a visitor can act on.">
                <input className="inp" value={h.maintenance_message}
                  onChange={(e) => set("maintenance_message", e.target.value)}
                  placeholder="We are upgrading the database. Back within the hour." />
              </Field>
            </div>
          )}
        </fieldset>

        <div className="banner b-info"><span className="ic">i</span>
          <div>The <b>global allowlist</b> under Settings overrides both of these. It exists because the
          first thing a new rule blocks is usually the person who wrote it.</div></div>
      </>)}

      {tab === "limits" && (<>
        <p className="hint" style={{ marginTop: 0 }}>
          Applied by nginx before the request reaches a backend. A request refused here
          answers 429 with the styled page, not a 503.
        </p>
        <fieldset className="fs">
          <legend>Traffic shaping</legend>
          <Toggle on={!!h.traffic?.enabled}
            set={(v) => set("traffic", v
              ? { enabled: true, max_connections: 0, connections_per_ip: 0,
                  rate_kbps: 0, burst_kb: 0, requests_per_second: 0,
                  request_burst: 0, request_nodelay: false, peak_kbps_per_node: 0 }
              : null)}
            label="Limit what this host may consume"
            hint="Off means no limits at all. Every field below uses 0 for no limit." />
          {h.traffic?.enabled && (() => {
            const t = h.traffic!;
            const up = (k: string, v: any) => set("traffic", { ...t, [k]: v });
            const peak = t.rate_kbps > 0 && t.max_connections > 0
              ? t.rate_kbps * t.max_connections : 0;
            return (<>
              <div className="grid2">
                <Field label="Connections at once, whole host"
                       hint="Counted across every visitor. This is the half that makes a bandwidth cap possible.">
                  <input className="inp mono" type="number" min={0} value={t.max_connections}
                    onChange={(e) => up("max_connections", Number(e.target.value))} /></Field>
                <Field label="Connections at once, per visitor"
                       hint="Stops one client taking the host's whole allowance. Must be the smaller of the two.">
                  <input className="inp mono" type="number" min={0} value={t.connections_per_ip}
                    onChange={(e) => up("connections_per_ip", Number(e.target.value))} /></Field>
                <Field label="Speed per connection (KB/s)"
                       hint="nginx limits per connection, not per site. On its own this is not a cap.">
                  <input className="inp mono" type="number" min={0} value={t.rate_kbps}
                    onChange={(e) => up("rate_kbps", Number(e.target.value))} /></Field>
                <Field label="Full speed for the first (KB)"
                       hint="Lets the page and its assets arrive quickly while large downloads stay shaped. Without it a shaped site feels broken.">
                  <input className="inp mono" type="number" min={0} value={t.burst_kb}
                    onChange={(e) => up("burst_kb", Number(e.target.value))} /></Field>
                <Field label="Requests per second, per visitor"
                       hint="Congestion control rather than bandwidth: stops one client making many expensive requests at once.">
                  <input className="inp mono" type="number" min={0} value={t.requests_per_second}
                    onChange={(e) => up("requests_per_second", Number(e.target.value))} /></Field>
                <Field label="Requests allowed to bunch up"
                       hint="Real clients arrive in clumps. Without a burst, normal browsing is refused.">
                  <input className="inp mono" type="number" min={0} value={t.request_burst}
                    onChange={(e) => up("request_burst", Number(e.target.value))} /></Field>
              </div>
              <Toggle on={t.request_nodelay} set={(v) => up("request_nodelay", v)}
                label="Refuse a burst instead of slowing it down"
                hint="Off is kinder to a real visitor who briefly bunched up. On is better against a tool." />

              {/* The number people actually came for. */}
              <div className={`banner ${peak ? "b-info" : "b-warn"}`} style={{ marginTop: 12 }}>
                <span className="ic">{peak ? "i" : "!"}</span>
                <div>
                {peak > 0 ? (<>
                  <b>Ceiling: {fmtRate(peak)} per proxy.</b>{" "}
                  {t.max_connections} connections x {t.rate_kbps} KB/s. Each proxy enforces this
                  on its own, so a fleet of N proxies serving this host can reach N times it.
                </>) : (<>
                  <b>No bandwidth ceiling yet.</b>{" "}
                  nginx limits speed per connection, so a rate alone is not a cap: a hundred
                  visitors at {t.rate_kbps || 0} KB/s is a hundred times that. Set both a rate
                  <i> and</i> a connection limit to get one.
                </>)}
                </div>
              </div>
            </>);
          })()}
        </fieldset>
      </>)}

      {tab === "cache" && (<>
        <Sec t="Cache" />
        <p className="hint" style={{ marginTop: 0 }}>
          A profile is the switch: attach one and this site is cached, detach it and
          every request goes to a backend. A cached hit is still inspected — the WAF
          runs before the cache, not after it.
        </p>
        <label className="fld"><span>Cache profile</span>
          <select className="inp" value={h.cache_profile_id ?? ""}
            onChange={(e) => set("cache_profile_id", e.target.value ? +e.target.value : null)}>
            <option value="">Not cached — every request reaches a backend</option>
            {caches.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} — keeps a 200 for {c.valid_200_s}s
                {c.stale_while_revalidate ? ", serves stale while refreshing" : ""}
              </option>))}
          </select></label>
        {caches.length === 0 && (
          <p className="hint">No cache profiles exist yet. Create one on the Cache screen first.</p>
        )}
        {id && h.cache_profile_id && (
          <fieldset className="fs">
            <legend>empty it now</legend>
            <div className="tog">
              <div><div className="tl">Clear this site&apos;s cache</div>
                <div className="th">
                  Takes effect at once on every proxy serving this site, without an apply.
                  The next visitor gets a fresh copy.</div></div>
              <button className="btn sm" type="button" disabled={purging}
                onClick={async () => {
                  setPurging(true); setPurged("");
                  try {
                    const r = await post<{ purged: number; nodes: any[] }>(
                      `/hosts/${id}/purge`, { path: "/*" });
                    setPurged(`Emptied on ${r.purged} of ${r.nodes.length} ${r.nodes.length === 1 ? "proxy" : "proxies"}.`);
                  } catch (e: any) { setErr(e.message); } finally { setPurging(false); }
                }}>{purging ? "Clearing…" : "Clear now"}</button>
            </div>
            {purged && <p className="hint" style={{ color: "var(--ok)" }}>{purged}</p>}
          </fieldset>
        )}
      </>)}

      {tab === "alerts" && (<>
        <Sec t="Tell me when this site is attacked" />
        <div className="card" style={{ padding: 15, marginBottom: 16 }}>
          {!chans.length ? (
            <p className="hint" style={{ margin: 0 }}>
              No notification channel is set up yet, so there is nowhere to send this.
              Add one under <b>Alerts</b> in the menu, then come back — the threshold is
              saved either way, it just has nobody to tell.
            </p>
          ) : (
            <p className="hint" style={{ marginTop: 0 }}>
              Goes to whichever channels have this alert switched on:{" "}
              <b>{chans.map((c) => c.name).join(", ")}</b>. Channels are configured
              under Alerts; this page only decides when to speak.
            </p>
          )}

          <div className="tog" style={{ paddingLeft: 0, paddingRight: 0 }}>
            <div>
              <div className="tl">Alert on a burst of attacks</div>
              <div className="th">
                A hundred a minute at one site is an incident; spread across a fleet it
                is an ordinary day. This watches this site alone.
              </div>
            </div>
            <input className="sw" type="checkbox"
              checked={(h.attack_alert_per_min) > 0}
              onChange={(e) => set("attack_alert_per_min", e.target.checked ? 30 : 0)} />
          </div>

          {(h.attack_alert_per_min) > 0 && (
            <div style={{ marginTop: 14 }}>
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                <label className="tl" htmlFor="arate">Attacks a minute before alerting</label>
                <b className="mono" style={{ fontSize: 15 }}>{h.attack_alert_per_min}</b>
              </div>
              <input id="arate" className="rng" type="range" min={1} max={250} step={1}
                value={h.attack_alert_per_min}
                onChange={(e) => set("attack_alert_per_min", Number(e.target.value))} />
              <div className="row rngends"><span>1</span><span>250</span></div>
              <p className="hint" style={{ marginBottom: 0 }}>
                Counted over the last full minute, not an average — a five-minute mean
                hides a thirty-second flood. At most one alert per site every fifteen
                minutes, so a sustained attack is one message rather than ninety.
              </p>
            </div>
          )}
        </div>
      </>)}

      {tab === "advanced" && (<>
        <fieldset className="fs">
          <legend>Limits</legend>
          <Field label="Maximum request body" hint="nginx syntax: 1m, 50m, 2g. 0 removes the limit.">
            <input className="inp" value={h.client_max_body_size}
              onChange={(e) => set("client_max_body_size", e.target.value)} />
          </Field>
        </fieldset>
        <fieldset className="fs">
          <legend>Balancing and session affinity</legend>
          <Field label="How requests are spread"
                 hint="Round robin honours the weights. Least connections suits slow, uneven requests. By client address ties a visitor to a backend by IP. Sticky ties them by cookie.">
            <select className="inp" value={h.balance_method || "round_robin"}
                    onChange={(e) => set("balance_method", e.target.value)}>
              <option value="round_robin">Round robin, by weight</option>
              <option value="least_conn">Fewest connections</option>
              <option value="ip_hash">By client address</option>
              <option value="sticky">Sticky — keep a session on one backend</option>
            </select>
          </Field>
          {h.balance_method === "sticky" && (
            <Field label="Use an existing application cookie"
                   hint="Leave empty and the proxy issues its own. Name one your application already sets (JSESSIONID, PHPSESSID) to avoid introducing a second cookie.">
              <input className="inp mono" value={h.sticky_cookie || ""}
                     placeholder="(the proxy issues its own)"
                     onChange={(e) => set("sticky_cookie", e.target.value)} />
            </Field>
          )}
          {h.balance_method === "ip_hash" && (
            <p className="note">
              By address is not the same as by session. Everyone behind one office NAT lands on
              a single backend, and a phone moving between wifi and mobile data changes backend
              mid-request. <b>Sticky</b> follows the session instead.
            </p>
          )}
          <Field label="Seconds to wait for a backend to accept"
                 hint="One attempt, not the whole retry sequence. Short: a backend on your own network that cannot accept in three seconds is down. Raise it only for a backend across a slow link.">
            <input className="inp mono" type="number" min={1} max={120}
                   value={h.connect_timeout_s ?? 3}
                   onChange={(e) => set("connect_timeout_s", Number(e.target.value))} />
          </Field>
          <p className="note">
            A request that meets a failing backend is retried on the next one, up to once per
            backend. A <b>backup</b> backend takes traffic only when every primary is unavailable.
          </p>
        </fieldset>
        <fieldset className="fs">
          <legend>Public status page</legend>
          <Toggle on={!!h.status_public} set={(v) => set("status_public", v)}
            label="List this host on the public status page"
            hint="Off by default. The page shows the host name, whether it is up, and a 30-day percentage — never the backend, the node, or why a check failed." />
        </fieldset>
        <fieldset className="fs">
          <legend>Custom configuration</legend>
          <textarea className="inp" rows={9} style={{ fontFamily: "var(--mono)", fontSize: 12.5 }}
            value={h.advanced_config} onChange={(e) => set("advanced_config", e.target.value)}
            placeholder="# inserted inside this host's server block" />
          <div className="row" style={{ gap: 9, marginTop: 7, alignItems: "center" }}>
            <button className="btn sm" type="button" disabled={snipBusy}
                    onClick={async () => {
                      setSnipBusy(true); setSnip(null);
                      try {
                        const r = await post<{ ok: boolean; error?: string }>(
                          "/validate-snippet", { scope: "server", body: h.advanced_config });
                        setSnip(r.ok ? { ok: true } : { ok: false, msg: r.error || "rejected" });
                      } catch (e) {
                        setSnip({ ok: false, msg: String(e) });
                      } finally { setSnipBusy(false); }
                    }}>
              {snipBusy ? "Checking…" : "Check with nginx"}
            </button>
            {snip?.ok && <Pill k="ok">nginx accepts this</Pill>}
            {snip && !snip.ok && <Pill k="crit">nginx rejects this</Pill>}
          </div>
          {snip && !snip.ok && (
            <pre className="mono" style={{
              marginTop: 7, padding: "9px 11px", background: "var(--crit-soft)",
              border: "1px solid var(--crit)", borderRadius: 7, fontSize: 11.5,
              whiteSpace: "pre-wrap", color: "var(--ink)" }}>{snip.msg}</pre>
          )}
          <p className="hint">
            Inserted verbatim inside the server block. <b>Check with nginx</b> asks a real proxy
            whether it would accept this, which is the only authority: the grammar is
            context-sensitive and the available directives depend on which modules the build loaded.
            It is validated again with the rest of the configuration before anything goes live, so a
            mistake fails the apply rather than the proxy.
          </p>
        </fieldset>
      </>)}
    </Drawer>
  );
}
