import { useEffect, useRef, useState, type ReactNode } from "react";
import { useScrollPages } from "./useScrollPages";
import { Action, RowOps } from "./Actions";
import { useNewAction, useNewActions } from "./NewAction";
import { NewFrontend, EditFrontend } from "./NewFrontend";
import { notify } from "./Toasts";
import { CardList, type Column } from "./CardList";
import { StatusIcon } from "./StatusIcon";
import { DataTable, Pill, Drawer, Field, Toggle, Empty, Loading, LineChart, ScrollBox, profileTone, protectionWords, dnsWords, certTone, type Col } from "./ui";
import { patch, get, post, put, del, type Attempt, type Capacity, type Host, type Protection, type ProfileImpact, type HostHealth, type Cert, type AccessList, type Node, type Revision, type Profile, type Audit } from "./api";
import { useDirtyForm } from "./Dirty";
import { useErrorToast } from "./Toasts";
import { Picker } from "./Picker";

/* -------------------------------------------------------------- proxy hosts */


/** The three-row window the list becomes while a diagram is open.
 *
 *  A wheel notch over it does what an arrow key does, so the rule is
 *  the same however you move: whatever reaches the middle is what is
 *  drawn. Small deltas are accumulated, because a trackpad sends
 *  many tiny ones and treating each as a step makes it unusable.
 */
function ReelWrap({ on, step, children }: {
  on: boolean; step: React.MutableRefObject<(d: number) => void>; children: ReactNode;
}) {
  const acc = useRef(0);
  if (!on) return <>{children}</>;
  return (
    <div className="reel"
      onWheel={(e) => {
        acc.current += e.deltaY;
        const SNAP = 40;
        while (Math.abs(acc.current) >= SNAP) {
          step.current(acc.current > 0 ? 1 : -1);
          acc.current += acc.current > 0 ? -SNAP : SNAP;
        }
      }}>
      {children}
    </div>
  );
}

export function Hosts({ hosts, protection, health, busy, onEdit, onNew, onToggle, onDelete, onMap, onWatch, mappedID, compact }: {
  hosts: Host[] | null; protection: Protection[]; health: HostHealth[]; busy: boolean;
  onEdit: (id: number, tab?: string) => void; onNew: () => void;
  onMap: (h: Host) => void;
  mappedID?: number | null;
  onToggle: (id: number, v: boolean) => void; onDelete: (ids: number[]) => void;
  /** Open the attack map filtered to one site. */
  onWatch?: (id: number) => void;
  /** An editor is open beside the list, so it is a narrow strip. */
  compact?: boolean;
}) {
  const [f, setF] = useState("all");
  // Arrow keys step through the sites while a diagram is open, and
  // the wheel over the reel does the same thing: whatever reaches the
  // middle is what is drawn, so there is never a highlighted row that
  // is not the one on screen.
  const step = useRef<(d: number) => void>(() => {});
  useEffect(() => {
    if (mappedID == null) return;
    const k = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable)) return;
      if (e.key === "ArrowDown") { e.preventDefault(); step.current(1); }
      if (e.key === "ArrowUp") { e.preventDefault(); step.current(-1); }
    };
    addEventListener("keydown", k);
    return () => removeEventListener("keydown", k);
  }, [mappedID]);
  const [sel, setSel] = useState<Set<number>>(new Set());
  const [kill, setKill] = useState<Host | null>(null);
  // Sorting lived in the table headings. Without a table it needs a
  // control of its own, or the only order available is whatever the
  // API returned.
  const [sort, setSort] = useState("name");
  // Turning a site OFF stops it being served. A switch that does that
  // on one mis-click, in a row the pointer is already travelling
  // across, is a way to take a site down by accident. Turning one ON
  // is not asked about: it restores service.
  const [bulkOff, setBulkOff] = useState(false);
  const [douse, setDouse] = useState<Host | null>(null);

  useNewAction("New proxy host", onNew);
  if (hosts === null) return <Loading rows={6} />;
  const prot = new Map(protection.map((p) => [p.host_id, p]));
  const hp = new Map(health.map((h) => [h.proxy_host_id, h]));

  const blocking = (h: Host) => h.waf_mode?.startsWith("prevent");
  const detecting = (h: Host) => h.waf_mode?.startsWith("detect");
  // Two engines can inspect a request and only one may be on at a time,
  // so a host that chose CrowdSec has no WAF profile BY DESIGN. Reading
  // the profile alone called those hosts unprotected: a red stripe, a
  // count in the badge, and "inspecting nothing" under a host that was
  // inspecting every request. Anything that inspects counts here.
  const inspected = (h: Host) => blocking(h) || detecting(h) || !!h.cs_appsec_enabled;
  const balanced = (h: Host) => h.backends.length > 1;
  const counts: Record<string, number> = {
    all: hosts.length,
    enabled: hosts.filter((h) => h.enabled).length,
    disabled: hosts.filter((h) => !h.enabled).length,
    unprotected: hosts.filter((h) => h.enabled && !inspected(h)).length,
    detecting: hosts.filter((h) => h.enabled && detecting(h)).length,
    blocking: hosts.filter((h) => h.enabled && blocking(h)).length,
    balanced: hosts.filter(balanced).length,
    attacked: hosts.filter((h) => (h.attacks_24h ?? 0) > 0).length,
    mismatch: hosts.filter((h) => { const p = prot.get(h.id); return p && !p.agrees && !p.unknown; }).length,
    "backend-down": hosts.filter((h) => hp.get(h.id)?.backend_ok === false).length,
    "dns-wrong": hosts.filter((h) => ["elsewhere", "partial", "missing"].includes(hp.get(h.id)?.dns_state ?? "")).length,
  };

  let shown = hosts;
  if (f === "enabled") shown = shown.filter((h) => h.enabled);
  if (f === "disabled") shown = shown.filter((h) => !h.enabled);
  if (f === "unprotected") shown = shown.filter((h) => h.enabled && !inspected(h));
  if (f === "attacked") shown = shown.filter((h) => (h.attacks_24h ?? 0) > 0);
  if (f === "detecting") shown = shown.filter((h) => h.enabled && detecting(h));
  if (f === "blocking") shown = shown.filter((h) => h.enabled && blocking(h));
  if (f === "balanced") shown = shown.filter(balanced);
  if (f === "mismatch") shown = shown.filter((h) => { const p = prot.get(h.id); return p && !p.agrees && !p.unknown; });
  if (f === "backend-down") shown = shown.filter((h) => hp.get(h.id)?.backend_ok === false);
  if (f === "dns-wrong") shown = shown.filter((h) => ["elsewhere", "partial", "missing"].includes(hp.get(h.id)?.dns_state ?? ""));

  // One shared verdict per row, so the stripe and the ordering agree.
  const worst = (h: Host): "crit" | "warn" | null => {
      if (!inspected(h)) return "crit";
    if (hp.get(h.id)?.backend_ok === false) return "crit";
    if (h.waf_mode?.startsWith("detect")) return "warn";
    if (["missing", "elsewhere"].includes(hp.get(h.id)?.dns_state ?? "")) return "warn";
    return null;
  };
  const RANK = { crit: 0, warn: 1 } as Record<string, number>;
  // The three rows shown while a diagram is open: the one before, the
  // chosen one, the one after. Null when nothing is mapped, which is
  // the ordinary full list.
  const reelRows = (all: Host[]) => {
    if (mappedID == null) return null;
    const i = all.findIndex((h) => h.id === mappedID);
    if (i < 0) return null;
    const start = Math.max(0, Math.min(i - 1, all.length - 3));
    return all.slice(start, start + 3);
  };

  const ordered = (xs: Host[]) => [...xs].sort((a, b) => {
    if (sort === "worst") {
      const r = (h: Host) => RANK[worst(h) ?? ""] ?? 2;
      if (r(a) !== r(b)) return r(a) - r(b);
    }
    if (sort === "backend") {
      const ms = (h: Host) => hp.get(h.id)?.backend_ms ?? -1;
      if (ms(a) !== ms(b)) return ms(b) - ms(a);
    }
    if (sort === "port" && a.listen_port !== b.listen_port) return a.listen_port - b.listen_port;
    return (a.domains[0] || "").localeCompare(b.domains[0] || "");
  });

  const hostTone = (h: Host) => !h.enabled ? "off" as const : worst(h);

  const hostCols: Column<Host>[] = [
    // Icons only. The words are on hover, because a list says whether
    // something is wrong and a tooltip says what.
    { label: "Protection", width: "104px", sortBy: (h) => ({ off: 0, detect: 1, prevent: 2 } as Record<string, number>)
        [protection?.[h.id]?.intended ?? h.waf_mode ?? ""] ?? -1,
      help: "What the WAF does with a matching request on this site. A deny sign refuses it, a warning triangle records it and lets it through, and a crossed circle means nothing is inspected at all.", cell: (h) => {
        const p = prot.get(h.id);
        const mode = h.waf_mode ?? "";
        const extra = p?.unknown ? " — the node could not be read"
          : p && !p.agrees ? ` — but the node reports ${Object.values(p.observed).join(", ")}` : "";
        const profile = h.waf_profile ? ` (profile “${h.waf_profile}”)` : "";
        return (
          <span className="icell">
            {/* The colour says what happens to a request, not whether
                the setting is the one we would pick: red is stopped,
                amber is let through and written down, green is
                straight through untouched. */}
            {mode.startsWith("prevent")
              ? <StatusIcon sign="deny" tone="crit"
                  title={`Blocking attacks${profile}${extra}`} />
              : mode.startsWith("detect")
                ? <StatusIcon sign="warn" tone="warn"
                    title={`Recording attacks and letting them through${profile}${extra}`} />
                : <StatusIcon sign="arrow" tone="ok"
                    title={`Nothing is inspected — every request goes straight to the backend${extra}`} />}
          </span>);
      } },
    { label: "Backend", width: "104px", sortBy: (h) => { const x = hp.get(h.id);
        if (!x || x.backend_ok === null) return 3;
        return !x.backend_ok ? 0 : (x.backend_ms ?? 0) > 500 ? 1 : 2; },
      help: "Whether the backend answered the last health check, and how long it took. A cross means it did not answer; hover it for the reason.", cell: (h) => {
        const x = hp.get(h.id);
        if (!x || x.backend_ok === null)
          return <StatusIcon sign="dash" tone="mute" title="Not checked yet" />;
        return x.backend_ok
          ? <StatusIcon sign="tick" tone={(x.backend_ms ?? 0) > 500 ? "warn" : "ok"}
              title={`Answering — ${x.backend_status} in ${x.backend_ms} ms`} />
          : <StatusIcon sign="cross" tone="crit"
              title={`Not answering — ${x.backend_detail || "no reason given"}`} />;
      } },
    { label: "DNS", width: "104px", sortBy: (h) => { const st = hp.get(h.id)?.dns_state;
        if (!st || st === "unknown") return 3;
        return st === "ok" ? 2 : st === "partial" ? 1 : 0; },
      help: "Whether this name resolves to the proxies serving it. A warning here means visitors may not reach the site at all, however healthy everything else looks.", cell: (h) => {
        const x = hp.get(h.id);
        if (!x?.dns_state) return <StatusIcon sign="dash" tone="mute" title="Not checked" />;
        const d = x.dns_detail || dnsWords(x.dns_state);
        return x.dns_state === "ok"
          ? <StatusIcon sign="tick" tone="ok" title={`Resolves to this fleet — ${d}`} />
          : x.dns_state === "unknown"
            ? <StatusIcon sign="dash" tone="mute" title={`Not checked — ${d}`} />
            : <StatusIcon sign="warn" tone={x.dns_state === "partial" ? "warn" : "high"}
                title={`${dnsWords(x.dns_state)} — ${d}`} />;
      } },
    { label: "TLS", width: "104px", sortBy: (h) => (h.tls === "plain" || !h.tls) ? -1 : (h.tls_days ?? 1e6),
      help: "A closed padlock means a certificate is attached; the colour is how long it has left. An open one means plain http with no certificate.", cell: (h) => {
        if (h.tls === "plain" || !h.tls)
          return <StatusIcon sign="lockOpen" tone="mute"
            title={`Plain http on port ${h.listen_port} — no certificate`} />;
        const d = h.tls_days;
        const forced = h.ssl_forced ? ", http redirected to https" : ", plain http still accepted";
        return d == null
          ? <StatusIcon sign="lockClosed" tone="mute" title={`Certificate attached${forced}`} />
          : d < 0
            ? <StatusIcon sign="lockClosed" tone="crit" title={`Certificate EXPIRED ${-d} days ago${forced}`} />
            : <StatusIcon sign="lockClosed" tone={d <= 3 ? "high" : d <= 14 ? "warn" : "ok"}
                title={`Certificate valid for ${d} more days${forced}`} />;
      } },
    { label: "Attacks", width: "104px", sortBy: (h) => h.attacks_24h ?? 0,
      help: "Requests the WAF matched in the last 24 hours. Amber means this site is watching only, so they were recorded and passed through to the backend.", cell: (h) => {
        if (!h.attacks_24h) return <StatusIcon sign="dash" tone="mute" title="No attacks in 24 hours" />;
        const passed = h.waf_mode?.startsWith("detect");
        return (
          // The count is a question about traffic, not configuration;
          // it opens the attack map for this site rather than the
          // editor, which answered the wrong question.
          <button className="icell go" onClick={(e) => { e.stopPropagation(); onWatch?.(h.id); }}
            title={(passed
              ? `${h.attacks_24h} attacks in 24 hours — recorded and PASSED THROUGH, because this site is watching only`
              : `${h.attacks_24h} attacks in 24 hours, all refused`)
              + ". Opens the attack map for this site."}>
            <StatusIcon sign="flame" tone={passed ? "warn" : "ok"} fill title="" />
            <span className="n">{h.attacks_24h}</span>
          </button>);
      } },
  ];


  const listed = ordered(shown);
  const reel = reelRows(listed);
  step.current = (d: number) => {
    if (mappedID == null) return;
    const i = listed.findIndex((h) => h.id === mappedID);
    const n = listed[i + d];
    if (i >= 0 && n) onMap(n);
  };

  return (<>
    {bulkOff && (
      <Drawer title={`Stop serving ${sel.size} host${sel.size === 1 ? "" : "s"}?`}
        onClose={() => setBulkOff(false)} footer={<>
        <button className="btn" onClick={() => setBulkOff(false)}>Cancel</button>
        <button className="btn danger" onClick={() => {
          [...sel].forEach((id) => onToggle(id, false));
          setSel(new Set()); setBulkOff(false);
        }}>Stop serving {sel.size}</button>
      </>}>
        <p style={{ marginTop: 0 }}>
          These stop being served at the next apply. Visitors get whatever the proxy
          answers for an unknown name — not a maintenance page.
        </p>
        <ul className="plain">
          {hosts.filter((h) => sel.has(h.id)).map((h) => (
            <li key={h.id}><b>{h.domains[0] || "the default site"}</b></li>))}
        </ul>
      </Drawer>)}
    {douse && (
      <Drawer title="Stop serving this host?" onClose={() => setDouse(null)} footer={<>
        <button className="btn" onClick={() => setDouse(null)}>Cancel</button>
        <button className="btn danger"
          onClick={() => { onToggle(douse.id, false); setDouse(null); }}>
          Stop serving {douse.domains[0] || "the default site"}
        </button>
      </>}>
        <p style={{ marginTop: 0 }}>
          <strong>{douse.domains[0] || "the default site"}</strong> stops being served
          at the next apply. Visitors get whatever the proxy answers for an unknown
          name — not a maintenance page.
        </p>
        <fieldset className="fs">
          <legend>it is currently</legend>
          <div className="kv"><span className="k">protection</span>
            <span className="v">{protectionWords(douse.waf_mode)}</span></div>
          <div className="kv"><span className="k">backends</span>
            <span className="v">{douse.backends.join(", ") || douse.upstream}</span></div>
        </fieldset>
        <p className="hint">
          To take it out of service temporarily and show a page instead, use
          maintenance mode on the host's Access tab. Nothing changes on a proxy
          until you apply.
        </p>
      </Drawer>)}

    {kill && (
      <Drawer title="Delete this proxy host?" onClose={() => setKill(null)} footer={<>
        <button className="btn" onClick={() => setKill(null)}>Cancel</button>
        <button className="btn danger" onClick={() => { onDelete([kill.id]); setKill(null); }}>
          Delete {kill.domains[0] || "the default site"}
        </button>
      </>}>
        <p style={{ marginTop: 0 }}>
          <strong>{kill.domains[0] || "the default site"}</strong> and its configuration are removed
          from the database. Nothing changes on a node until you apply.
        </p>
        <fieldset className="fs">
          <legend>what goes with it</legend>
          <div className="tog"><div><div className="tl">{kill.backends.length} backend{kill.backends.length === 1 ? "" : "s"}</div>
            <div className="th">{kill.backends.join(", ")}</div></div></div>
          <div className="tog"><div><div className="tl">protection</div>
            <div className="th">{kill.waf_profile || kill.waf_mode || "none"}</div></div></div>
          <div className="tog"><div><div className="tl">placements</div>
            <div className="th">it stops being served wherever it is placed</div></div></div>
        </fieldset>
        <p className="hint">
          A certificate issued for this name is NOT deleted; it stays on the certificates
          screen and can be attached to another host or removed there.
        </p>
      </Drawer>)}

    {sel.size > 0 && (
      <div className="bulk">
        <b>{sel.size} selected</b>
        <span style={{ flex: 1 }} />
        <button className="btn sm" onClick={() => { [...sel].forEach((id) => onToggle(id, true)); setSel(new Set()); }}>Enable</button>
        <button className="btn sm danger" onClick={() => setBulkOff(true)}>Disable</button>
        <button className="btn sm danger" onClick={() => { onDelete([...sel]); setSel(new Set()); }}>Delete</button>
        <button className="btn sm ghost" onClick={() => setSel(new Set())}>Clear</button>
      </div>
    )}
      <Trouble counts={counts} active={f} onPick={setF} total={shown.length}
        picked={sel.size}
        onPickAll={(all) => setSel(all ? new Set(shown.map((h) => h.id)) : new Set())} />
      <ReelWrap on={reel !== null} step={step}>
      <CardList rows={reel ?? ordered(shown)} tone={hostTone} compact={compact}
        columns={hostCols} selected={sel} onSelect={setSel}
        markID={mappedID}
        onRow={(h) => onMap(h)}
        title={(h) => h.domains[0] || "the default site"}
        subtitle={(h) => [
          `${h.backends[0] ?? h.upstream}${h.backends.length > 1 ? ` +${h.backends.length - 1}` : ""}`,
          h.backends.length > 1 && h.balance_method ? h.balance_method.replace(/_/g, " ") : "",
          h.routes ? `${h.routes} route${h.routes === 1 ? "" : "s"}` : "",
          h.proxies > 1 ? `${h.proxies} proxies` : "",
        ].filter(Boolean).join(" · ")}
        right={(h) => (
          <input className="sw" type="checkbox" checked={h.enabled} disabled={busy}
            aria-label={h.enabled ? `Stop serving ${h.domains[0]}` : `Serve ${h.domains[0]}`}
            onChange={(e) => {
              if (e.target.checked) { onToggle(h.id, true); return; }
              e.target.checked = true;
              setDouse(h);
            }} />)}
        actions={(h) => (<>
          <Action name="diagram" title={`How a request reaches ${h.domains[0]}`}
            onClick={() => onMap(h)} />
          <Action name="edit" title={`Edit ${h.domains[0]}`} onClick={() => onEdit(h.id)} />
          <Action name="trash" danger title={`Delete ${h.domains[0]}`} onClick={() => setKill(h)} />
        </>)}
        empty={<Empty title={hosts.length ? "Nothing matches that filter" : "No proxy hosts yet"}>
          {hosts.length ? "Try another filter." : <>The first one takes a domain and a backend.{" "}
            <button className="btn sm primary" style={{ marginLeft: 8 }} onClick={onNew}>New proxy host</button></>}
        </Empty>} />
      </ReelWrap>
  </>);
}

/* ------------------------------------------------------------- certificates */

export function Certificates({ certs, onChanged }: { certs: Cert[] | null; onChanged: () => void }) {
  // Two create actions on this screen, declared together so they
  // draw side by side under the list instead of in two places.
  useNewActions("certs", [
    { label: "Request a certificate", run: () => setReq(true), primary: true },
    { label: "Load a certificate", run: () => setUp(true), primary: true, icon: "upload" },
  ]);
  const [up, setUp] = useState(false);
  const [req, setReq] = useState(false);
  const [log, setLog] = useState<Cert | null>(null);
  const [edit, setEdit] = useState<Cert | null>(null);
  if (certs === null) return <Loading />;

  const certTone2 = (c: Cert) =>
    c.state === "failed" ? "crit" as const
      : c.days_left != null && c.days_left < 0 ? "crit" as const
      : c.days_left != null && c.days_left <= 14 ? "warn" as const
      : null;

  const certCols: Column<Cert>[] = [
    { label: "Expires", width: "118px", cell: (c) => (<>
        <Pill k={certTone(c.days_left)}>
          {c.days_left == null ? "Unknown" : c.days_left < 0
            ? `Expired ${-c.days_left}d ago` : `${c.days_left} days`}</Pill>
        {c.expires_on && <div className="sub">{c.expires_on}</div>}
      </>) },
    { label: "Issued by", width: "minmax(130px,1.2fr)", cell: (c) => (<>
        <span className="ell" title={c.issuer || undefined}>{c.issuer || "—"}</span>
        <div className="sub">{c.provider === "letsencrypt" ? "Let\u2019s Encrypt" : c.provider}</div>
      </>) },
    { label: "In use", width: "84px", cell: (c) => c.host_count
        ? (<><span style={{ fontWeight: 600 }}>{c.host_count}</span>
            <div className="sub">host{c.host_count === 1 ? "" : "s"}</div></>)
        : <span className="tag t-mute">Unused</span> },
    { label: "State", width: "96px", cell: (c) => (
        <Pill k={c.state === "issued" || c.state === "deployed" ? "ok"
          : c.state === "failed" ? "crit" : "warn"}>{c.state}</Pill>) },
  ];

  return (<>
    <CardList rows={[...certs].sort((a, b) => (a.days_left ?? 1e9) - (b.days_left ?? 1e9))}
      columns={certCols} tone={certTone2}
      title={(c) => c.nice_name}
      subtitle={(c) => c.domain_names.join(", ")}
      actions={(c) => (<>
        {c.provider === "letsencrypt" && (
          <Action name="refresh" title={`Renew ${c.nice_name} now`}
            onClick={async () => { await post(`/certificates/${c.id}/renew`, {}); onChanged(); }} />)}
        <Action name="edit" title={`Edit ${c.nice_name}`} onClick={() => setEdit(c)} />
        <Action name="log" title={`Issuance log for ${c.nice_name}`} onClick={() => setLog(c)} />
        <Action name="trash" danger disabled={c.host_count > 0}
          title={c.host_count > 0
            ? `${c.nice_name} is used by ${c.host_count} site${c.host_count === 1 ? "" : "s"}`
            : `Delete ${c.nice_name}`}
          onClick={async () => { await del(`/certificates/${c.id}`); onChanged(); }} />
      </>)}
      empty={<Empty title="No certificates yet">
        Request one from Let&apos;s Encrypt, or upload your own.
      </Empty>} />
    <p className="note">
      A requested certificate renews at two thirds of its lifetime, leaving a third of it to notice and fix
      a failure. Every attempt keeps its transcript — open <b>Log</b> to see exactly what the CA said,
      which is the only thing that helps once a renewal has started failing.
    </p>
    {up && <UploadCert onClose={() => setUp(false)} onSaved={() => { setUp(false); onChanged(); }} />}
    {req && <RequestCert onClose={() => setReq(false)} onSaved={() => { setReq(false); onChanged(); }} />}
    {log && <CertLog cert={log} onClose={() => setLog(null)} />}
    {edit && <EditCert cert={edit} onClose={() => setEdit(null)}
      onSaved={() => { setEdit(null); onChanged(); }} />}
  </>);
}

/** EditCert changes the two things about a certificate that can change.
 *
 *  Everything else — the domains, the dates, the issuer — is inside a
 *  CA's signature, so editing it would only make the panel disagree
 *  with the file. The name is ours, and replacing the material is how
 *  an uploaded certificate gets renewed.
 */
function EditCert({ cert, onClose, onSaved }: {
  cert: Cert; onClose: () => void; onSaved: () => void;
}) {
  const [name, setName] = useState(cert.nice_name);
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  const [busy, setBusy] = useState(false);
  const le = cert.provider === "letsencrypt";

  const save = async () => {
    setBusy(true); setErr(null);
    try {
      if (name !== cert.nice_name) await patch(`/certificates/${cert.id}`, { nice_name: name });
      if (certPem.trim() && keyPem.trim()) {
        await put(`/certificates/${cert.id}`, { cert_pem: certPem, key_pem: keyPem });
      }
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <Drawer title={`Edit ${cert.nice_name}`} onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save} disabled={busy}>Save</button>
      </>}>
      

      <div className="dsec">
        <div className="dsh">Name</div>
        <Field label="Name" hint="Ours, not the CA’s. It is what every screen shows.">
          <input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
      </div>

      <div className="dsec">
        <div className="dsh">Material</div>
        {le ? (
          <p className="hint" style={{ marginTop: 0 }}>
            This one is issued by Let&apos;s Encrypt, so its material is replaced by
            renewing rather than pasting. Use <b>Renew now</b> on the row.
          </p>
        ) : (<>
          <p className="hint" style={{ marginTop: 0 }}>
            Paste a replacement to renew an uploaded certificate. The domains must
            still cover every site using it, or this is refused — leave both boxes
            empty to change only the name.
          </p>
          <Field label="Certificate chain (PEM)">
            <textarea rows={5} className="mono" value={certPem} spellCheck={false}
              onChange={(e) => setCertPem(e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----" />
          </Field>
          <Field label="Private key (PEM)">
            <textarea rows={4} className="mono" value={keyPem} spellCheck={false}
              onChange={(e) => setKeyPem(e.target.value)}
              placeholder="-----BEGIN PRIVATE KEY-----" />
          </Field>
        </>)}
      </div>

      <div className="dsec">
        <div className="dsh">Fixed by the signature</div>
        <table className="tt"><tbody>
          <tr><td className="dim">Domains</td><td className="mono">{cert.domain_names.join(", ")}</td></tr>
          <tr><td className="dim">Issuer</td><td>{cert.issuer || "—"}</td></tr>
          <tr><td className="dim">Expires</td><td>{cert.expires_on || "—"}</td></tr>
        </tbody></table>
        <p className="hint" style={{ marginBottom: 0 }}>
          These are inside the CA&apos;s signature. Changing them here would only make
          this panel disagree with the file the proxies serve.
        </p>
      </div>
    </Drawer>);
}

// RequestCert is deliberately blunt about what has to be true before this can
// possibly work. An ACME failure is opaque, and the cause is almost always one
// of these three things.
function RequestCert({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [domains, setDomains] = useState("");
  const [name, setName] = useState("");
  const [staging, setStaging] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  const [busy, setBusy] = useState(false);
  const list = domains.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
  const wildcard = list.some((d) => d.startsWith("*."));

  const go = async () => {
    setBusy(true); setErr(null);
    try {
      await post("/certificates/request", { nice_name: name, domains: list, staging });
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <Drawer title="Request a certificate" onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={go} disabled={busy || !list.length || wildcard}>
          {busy ? "Starting…" : staging ? "Dry run" : "Request"}
        </button>
      </>}>
      
      <fieldset className="fs">
        <legend>Domains</legend>
        <textarea className="inp" rows={3} value={domains} onChange={(e) => setDomains(e.target.value)}
          placeholder="example.net, www.example.net" autoFocus />
        {wildcard && (
          <div className="banner b-err" style={{ marginTop: 10 }}><span className="ic">!</span>
            <div>A wildcard needs a DNS-01 challenge, which is not built yet. HTTP-01 cannot prove
            ownership of <span className="mono">*.example.net</span>.</div></div>
        )}
      </fieldset>
      <fieldset className="fs">
        <legend>Label</legend>
        <input className="inp" value={name} onChange={(e) => setName(e.target.value)}
          placeholder={list[0] || "example.net"} />
        <p className="hint">For your reference only. Left empty, the first domain is used.</p>
      </fieldset>
      <fieldset className="fs">
        <legend>Dry run</legend>
        <Toggle label="Use the staging CA first" on={staging} set={setStaging}
          hint="Rehearses the whole order against Let's Encrypt staging, which has far looser limits, and stores nothing. The production limit is per registered domain per week — burning it is a seven-day outage you cannot talk your way out of." />
      </fieldset>
      <div className="banner b-info"><span className="ic">i</span>
        <div><strong>Three things must already be true</strong>, or validation will fail:
          <ul style={{ margin: "7px 0 0", paddingLeft: 18 }}>
            <li>Each domain resolves to a proxy in this fleet</li>
            <li>Port 80 is reachable from the internet on that proxy</li>
            <li>A proxy host exists for the domain, so the challenge path is served</li>
          </ul>
        </div></div>
    </Drawer>
  );
}

function CertLog({ cert, onClose }: { cert: Cert; onClose: () => void }) {
  const [rows, setRows] = useState<Attempt[] | null>(null);
  useEffect(() => { get<Attempt[]>(`/certificates/${cert.id}/attempts`).then(setRows).catch(() => setRows([])); }, [cert.id]);
  return (
    <Drawer title={`${cert.nice_name} — attempts`} onClose={onClose}>
      {rows === null && <Loading rows={2} />}
      {rows?.length === 0 && (
        <Empty title="No attempts recorded">
          This certificate was uploaded rather than issued, so there is nothing to renew and nothing to log.
        </Empty>)}
      {rows?.map((a) => (
        <div key={a.id} className={`card st ${a.ok ? "ok" : "crit"}`} style={{ marginBottom: 11 }}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <Pill k={a.ok ? "ok" : "crit"}>{a.ok ? "succeeded" : "failed"}</Pill>
            {a.staging && <Pill k="info" nb>dry run</Pill>}
            <span className="mono">{a.started_at}</span>
          </div>
          {a.error && <div style={{ marginTop: 9, color: "var(--crit)", fontSize: 13 }}>{a.error}</div>}
          {a.transcript && <pre className="out" style={{ maxHeight: 260 }}>{a.transcript}</pre>}
        </div>
      ))}
    </Drawer>
  );
}

function UploadCert({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState("");
  const [cert, setCert] = useState("");
  const [chain, setChain] = useState("");
  const [key, setKey] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  const [busy, setBusy] = useState(false);

  const save = async () => {
    setBusy(true); setErr(null);
    try {
      await post("/certificates/upload", { nice_name: name, cert_pem: cert, chain_pem: chain, key_pem: key });
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  const area = (v: string, set: (s: string) => void, ph: string, rows = 6) => (
    <textarea className="inp" rows={rows} value={v} onChange={(e) => set(e.target.value)} placeholder={ph}
      style={{ fontFamily: "var(--mono)", fontSize: 11.5 }} />
  );

  return (
    <Drawer title="Upload certificate" onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save} disabled={busy || !cert || !key}>
          {busy ? "Checking…" : "Upload"}
        </button>
      </>}>
      
      <fieldset className="fs">
        <legend>Name</legend>
        <Field label="Label" hint="Only for your own reference. Left empty, the first domain in the certificate is used.">
          <input className="inp" value={name} onChange={(e) => setName(e.target.value)} placeholder="example.net wildcard" />
        </Field>
      </fieldset>
      <fieldset className="fs">
        <legend>Certificate</legend>
        {area(cert, setCert, "-----BEGIN CERTIFICATE-----")}
      </fieldset>
      <fieldset className="fs">
        <legend>Chain — intermediates</legend>
        {area(chain, setChain, "-----BEGIN CERTIFICATE-----", 4)}
        <p className="hint">Leave empty for a self-signed certificate. Without the chain, some clients will
        reject an otherwise valid certificate, and browsers that accept it do so by chance.</p>
      </fieldset>
      <fieldset className="fs">
        <legend>Private key</legend>
        {area(key, setKey, "-----BEGIN PRIVATE KEY-----")}
        <p className="hint">Checked against the certificate before it is stored, and encrypted at rest. A key
        that does not match is refused here rather than failing on every node at once at reload.</p>
      </fieldset>
    </Drawer>
  );
}

/* ------------------------------------------------------------- access lists */

export function AccessLists({ lists, onChanged }: { lists: AccessList[] | null; onChanged: () => void }) {
  useNewAction("New access list", () => setEdit("new"));
  const [edit, setEdit] = useState<AccessList | "new" | null>(null);
  if (lists === null) return <Loading />;

  const cols: Column<AccessList>[] = [
    { label: "Needs", width: "96px",
      help: "Whether a visitor must satisfy both the address rules and a password, or either one of them.",
      cell: (l) => <span className="sub">{l.satisfy_any ? "either" : "both"}</span> },
    { label: "Address rules", width: "minmax(150px,1.4fr)",
      help: "Checked in order before anything reaches your backend. An allow list ends with an implicit deny.",
      cell: (l) => (
        <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
          {l.rules.slice(0, 3).map((r, i) => (
            <Pill key={i} k={r.directive === "allow" ? "ok" : "crit"} nb>{r.directive} {r.address}</Pill>
          ))}
          {l.rules.length > 3 && <span className="mono dim">+{l.rules.length - 3}</span>}
          {!l.rules.length && <span className="mono dim">—</span>}
        </div>) },
    { label: "Users", width: "72px",
      help: "Accounts that can satisfy the password half of this list.",
      cell: (l) => <span className="mono dim">{l.users.length || "—"}</span> },
    { label: "In use", width: "76px",
      help: "How many sites apply this list. An unused list restricts nothing.",
      cell: (l) => l.host_count
        ? <span className="mono" style={{ fontWeight: 600 }}>{l.host_count}</span>
        : <StatusIcon sign="dash" tone="mute" title="Not applied to any site, so it restricts nothing." /> },
  ];

  return (<>
    <CardList rows={[...lists].sort((a, b) => a.name.localeCompare(b.name))}
      columns={cols} onRow={(l) => setEdit(l)}
      tone={(l) => (l.host_count ? "ok" : null)}
      avatar={(l) => l.name}
      title={(l) => l.name}
      subtitle={(l) => `${l.rules.length} address rule${l.rules.length === 1 ? "" : "s"}${
        l.users.length ? ` · ${l.users.length} user${l.users.length === 1 ? "" : "s"}` : ""}`}
      actions={(l) => (
        <RowOps label={l.name} kind="access list" onEdit={() => setEdit(l)}
        onDelete={async () => { await del(`/access-lists/${l.id}`); onChanged(); }} />)}
      empty={<Empty title="No access lists yet">
        An access list restricts a host by address, by password, or both — applied before anything reaches
        your backend.
      </Empty>} />
    {edit && <AccessEditor list={edit === "new" ? null : edit}
      onClose={() => setEdit(null)} onSaved={() => { setEdit(null); onChanged(); }} />}
  </>);
}

function AccessEditor({ list, onClose, onSaved }: {
  list: AccessList | null; onClose: () => void; onSaved: () => void;
}) {
  const [name, setName] = useState(list?.name ?? "");
  const [any, setAny] = useState(list?.satisfy_any ?? true);
  const [pass, setPass] = useState(list?.pass_auth ?? true);
  const [rules, setRules] = useState(list?.rules ?? [{ directive: "allow", address: "" }]);
  const [users, setUsers] = useState<{ username: string; password?: string }[]>(list?.users ?? []);
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  const [busy, setBusy] = useState(false);

  const [myIP, setMyIP] = useState<string | null>(null);

  const save = async () => {
    setBusy(true); setErr(null);
    const body = {
      name, satisfy_any: any, pass_auth: pass,
      rules: rules.filter((r) => r.address.trim()),
      users: users.filter((u) => u.username.trim()),
    };
    try {
      if (list) await put(`/access-lists/${list.id}`, body);
      else await post("/access-lists", body);
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  // Everything this form holds, so closing it with unsaved
  // work asks instead of discarding it.
  useDirtyForm("access-editor", { name, pass, users, any, rules, myIP }, save);

  return (
    <Drawer title={list ? list.name : "New access list"} onClose={onClose}
      footer={<>
        {list && (
          <button className="btn danger" style={{ marginRight: "auto" }} disabled={list.host_count > 0}
            title={list.host_count ? "In use by a host" : "Delete"}
            onClick={async () => { await del(`/access-lists/${list.id}`); onSaved(); }}>Delete</button>
        )}
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save} disabled={busy || !name.trim()}>
          {busy ? "Saving…" : "Save"}
        </button>
      </>}>
      

      <fieldset className="fs">
        <legend>Name</legend>
        <input className="inp" value={name} onChange={(e) => setName(e.target.value)}
          placeholder="office only" autoFocus />
      </fieldset>

      <fieldset className="fs">
        <legend>Address rules</legend>
        {rules.map((r, i) => (
          <div key={i} style={{ display: "grid", gridTemplateColumns: "96px 1fr auto", gap: 8, marginBottom: 8 }}>
            <select className="inp sm" value={r.directive}
              onChange={(e) => setRules(rules.map((x, j) => j === i ? { ...x, directive: e.target.value } : x))}>
              <option value="allow">allow</option><option value="deny">deny</option>
            </select>
            <input className="inp sm" value={r.address} placeholder="203.0.113.0/24 or all"
              onChange={(e) => setRules(rules.map((x, j) => j === i ? { ...x, address: e.target.value } : x))} />
            <button className="x" type="button" onClick={() => setRules(rules.filter((_, j) => j !== i))}>✕</button>
          </div>
        ))}
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button className="btn sm" type="button"
            onClick={() => setRules([...rules, { directive: "allow", address: "" }])}>Add rule</button>
          <button className="btn sm" type="button" onClick={async () => {
            // The first thing a new rule blocks is often the person writing it.
            try {
              const r = await fetch("/api/v1/auth/me");
              const j = await r.json();
              const ip = j.last_login_ip || null;
              setMyIP(ip);
              if (ip) setRules([{ directive: "allow", address: ip + "/32" }, ...rules]);
            } catch { setMyIP("unknown"); }
          }}>Allow my address</button>
        </div>
        <p className="hint">
          Rules are read in order, and the first match wins. A list that ends without
          <span className="mono"> deny all</span> still allows everything that did not match.
          {myIP === "unknown" && " Your address could not be determined."}
        </p>
      </fieldset>

      <fieldset className="fs">
        <legend>Users — basic authentication</legend>
        {users.map((u, i) => (
          <div key={i} style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto", gap: 8, marginBottom: 8 }}>
            <input className="inp sm" value={u.username} placeholder="username"
              onChange={(e) => setUsers(users.map((x, j) => j === i ? { ...x, username: e.target.value } : x))} />
            <input className="inp sm" type="password" value={u.password ?? ""}
              placeholder={list && u.username ? "unchanged" : "password"}
              onChange={(e) => setUsers(users.map((x, j) => j === i ? { ...x, password: e.target.value } : x))} />
            <button className="x" type="button" onClick={() => setUsers(users.filter((_, j) => j !== i))}>✕</button>
          </div>
        ))}
        <button className="btn sm" type="button" onClick={() => setUsers([...users, { username: "", password: "" }])}>
          Add user
        </button>
        <p className="hint">Passwords are hashed on the server and never sent back — leave the field empty to
        keep the existing one.</p>
      </fieldset>

      <fieldset className="fs">
        <legend>Behaviour</legend>
        <Toggle label="Address or password is enough"
          hint="Off means both are required: the right address AND a valid password."
          on={any} set={setAny} />
        <Toggle label="Pass credentials upstream"
          hint="Off strips the Authorization header before proxying, so your application never sees the password used at the gate."
          on={pass} set={setPass} />
      </fieldset>
    </Drawer>
  );
}

/* ------------------------------------------------------- fleet / revisions */

type MetricPoint = {
  at: string; load1: number; cpu_percent: number;
  mem_used_mb: number; mem_total_mb: number; disk_used_mb: number; disk_free_mb: number;
};
export function Fleet({ nodes, capacity, onChanged }: {
  nodes: Node[] | null; capacity: Capacity[]; onChanged?: () => void;
}) {
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<Node | null>(null);
  useNewAction("Add a frontend", () => setAdding(true));
  // Which proxies are NOT drawn. Everything is drawn until somebody
  // says otherwise, and each chip turns exactly one line off and on
  // again — pressing one thing must not change another.
  const [hidden, setHidden] = useState<Set<number>>(new Set());
  const toggleLine = (id: number) => setHidden((h) => {
    const n = new Set(h);
    if (n.has(id)) { n.delete(id); } else { n.add(id); }
    return n;
  });
  const [history, setHistory] = useState<Record<number, MetricPoint[]>>({});
  useEffect(() => {
    (nodes ?? []).forEach((n) => {
      get<MetricPoint[]>(`/nodes/${n.id}/history?hours=6`)
        .then((pts) => setHistory((h) => ({ ...h, [n.id]: pts })))
        .catch(() => undefined);
    });
  }, [nodes?.length]);
  if (nodes === null) return <Loading />;
  const byID = new Map(capacity.map((c) => [c.node_id, c]));
  const total = capacity.reduce((a, c) => a + c.hosts, 0);
  const charted = (n: Node) => !hidden.has(n.id);
  const cols: Col<Node>[] = [
    { key: "chart", head: "chart", width: "62px",
      cell: (n) => (
        <span title={charted(n) ? `${n.name} is drawn above — click the row to hide it`
                                : `${n.name} is hidden — click the row to draw it`}>
          <StatusIcon sign={charted(n) ? "tick" : "slash"}
            tone={charted(n) ? "ok" : "mute"}
            title={charted(n) ? "Drawn in the chart above" : "Not drawn"} />
        </span>) },
    { key: "name", head: "node", sort: (a, b) => a.name.localeCompare(b.name),
      cell: (n) => (<><div className="pri">{n.name}</div><div className="sec">{n.agent_url}</div></>) },
    { key: "reach", head: "reachable", width: "120px",
      cell: (n) => <Pill k={n.reachable ? "ok" : "crit"}>{n.reachable ? "yes" : "no"}</Pill> },
    { key: "rev", head: "revision", width: "90px", align: "num",
      sort: (a, b) => a.current_rev - b.current_rev,
      cell: (n) => <span className="mono">{n.current_rev || "—"}</span> },
    { key: "ver", head: "nginx", width: "110px", cell: (n) => <span className="mono">{n.nginx_version || "—"}</span> },
    { key: "load", head: "sites", width: "160px",
      sort: (a, b) => (byID.get(a.id)?.hosts ?? 0) - (byID.get(b.id)?.hosts ?? 0),
      cell: (n) => {
        const c = byID.get(n.id);
        if (!c) return <span className="mono">—</span>;
        return (<>
          <span className="mono">{c.hosts}{c.draining ? ` · ${c.draining} draining` : ""}</span>
          <div style={{ height: 4, background: "var(--sink)", borderRadius: 3, marginTop: 4, overflow: "hidden" }}>
            <div style={{ width: `${c.share_percent}%`, height: "100%", background: "var(--accent)" }} />
          </div>
        </>);
      } },
    { key: "drift", head: "drift", width: "140px",
      sort: (a, b) => a.drifted - b.drifted,
      cell: (n) => n.drifted
        ? <Pill k="crit">{n.drifted} changed</Pill>
        : <Pill k="ok" nb>matches</Pill> },
    { key: "res", head: "resources", width: "215px",
      sort: (a, b) => (b.metrics?.cpu_percent ?? -1) - (a.metrics?.cpu_percent ?? -1),
      cell: (n) => {
        const m = n.metrics;
        if (!m) return <span className="mono">not reported</span>;
        const memPct = m.mem_total_mb ? (m.mem_used_mb / m.mem_total_mb) * 100 : 0;
        // Disk is the one that takes a proxy down quietly: bundles and logs
        // accumulate, and nginx cannot write a cache entry to a full disk.
        const lowDisk = m.disk_free_mb > 0 && m.disk_free_mb < 1024;
        // A labelled grid rather than a dot-separated sentence, which wrapped
        // mid-value at this width and read as two broken lines.
        return (
          <div className="res">
            <span className="k">cpu</span><span className="v">{m.cpu_percent.toFixed(0)}%</span>
            <span className="k">mem</span><span className="v">{memPct.toFixed(0)}%</span>
            <span className="k">load</span><span className="v">{m.load1.toFixed(2)}</span>
            <span className="k">up</span><span className="v">{Math.floor(m.uptime_seconds / 3600)}h</span>
            <span className="k">free</span>
            <span className="v">
              {lowDisk ? <Pill k="crit">{m.disk_free_mb} MB</Pill>
                       : `${(m.disk_free_mb / 1024).toFixed(1)} GB`}
            </span>
          </div>
        );
      } },
    { key: "agent", head: "agent", width: "96px",
      cell: (n) => <span className="mono" title={(n.capabilities || []).join(", ")}>{n.agent_version || "—"}</span> },
    { key: "note", head: "last check", cell: (n) => (
      <span className="mono" style={{ color: n.error ? "var(--crit)" : undefined }}>
        {n.error || "—"}
      </span>) },
    { key: "act", head: "", width: "80px",
      // RowOps returns a bare fragment: CardList supplies the .ops
      // wrapper, DataTable does not. Without it the icons have no size
      // rule and render as an unstyled blob, and the hover reveal that
      // every other list has never fires.
      cell: (n) => (
        <span className="ops">
          <RowOps label={n.name} kind="proxy frontend"
            onEdit={() => setEditing(n)}
            onDelete={async () => {
              await del(`/nodes/${n.id}`);
              notify("ok", `${n.name} removed.`);
              onChanged?.();
            }} />
        </span>) },
  ];
  const lopsided = capacity.length > 1 && total > 2 &&
    Math.max(...capacity.map((c) => c.share_percent)) > 70;
  return (<>
    {adding && (
      <NewFrontend onCancel={() => setAdding(false)}
        onAdded={(msg) => { setAdding(false); notify("ok", msg); onChanged?.(); }} />
    )}

    {editing && (
      <EditFrontend node={editing} onCancel={() => setEditing(null)}
        onSaved={() => { setEditing(null); notify("ok", "Saved."); onChanged?.(); }} />
    )}

    {lopsided && (
      <div className="banner b-info"><span className="ic">i</span>
        <div>One proxy is carrying most of the fleet. Spreading sites across proxies is what makes a
        reload, or losing a node, something visitors do not notice.</div></div>
    )}
    {(nodes ?? []).some((n) => (history[n.id] ?? []).length > 1) && (() => {
      // Which lines to draw. Two proxies doing the same work draw the
      // same line twice and you cannot tell them apart; picking one
      // answers the question the chart is there for.
      const plotted = (nodes ?? []).filter((n) => (history[n.id] ?? []).length > 1);
      // -1 is "deliberately none", which is not the same as the
      // untouched state where every proxy is drawn.
      const on = plotted.filter((n) => !hidden.has(n.id));
      return (
        <div className="card" style={{ padding: 14, marginBottom: 14 }}>
          <div className="row" style={{ justifyContent: "space-between",
            alignItems: "center", marginBottom: 9, gap: 10, flexWrap: "wrap" }}>
            <div className="mono" style={{ fontSize: 11, color: "var(--dim)" }}>
              CPU, LAST SIX HOURS
              {on.length !== plotted.length && (
                <span style={{ marginLeft: 9, color: "var(--accent)" }}>
                  showing {on.length} of {plotted.length}
                </span>)}
            </div>
            <div className="row" style={{ gap: 7, flexWrap: "wrap" }}>
              {plotted.map((n, i) => {
                const live = !hidden.has(n.id);
                const col = ["var(--accent)", "var(--warn)", "var(--info)", "var(--ok)"][i % 4];
                return (
                  <button key={n.id} className={`chip${live ? " on" : ""}`}
                    title={live ? `Hide ${n.name}` : `Show ${n.name}`}
                    onClick={() => toggleLine(n.id)}>
                    <i style={{ background: col, opacity: live ? 1 : .3 }} />{n.name}
                  </button>);
              })}
              <button className="btn sm" onClick={() => setHidden(new Set())}
                title="Draw every proxy">All</button>
              {/* Distinct from All: none selected used to mean "show
                  everything", so there was no way to clear the chart.
                  A sentinel marks a deliberately empty choice. */}
              <button className="btn sm" onClick={() => setHidden(new Set(plotted.map((n) => n.id)))}
                title="Draw none of them">None</button>
            </div>
          </div>
          {on.length === 0 ? (
            <p className="hint" style={{ margin: "26px 0" }}>
              No proxy is selected, so nothing is drawn. Pick one above, or press All.
            </p>
          ) : (
          <LineChart unit="%" yMax={100} series={on.map((n) => ({
            label: n.name,
            colour: ["var(--accent)", "var(--warn)", "var(--info)", "var(--ok)"][
              plotted.findIndex((x) => x.id === n.id) % 4],
            points: (history[n.id] ?? []).map((p) => p.cpu_percent),
          }))} />)}
          <p className="hint" style={{ marginBottom: 0 }}>
            One sample a minute. A proxy that is busy is not a problem; a proxy busier than
            it was yesterday for the same traffic is.
          </p>
        </div>);
    })()}
    {/* The rows drive the chart too. Looking at a proxy in the table
        and wanting its line is the same intent as pressing its chip,
        and having to go back up to the chips to say so is a detour. */}
    <DataTable rows={nodes} cols={cols} defaultSort="name"
      onRow={(n) => toggleLine(n.id)}
      empty={<Empty title="No nodes registered">Insert a row into <span className="mono">node</span> with its agent URL.</Empty>} />
    <p className="note">
      <b>Reachable</b>, <b>blocking</b> and <b>matches</b> are three separate facts. A node that answers is
      not a node that blocks, and a node that blocks may still be running configuration nobody here wrote —
      which is what the drift column is for.
    </p>
  </>);
}

export function Revisions() {
  const [log, setLog] = useState<Revision | null>(null);
  // Its own pages, like the audit log: the startup refresh used to
  // fetch 25 of these for every sign-in, and 25 was also the most
  // anyone could ever see.
  const { rows: revs, loading, done, box, onScroll } =
    useScrollPages<Revision>("/revisions");
  const cols: Col<Revision>[] = [
    { key: "id", head: "rev", width: "60px", align: "num", sort: (a, b) => a.id - b.id,
      cell: (r) => <span className="pri">{r.id}</span> },
    { key: "state", head: "state", width: "116px",
      cell: (r) => <Pill k={r.state === "live" ? "ok" : ["failed", "rolled_back"].includes(r.state) ? "crit" : "mute"}>{r.state}</Pill> },
    { key: "node", head: "nodes", width: "110px",
      cell: (r) => <span className="mono">{r.nodes?.length
        ? `${r.nodes.filter((n) => n.ok).length}/${r.nodes.length} ok` : "—"}</span> },
    { key: "enf", head: "blocking", width: "100px",
      cell: (r) => !r.nodes?.length ? <span className="mono">—</span>
        : <Pill k={r.nodes.every((n) => n.ok) ? "ok" : "warn"}>
            {r.nodes.every((n) => n.ok) ? "yes" : "no"}</Pill> },
    { key: "ms", head: "took", width: "84px", align: "num",
      sort: (a, b) => Math.max(0, ...(a.nodes ?? []).map((n) => n.duration_ms))
                    - Math.max(0, ...(b.nodes ?? []).map((n) => n.duration_ms)),
      cell: (r) => <span className="mono">{r.nodes?.length
        ? `${Math.max(...r.nodes.map((n) => n.duration_ms))} ms` : "—"}</span> },
    { key: "msg", head: "message", cell: (r) => <span>{r.message || "—"}</span> },
    { key: "sha", head: "digest", width: "100px", cell: (r) => <span className="mono">{r.sha256.slice(0, 10)}</span> },
    { key: "at", head: "when", width: "160px", sort: (a, b) => a.created_at.localeCompare(b.created_at),
      cell: (r) => <span className="mono">{r.created_at.replace("T", " ").replace("Z", "")}</span> },
  ];
  return (<>
    {/* Rows carry their real revision id now. They used to be rewritten as
        id*1000+i because a LEFT JOIN returned one row per node and the
        table needs unique keys -- the duplicates are gone at the source,
        so the disguise can go too. */}
    <ScrollBox onScroll={onScroll} innerRef={box}>
    <DataTable rows={revs ?? []} cols={cols} onRow={(r) => setLog(r)} defaultSort="id" defaultDesc
      empty={revs === null ? <Loading /> :
        <Empty title="No revisions yet">Nothing has been applied from this database.</Empty>} />
    {loading && <p className="state">Reading more…</p>}
    {done && !!revs?.length && <p className="state">That is every revision.</p>}
    </ScrollBox>
    {log && (
      <Drawer title={`Revision ${log.id}`} onClose={() => setLog(null)}
        footer={<button className="btn" onClick={() => setLog(null)}>Close</button>}>
          <RevisionWho id={log.id} />
        <p className="hint" style={{ marginTop: 0 }}>
          {log.message || "no note"} · {log.created_at.replace("T", " ").replace("Z", "")} ·{" "}
          digest {log.sha256.slice(0, 16)}
          {log.replaces ? ` · replaced revision ${log.replaces}` : ""}
        </p>
        {log.nodes?.length ? log.nodes.map((n, i) => (
          <fieldset className="fs" key={i}>
            <legend>{n.node}</legend>
            <div className="mono" style={{ fontSize: 12 }}>
              {n.stage} · {n.ok ? "ok" : "failed"} ·{" "}
              {n.duration_ms} ms
            </div>
            {n.output && <pre className="out">{n.output}</pre>}
          </fieldset>
        )) : <p className="hint">This revision never reached a node.</p>}
      </Drawer>)}
  </>);
}

export function Profiles({ profiles, onChanged }: { profiles: Profile[]; onChanged: () => void }) {
  useNewAction("New WAF profile", () => setEdit("new"));
  const [edit, setEdit] = useState<Profile | "new" | null>(null);
  const cols: Column<Profile>[] = [
    { label: "Does", width: "118px",
      help: "What a matching request meets, in the same language the host list uses: red is refused, amber is recorded and let through, green passes untouched. A broken outline means the engine is still learning this site while it does it.",
      cell: (p) => {
        // The colour says what happens to the request, not whether we
        // approve of the setting — the same language as the host list,
        // so the two screens cannot be read in opposite directions.
        const m = p.mode;
        const sign = m === "prevent" ? "deny"
          : m === "prevent-learn" ? "denyLearn"
          : m === "detect" ? "warn"
          : m === "detect-learn" ? "warnLearn"
          : "arrow";
        const tone = m.startsWith("prevent") ? "crit"
          : m.startsWith("detect") ? "warn" : "ok";
        const what = m === "prevent" ? "Refuses a matching request."
          : m === "prevent-learn" ? "Refuses a matching request, and is still learning this site."
          : m === "detect" ? "Records a matching request and lets it through."
          : m === "detect-learn" ? "Records a matching request and lets it through, while learning this site."
          : "Inspects nothing — every request passes untouched.";
        return (<>
          <StatusIcon sign={sign as any} tone={tone as any} title={what} />
          <span className="sub">{m.replace("-", " ")}</span>
        </>);
      } },
    { label: "Confidence", width: "92px",
      help: "How sure the engine must be before this profile acts. Lower catches more and misfires more.",
      cell: (p) => <span className="mono dim">{p.min_confidence}</span> },
    { label: "Customer", width: "92px",
      help: "Whether a customer may choose this profile for their own site.",
      cell: (p) => p.customer_selectable
        ? <StatusIcon sign="tick" tone="ok" title="A customer may pick this one." />
        : <StatusIcon sign="dash" tone="mute" title="Operators only." /> },
    { label: "Sites", width: "72px",
      help: "How many sites use this profile. Editing it moves all of them at once.",
      cell: (p) => (
        <span className="num" title={p.site_count
          ? `${p.site_count} site${p.site_count === 1 ? "" : "s"} use this profile`
          : "No site uses this profile"}>
          {p.site_count || "—"}
        </span>) },
  ];
  return (<>
    <CardList rows={[...profiles].sort((a, b) => a.name.localeCompare(b.name))}
      columns={cols} onRow={(p) => setEdit(p)}
      tone={(p) => (p.mode === "prevent" ? "ok" : p.mode === "detect" ? "warn" : "off")}
      avatar={(p) => p.name}
      title={(p) => p.name.charAt(0).toUpperCase() + p.name.slice(1)}
        badge={(p) => (p.is_default
          ? <span className="tagd" title="New sites get this profile unless another is chosen">default</span>
          : null)}
      subtitle={(p) => p.description}
      actions={(p) => (
        <RowOps label={p.name} kind="WAF profile" onEdit={() => setEdit(p)}
        onDelete={async () => { await del(`/waf-profiles/${p.id}`); onChanged(); }} />)}
      empty={<Empty title="No profiles">Seed the database to get the defaults.</Empty>} />
    <p className="note">
      A handful of named profiles beats per-host tuning. At a few hundred hosts, "which hosts block
      high-confidence attacks?" has to be answerable at a glance, and changing a policy has to be one
      edit rather than hundreds — which is also why editing one is shown with the hosts it moves.
    </p>
    {edit && <ProfileEditor p={edit === "new" ? null : edit}
      onClose={() => setEdit(null)} onSaved={() => { setEdit(null); onChanged(); }} />}
  </>);
}

export function AuditLog() {
  // Loaded here, a page at a time, rather than arriving with the
  // panel's startup refresh: every sign-in used to fetch a hundred
  // audit rows whether or not anybody opened this screen, and there
  // was no way to reach the hundred-and-first.
  const { rows, loading, done, box, onScroll } =
    useScrollPages<Audit & { id: number }>("/audit");
  const cols: Col<Audit & { id: number }>[] = [
    { key: "at", head: "when", width: "165px", cell: (e) => <span className="mono">{e.at}</span> },
    { key: "actor", head: "who", width: "190px",
      cell: (e) => <span className="mono" style={{ color: e.actor.startsWith("token:") ? "var(--info)" : undefined }}>{e.actor}</span> },
    { key: "action", head: "did", width: "150px", cell: (e) => <Pill k={e.action.includes("delete") ? "crit" : "mute"} nb>{e.action}</Pill> },
    { key: "obj", head: "to", width: "150px", cell: (e) => <span className="mono">{e.object}</span> },
    { key: "detail", head: "detail", cell: (e) => <span>{e.detail || "—"}</span> },
  ];
  if (rows === null) return <Loading />;
  return (<>
    <ScrollBox onScroll={onScroll} innerRef={box}>
    <DataTable rows={rows} cols={cols}
      empty={<Empty title="Nothing recorded yet">Every change made through the API or the panel appears here.</Empty>} />
    {loading && <p className="state">Reading more…</p>}
    {done && rows.length > 0 && <p className="state">That is the whole log.</p>}
    </ScrollBox>
    <p className="note">This is the one record that survives a rollback. A token is named, not just marked
    as an API client, so "which integration deleted that host?" is answerable.</p>
  </>);
}


const MODES: [string, string][] = [
  ["inactive", "inactive — not inspected at all"],
  ["detect", "detect — logged, never blocked"],
  ["detect-learn", "detect and learn — logged, builds a baseline"],
  ["prevent-learn", "prevent and learn — blocks, still learning"],
  ["prevent", "prevent — blocks"],
];

function ProfileEditor({ p, onClose, onSaved }: {
  p: Profile | null; onClose: () => void; onSaved: () => void;
}) {
  const [name, setName] = useState(p?.name ?? "");
  const [desc, setDesc] = useState(p?.description ?? "");
  const [mode, setMode] = useState(p?.mode ?? "detect");
  const [conf, setConf] = useState(p?.min_confidence ?? "high");
  const [sel, setSel] = useState(p?.customer_selectable ?? false);
  const [def, setDef] = useState(p?.is_default ?? false);
  const [impact, setImpact] = useState<ProfileImpact | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  const [busy, setBusy] = useState(false);


  // Consulted as the mode changes, so the consequence is visible BEFORE
  // saving rather than discovered after.
  useEffect(() => {
    if (!p || mode === p.mode) { setImpact(null); return; }
    get<ProfileImpact>(`/waf-profiles/${p.id}/impact?mode=${mode}`).then(setImpact).catch(() => setImpact(null));
  }, [p, mode]);

  const save = async () => {
    setBusy(true); setErr(null);
    const body = { name, description: desc, mode, min_confidence: conf,
                   customer_selectable: sel, is_default: def, sort_order: 0 };
    try {
      if (p) await put(`/waf-profiles/${p.id}`, body); else await post("/waf-profiles", body);
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  // Everything this form holds, so closing it with unsaved
  // work asks instead of discarding it.
  useDirtyForm("profile-editor", { name, mode, sel, impact, desc, conf, def }, save);

  return (
    <Drawer title={p ? p.name : "New profile"} onClose={onClose}
      footer={<>
        {p && (
          <button className="btn danger" style={{ marginRight: "auto" }}
            disabled={p.site_count > 0 || p.is_default}
            title={p.site_count > 0 ? "Hosts still use it" : p.is_default ? "It is the default" : "Delete"}
            onClick={async () => {
              try { await del(`/waf-profiles/${p.id}`); onSaved(); }
              catch (e: any) { setErr(e.message); }
            }}>Delete</button>
        )}
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save} disabled={busy || !name.trim() || !desc.trim()}>
          {busy ? "Saving…" : "Save"}
        </button>
      </>}>
      

      {impact && impact.hosts > 0 && (
        <div className={"banner " + (impact.weakens_protection ? "b-err" : "b-info")}>
          <span className="ic">{impact.weakens_protection ? "!" : "i"}</span>
          <div>
            <b>{impact.hosts} host{impact.hosts > 1 ? "s" : ""} move from {impact.from_mode} to {impact.to_mode}
            {impact.weakens_protection ? ", which weakens them" : ""}.</b>
            <div className="mono" style={{ marginTop: 6, fontSize: 11.5 }}>
              {impact.domains.slice(0, 8).join(", ")}{impact.domains.length > 8 ? ` +${impact.domains.length - 8} more` : ""}
            </div>
          </div>
        </div>
      )}

      <fieldset className="fs">
        <legend>Name and purpose</legend>
        <Field label="Name"><input className="inp" value={name} onChange={(e) => setName(e.target.value)}
          placeholder="prevent-high" autoFocus /></Field>
        <div style={{ marginTop: 11 }}>
          <Field label="Description"
            hint="Required. Whoever picks this later did not write it, and a profile called “strict” with no explanation tells them nothing.">
            <input className="inp" value={desc} onChange={(e) => setDesc(e.target.value)}
              placeholder="Blocks high-confidence attacks. The right default for most sites." />
          </Field>
        </div>
      </fieldset>

      <fieldset className="fs">
        <legend>What it does</legend>
        <Field label="Mode">
          <select className="inp" value={mode} onChange={(e) => setMode(e.target.value)}>
            {MODES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </Field>
        <div style={{ marginTop: 11 }}>
          <Field label="How sure the WAF must be before it acts"
            hint="Applies to every site on this profile. A single noisy site is better handled by overriding it on that host.">
            <Picker value={conf} onPick={setConf} choices={[
              { value: "medium", name: "Medium", summary: "medium",
                desc: "Acts on weaker signals. Catches more, and misfires more." },
              { value: "high", name: "High", summary: "high",
                desc: "The usual balance, and the right default for most sites." },
              { value: "critical", name: "Critical", summary: "critical",
                desc: "Only the clearest attacks. Fewest false positives, and more gets through." },
            ]} />
          </Field>
        </div>
      </fieldset>

      <fieldset className="fs">
        <legend>Availability</legend>
        <Toggle label="Customers may choose this" on={sel} set={setSel}
          hint="Lets a non-admin move their own host onto it." />
        <Toggle label="Default for new hosts" on={def} set={setDef}
          hint="Exactly one profile is the default. Setting this clears it elsewhere, and a tenant is never left without one — otherwise a new host would be served with no inspection." />
      </fieldset>
    </Drawer>
  );
}


/** Who applied a revision, and what went into it.
 *
 *  The rendered configuration is NOT archived per revision — only its
 *  digest — so this cannot show the bundle. It shows the attribution
 *  and the edits the revision carried, and says the bundle is not
 *  kept rather than leaving a blank that reads as a loading failure.
 */
function RevisionWho({ id }: { id: number }) {
  const [d, setD] = useState<any | null>(null);
  useEffect(() => { setD(null); get<any>(`/revisions/${id}`).then(setD).catch(() => setD({})); }, [id]);
  if (!d) return null;
  const edits: any[] = d.edits || [];
  return (<>
    <div className="card" style={{ padding: "11px 14px", marginBottom: 14 }}>
      <div className="row" style={{ justifyContent: "space-between", gap: 12 }}>
        <span className="sub">applied by</span>
        <b>{d.actor || "not recorded"}</b>
      </div>
      {!d.actor && (
        <p className="hint" style={{ margin: "7px 0 0" }}>
          Applies made before this panel recorded them carry no name. New ones do.
        </p>)}
    </div>

    <div className="dsh">What went into it</div>
    {edits.length === 0 ? (
      <p className="state">
        No edits were recorded in this revision&rsquo;s window. A certificate
        renewing on its own, or a list refreshing, changes what renders without
        anybody editing anything.
      </p>
    ) : (
      <div className="card" style={{ padding: "2px 14px", marginBottom: 14 }}>
        {edits.map((e, i) => (
          <div className="tog" key={i}>
            <div style={{ minWidth: 0 }}>
              <div className="tl">{e.name || e.object}</div>
              <div className="th">{String(e.action).replace(/\./g, " ")} — {e.actor}</div>
            </div>
            <span className="sub">{String(e.at || "").replace("T", " ").slice(0, 16)}</span>
          </div>))}
      </div>)}

    <p className="hint">
      The rendered configuration itself is not kept for past revisions — only
      its digest, which is enough to tell revisions apart and to prove what a
      proxy is running, but not to read back. What each proxy reported when it
      took this revision is below.
    </p>
  </>);
}

/** The states worth acting on, and a way into each.
 *
 *  This replaces a row of seven chips that was always there whatever
 *  the fleet looked like — "disabled 0" beside "all 5" is furniture.
 *  Here a state appears only when something is in it, so a fleet with
 *  nothing wrong shows an empty line, and the chips that do appear
 *  are the shortlist of what to look at.
 */
const TROUBLE: { id: string; label: string; tone: string }[] = [
  { id: "unprotected", label: "unprotected", tone: "crit" },
  { id: "backend-down", label: "backend down", tone: "crit" },
  { id: "attacked", label: "under attack", tone: "warn" },
  { id: "dns-wrong", label: "DNS wrong", tone: "warn" },
  { id: "detecting", label: "detect only", tone: "warn" },
  { id: "mismatch", label: "not as configured", tone: "warn" },
  { id: "disabled", label: "disabled", tone: "mute" },
];

function Trouble({ counts, active, onPick, total, picked, onPickAll }: {
  counts: Record<string, number>; active: string;
  onPick: (id: string) => void; total: number;
  /** How many rows are selected, and how to select or clear them. */
  picked: number; onPickAll: (all: boolean) => void;
}) {
  const live = TROUBLE.filter((t) => (counts[t.id] ?? 0) > 0);
  const all = picked > 0 && picked >= total;
  return (
    <div className="trouble">
      <button className={`tch pick${picked ? " on" : ""}`}
        aria-pressed={picked > 0}
        onClick={() => onPickAll(!all)}>
        {picked ? "clear the selection" : "select all"}
        {picked > 0 && <span className="n">{picked}</span>}
      </button>
      {active !== "all" && (
        <button className="tch on" onClick={() => onPick("all")}>
          showing {counts[active] ?? 0} of {total} — show all
        </button>)}
      {live.map((t) => (
        <button key={t.id} className={`tch t-${t.tone}${active === t.id ? " on" : ""}`}
          onClick={() => onPick(active === t.id ? "all" : t.id)}>
          {t.label}<span className="n">{counts[t.id]}</span>
        </button>))}
    </div>
  );
}
