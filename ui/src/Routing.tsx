import { useEffect, useState } from "react";
import { Action, RowOps } from "./Actions";
import { useNewAction } from "./NewAction";
import { Pill, Drawer, Field, Toggle, Empty, Loading } from "./ui";
import { CardList, type Column } from "./CardList";
import { StatusIcon } from "./StatusIcon";
import { get, post, put, del, type Redirect, type Stream, type Cert } from "./api";
import { useDirtyForm } from "./Dirty";
import { useErrorToast } from "./Toasts";

/* Redirections and streams. The API for both has existed since the CRUD
   work; this is the surface, so they stop being rows nobody can reach. */

export function Redirects({ onChanged }: { onChanged: () => void }) {
  useNewAction("New redirection", () => setEdit("new"));
  const [rows, setRows] = useState<Redirect[] | null>(null);
  const [certs, setCerts] = useState<Cert[]>([]);
  const [edit, setEdit] = useState<Redirect | "new" | null>(null);

  const load = () => {
    get<Redirect[]>("/redirects").then(setRows).catch(() => setRows([]));
    get<Cert[]>("/certificates").then(setCerts).catch(() => setCerts([]));
  };
  useEffect(load, []);
  if (rows === null) return <Loading />;

  const perm = (r: Redirect) => r.forward_http_code === 301 || r.forward_http_code === 308;
  const cols: Column<Redirect>[] = [
    { label: "Sends to", width: "minmax(150px,1.3fr)",
      help: "Where visitors end up. The path is either carried across or dropped.",
      cell: (r) => (<>
        <div className="mono">{r.forward_scheme === "auto" ? "//" : r.forward_scheme + "://"}{r.forward_domain_name}</div>
        <div className="sub">{r.preserve_path ? "keeps the path" : "drops the path"}</div>
      </>) },
    { label: "Code", width: "92px",
      help: "301 and 308 are remembered by browsers, often for a long time and sometimes permanently. 302 and 307 are not.",
      cell: (r) => <Pill k={perm(r) ? "acc" : "warn"} nb>{r.forward_http_code}</Pill> },
    { label: "Sticky", width: "76px",
      help: "Whether a browser will remember this redirection and stop asking. A permanent code is hard to take back.",
      cell: (r) => perm(r)
        ? <StatusIcon sign="lockClosed" tone="warn"
            title="Browsers remember this one. Changing where the name goes may not reach visitors who have already followed it." />
        : <StatusIcon sign="lockOpen" tone="ok"
            title="Not remembered. Safe to change while you are still deciding." /> },
    { label: "Live", width: "70px",
      help: "Whether the proxies answer for this name at all.",
      cell: (r) => r.enabled
        ? <StatusIcon sign="tick" tone="ok" title="Answering for this name." />
        : <StatusIcon sign="slash" tone="mute" title="Switched off — the name is not answered here." /> },
  ];

  return (<>
    <CardList rows={[...rows].sort((a, b) => a.domains[0].localeCompare(b.domains[0]))}
      columns={cols} onRow={(r) => setEdit(r)}
      tone={(r) => (r.enabled ? "ok" : "off")}
      avatar={(r) => r.domains[0]}
      title={(r) => r.domains[0]}
      subtitle={(r) => (r.domains.length > 1
        ? `and ${r.domains.length - 1} more name${r.domains.length === 2 ? "" : "s"}`
        : "one name")}
      right={(r) => (
        <input className="sw" type="checkbox" checked={r.enabled}
          aria-label={r.enabled ? "Stop answering for this name" : "Answer for this name"}
          onChange={async (e) => {
            await put(`/redirects/${r.id}`, { ...r, enabled: e.target.checked });
            load(); onChanged();
          }} />)}
      actions={(r) => (
        <RowOps label={r.domains[0] || String(r.id)} kind="redirection" onEdit={() => setEdit(r)}
        onDelete={async () => { await del(`/redirects/${r.id}`); load(); onChanged(); }} />)}
      empty={<Empty title="No redirections">
        A redirection answers for a name and sends visitors elsewhere, without a backend of its own.
      </Empty>} />
    <p className="note">
      <b>301 and 308 are remembered by browsers</b>, often for a long time and sometimes permanently.
      Use 302 while you are still deciding where a name should go.
    </p>
    {edit && <RedirectEditor r={edit === "new" ? null : edit} certs={certs}
      onClose={() => setEdit(null)} onSaved={() => { setEdit(null); load(); onChanged(); }} />}
  </>);
}

function RedirectEditor({ r, certs, onClose, onSaved }: {
  r: Redirect | null; certs: Cert[]; onClose: () => void; onSaved: () => void;
}) {
  const [domains, setDomains] = useState((r?.domains ?? []).join(", "));
  const [target, setTarget] = useState(r?.forward_domain_name ?? "");
  const [code, setCode] = useState(r?.forward_http_code ?? 302);
  const [scheme, setScheme] = useState(r?.forward_scheme ?? "auto");
  const [keep, setKeep] = useState(r?.preserve_path ?? true);
  const [cert, setCert] = useState<number | null>(r?.certificate_id ?? null);
  const [ssl, setSSL] = useState(r?.ssl_forced ?? false);
  const [enabled, setEnabled] = useState(r?.enabled ?? true);
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));

  const [busy, setBusy] = useState(false);

  const save = async () => {
    setBusy(true); setErr(null);
    const body = {
      domains: domains.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean),
      forward_http_code: code, forward_scheme: scheme, forward_domain_name: target,
      preserve_path: keep, certificate_id: cert, ssl_forced: ssl, enabled,
    };
    try {
      if (r) await put(`/redirects/${r.id}`, body); else await post("/redirects", body);
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  // Everything this form holds, so closing it with unsaved
  // work asks instead of discarding it.
  useDirtyForm("redirect-editor", { domains, code, scheme, target, keep, cert, ssl, enabled }, save);

  return (
    <Drawer title={r ? r.domains[0] : "New redirection"} onClose={onClose}
      footer={<>
        {r && <button className="btn danger" style={{ marginRight: "auto" }}
          onClick={async () => { await del(`/redirects/${r.id}`); onSaved(); }}>Delete</button>}
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save} disabled={busy || !domains.trim() || !target.trim()}>
          {busy ? "Saving…" : "Save"}
        </button>
      </>}>
      
      <fieldset className="fs">
        <legend>From</legend>
        <input className="inp" value={domains} onChange={(e) => setDomains(e.target.value)}
          placeholder="old.example.net, www.old.example.net" autoFocus />
      </fieldset>
      <fieldset className="fs">
        <legend>To</legend>
        <div className="fr">
          <Field label="Scheme" hint={scheme === "auto" ? "Keeps whatever the visitor used." : undefined}>
            <select className="inp" value={scheme} onChange={(e) => setScheme(e.target.value)}>
              <option value="auto">auto</option><option value="http">http</option><option value="https">https</option>
            </select>
          </Field>
          <Field label="Destination"><input className="inp" value={target}
            onChange={(e) => setTarget(e.target.value)} placeholder="new.example.net" /></Field>
        </div>
        <div style={{ marginTop: 11 }}>
          <Toggle label="Keep the path" on={keep} set={setKeep}
            hint="On: /about goes to the destination's /about. Off: everything lands on its root." />
        </div>
      </fieldset>
      <fieldset className="fs">
        <legend>Kind</legend>
        <Field label="Status code"
          hint={code === 301 || code === 308
            ? "Permanent. Browsers cache this, sometimes indefinitely — hard to take back if the destination turns out to be wrong."
            : "Temporary. Not cached, so it can be changed freely."}>
          <select className="inp" value={code} onChange={(e) => setCode(Number(e.target.value))}>
            <option value={302}>302 — temporary</option>
            <option value={307}>307 — temporary, keeps the method</option>
            <option value={301}>301 — permanent</option>
            <option value={308}>308 — permanent, keeps the method</option>
          </select>
        </Field>
      </fieldset>
      <fieldset className="fs">
        <legend>TLS</legend>
        <Field label="Certificate">
          <select className="inp" value={cert ?? 0} onChange={(e) => setCert(Number(e.target.value) || null)}>
            <option value={0}>— none —</option>
            {certs.map((c) => <option key={c.id} value={c.id}>{c.nice_name}</option>)}
          </select>
        </Field>
        <div style={{ marginTop: 11 }}>
          <Toggle label="Force SSL" on={ssl} set={setSSL} disabled={!cert} />
          <Toggle label="Enabled" on={enabled} set={setEnabled} />
        </div>
      </fieldset>
    </Drawer>
  );
}

export function Streams({ onChanged }: { onChanged: () => void }) {
  useNewAction("New stream", () => setEdit("new"));
  const [rows, setRows] = useState<Stream[] | null>(null);
  const [edit, setEdit] = useState<Stream | "new" | null>(null);
  const load = () => { get<Stream[]>("/streams").then(setRows).catch(() => setRows([])); };
  useEffect(load, []);
  if (rows === null) return <Loading />;

  const cols: Column<Stream>[] = [
    { label: "Forwards to", width: "minmax(140px,1.2fr)",
      help: "The address and port the whole connection is handed to, byte for byte.",
      cell: (st) => <span className="mono">{st.forwarding_host}:{st.forwarding_port}</span> },
    { label: "Protocol", width: "110px",
      help: "TCP, UDP or both. A stream carries the port itself, so HTTP features do not apply.",
      cell: (st) => (
        <div style={{ display: "flex", gap: 5 }}>
          {st.tcp_forwarding && <Pill k="info" nb>TCP</Pill>}
          {st.udp_forwarding && <Pill k="info" nb>UDP</Pill>}
        </div>) },
    { label: "Live", width: "70px",
      help: "Whether the proxies are listening on this port.",
      cell: (st) => st.enabled
        ? <StatusIcon sign="tick" tone="ok" title="Listening on this port." />
        : <StatusIcon sign="slash" tone="mute" title="Switched off — nothing is listening." /> },
  ];

  return (<>
    <CardList rows={[...rows].sort((a, b) => a.incoming_port - b.incoming_port)}
      columns={cols} onRow={(st) => setEdit(st)}
      tone={(st) => (st.enabled ? "ok" : "off")}
      avatar={(st) => String(st.incoming_port)}
      title={(st) => `:${st.incoming_port}`}
      subtitle={(st) => `${st.tcp_forwarding ? "TCP" : ""}${
        st.tcp_forwarding && st.udp_forwarding ? " and " : ""}${
        st.udp_forwarding ? "UDP" : ""} to ${st.forwarding_host}`}
      right={(st) => (
        <input className="sw" type="checkbox" checked={st.enabled}
          aria-label={st.enabled ? "Stop listening on this port" : "Listen on this port"}
          onChange={async (e) => {
            await put(`/streams/${st.id}`, { ...st, enabled: e.target.checked });
            load(); onChanged();
          }} />)}
      actions={(st) => (
        <RowOps label={`:${st.incoming_port}`} kind="stream" onEdit={() => setEdit(st)}
        onDelete={async () => { await del(`/streams/${st.id}`); load(); onChanged(); }} />)}
      empty={<Empty title="No streams">
        A stream forwards a whole TCP or UDP port — a database, a mail server, a game server. It is not
        HTTP, so the WAF, caching and access lists do not apply to it.
      </Empty>} />
    <p className="note">
      <b>Streams are not inspected.</b> Nothing here parses the traffic, so a WAF profile, an access list
      and a country rule all have no effect on a stream. Protect it at the far end.
    </p>
    {edit && <StreamEditor s={edit === "new" ? null : edit}
      onClose={() => setEdit(null)} onSaved={() => { setEdit(null); load(); onChanged(); }} />}
  </>);
}

function StreamEditor({ s, onClose, onSaved }: {
  s: Stream | null; onClose: () => void; onSaved: () => void;
}) {
  const [inPort, setInPort] = useState(s?.incoming_port ?? 0);
  const [host, setHost] = useState(s?.forwarding_host ?? "");
  const [outPort, setOutPort] = useState(s?.forwarding_port ?? 0);
  const [tcp, setTCP] = useState(s?.tcp_forwarding ?? true);
  const [udp, setUDP] = useState(s?.udp_forwarding ?? false);
  const [enabled, setEnabled] = useState(s?.enabled ?? true);
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));

  const [busy, setBusy] = useState(false);

  const save = async () => {
    setBusy(true); setErr(null);
    const body = {
      incoming_port: inPort, forwarding_host: host, forwarding_port: outPort,
      tcp_forwarding: tcp, udp_forwarding: udp, certificate_id: null, enabled,
    };
    try {
      if (s) await put(`/streams/${s.id}`, body); else await post("/streams", body);
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  // Everything this form holds, so closing it with unsaved
  // work asks instead of discarding it.
  useDirtyForm("stream-editor", { inPort, outPort, udp, host, tcp, enabled }, save);

  return (
    <Drawer title={s ? `Port ${s.incoming_port}` : "New stream"} onClose={onClose}
      footer={<>
        {s && <button className="btn danger" style={{ marginRight: "auto" }}
          onClick={async () => { await del(`/streams/${s.id}`); onSaved(); }}>Delete</button>}
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save}
          disabled={busy || !host.trim() || !inPort || !outPort || (!tcp && !udp)}>
          {busy ? "Saving…" : "Save"}
        </button>
      </>}>
      
      <fieldset className="fs">
        <legend>Listen</legend>
        <Field label="Incoming port"
          hint="The proxy must be able to publish this port; a port already in use elsewhere will fail at reload.">
          <input className="inp" type="number" min={1} max={65535} value={inPort || ""}
            onChange={(e) => setInPort(Number(e.target.value))} autoFocus />
        </Field>
      </fieldset>
      <fieldset className="fs">
        <legend>Forward to</legend>
        <div className="fr">
          <Field label="Host"><input className="inp" value={host}
            onChange={(e) => setHost(e.target.value)} placeholder="10.0.0.20" /></Field>
          <Field label="Port"><input className="inp" type="number" min={1} max={65535}
            value={outPort || ""} onChange={(e) => setOutPort(Number(e.target.value))} /></Field>
        </div>
      </fieldset>
      <fieldset className="fs">
        <legend>Protocol</legend>
        <Toggle label="TCP" on={tcp} set={setTCP} />
        <Toggle label="UDP" on={udp} set={setUDP} />
        {!tcp && !udp && (
          <div className="banner b-err" style={{ marginTop: 10 }}><span className="ic">!</span>
            <div>A stream has to forward at least one of them.</div></div>
        )}
        <Toggle label="Enabled" on={enabled} set={setEnabled} />
      </fieldset>
      <div className="banner b-info"><span className="ic">i</span>
        <div>Nothing inspects this traffic. The WAF, access lists and country rules are all HTTP
        features and do not apply here.</div></div>
    </Drawer>
  );
}
