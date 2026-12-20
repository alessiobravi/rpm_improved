import { useEffect, useState } from "react";
import { IP } from "./AddressCard";
import { flag, countryName } from "./countries";
import { Action, RowOps } from "./Actions";
import { useNewAction } from "./NewAction";
import { Pill, Drawer, Field, Toggle, Empty, Loading } from "./ui";
import { CardList, type Column } from "./CardList";
import { StatusIcon } from "./StatusIcon";
import { get, post, put, del, type Exception, type Host, type WAFEvent } from "./api";
import { useDirtyForm } from "./Dirty";
import { useErrorToast } from "./Toasts";

export function Exceptions({ hosts, onChanged }: { hosts: Host[] | null; onChanged: () => void }) {
  useNewAction("New exception", () => setEdit("new"));
  const [rows, setRows] = useState<Exception[] | null>(null);
  const [edit, setEdit] = useState<Exception | "new" | null>(null);

  const load = () => get<Exception[]>("/exceptions").then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, []);

  if (rows === null) return <Loading />;

  const cols: Column<Exception>[] = [
    { label: "Applies to", width: "minmax(130px,1fr)",
      help: "The site this exemption narrows. One that applies to every host is a hole in the whole fleet.",
      cell: (x) => x.host_domain
        ? <span className="mono">{x.host_domain}</span>
        : <Pill k="warn" nb>every host</Pill> },
    { label: "When", width: "minmax(140px,1.2fr)",
      help: "The conditions a request must meet for this exemption to apply. The narrower this is, the smaller the hole.",
      cell: (x) => (
        <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
          {x.url && <Pill k="mute" nb>url {x.url}</Pill>}
          {x.param_name && <Pill k="mute" nb>param {x.param_name}</Pill>}
          {x.param_value && <Pill k="mute" nb>value {x.param_value}</Pill>}
          {x.source_ip && <Pill k="mute" nb>from {x.source_ip}</Pill>}
          {x.protection && <Pill k="mute" nb>{x.protection}</Pill>}
        </div>) },
    { label: "Then", width: "84px",
      help: "What happens to a request that matches. Accept stops it being blocked, but it is still inspected and still reported; drop refuses it outright.",
      cell: (x) => x.action === "accept"
        ? <StatusIcon sign="warn" tone="warn"
            title="Accepted without inspection — this is the hole." />
        : <StatusIcon sign="deny" tone="ok" title="Refused outright." /> },
    { label: "Review", width: "90px",
      help: "When this exemption is due to be revisited. One that nobody revisits becomes permanent.",
      cell: (x) => x.stale
        ? <StatusIcon sign="flame" tone="crit"
            title={`Past review${x.review_after ? ` since ${x.review_after}` : ""}. An exemption nobody revisits becomes a permanent hole.`} />
        : x.review_after
          ? <span className="mono dim" style={{ fontSize: 12 }}>{x.review_after}</span>
          : <StatusIcon sign="dash" tone="mute"
              title="No review date, so this will never be revisited. It is permanent until somebody removes it." /> },
    { label: "Live", width: "70px",
      help: "Whether the exemption is in force.",
      cell: (x) => x.enabled
        ? <StatusIcon sign="tick" tone="ok" title="In force." />
        : <StatusIcon sign="slash" tone="mute" title="Switched off — the protection applies in full." /> },
  ];

  const stale = rows.filter((x) => x.stale).length;

  return (<>
    {stale > 0 && (
      <div className="banner b-err"><span className="ic">!</span>
        <div><b>{stale} exception{stale > 1 ? "s are" : " is"} past review.</b> An exemption nobody
        revisits becomes a permanent hole. Check whether the software still needs it.</div></div>
    )}
    <CardList rows={[...rows].sort((a, b) => b.created_at.localeCompare(a.created_at))}
      columns={cols} onRow={(x) => setEdit(x)}
      tone={(x) => (!x.enabled ? "off" : x.stale ? "crit" : x.action === "accept" ? "warn" : "ok")}
      avatar={(x) => x.name}
      title={(x) => x.name}
      subtitle={(x) => x.comment || `added ${x.created_at} by ${x.created_by}`}
      right={(x) => (
        <input className="sw" type="checkbox" checked={x.enabled}
          aria-label={x.enabled ? "Switch this exemption off" : "Switch this exemption on"}
          onChange={async (e) => {
            await put(`/exceptions/${x.id}`, { ...x, enabled: e.target.checked });
            load(); onChanged();
          }} />)}
      actions={(x) => (
        <RowOps label={x.name} kind="exception" onEdit={() => setEdit(x)}
          onDelete={async () => { await del(`/exceptions/${x.id}`); load(); onChanged(); }} />)}
      empty={<Empty title="No exceptions">
        Exceptions narrow where a protection applies. The usual way to get one is from an attack that
        turned out to be legitimate traffic — open it under <b>Attacks</b> and create the exception there,
        so the conditions are filled in from the event rather than typed from memory.
      </Empty>} />
    <p className="note">
      Presets cover common software and are switched on per host, under the host's Security tab. These
      are the ones written by hand.
    </p>
    {edit && <ExceptionEditor x={edit === "new" ? null : edit} hosts={hosts ?? []}
      onClose={() => setEdit(null)}
      onSaved={() => { setEdit(null); load(); onChanged(); }} />}
  </>);
}

export function ExceptionEditor({ x, hosts, prefill, onClose, onSaved }: {
  x: Exception | null; hosts: Host[]; prefill?: Partial<Exception>;
  onClose: () => void; onSaved: () => void;
}) {
  const base: Partial<Exception> = x ?? prefill ?? {};
  const [name, setName] = useState(base.name ?? "");
  const [hostID, setHostID] = useState<string>(base.proxy_host_id ? String(base.proxy_host_id) : "");
  const [action, setAction] = useState(base.action ?? "accept");
  const [url, setURL] = useState(base.url ?? "");
  const [param, setParam] = useState(base.param_name ?? "");
  const [value, setValue] = useState(base.param_value ?? "");
  const [src, setSrc] = useState(base.source_ip ?? "");
  const [prot, setProt] = useState(base.protection ?? "");
  const [comment, setComment] = useState(base.comment ?? "");
  const [review, setReview] = useState(base.review_after ?? "");
  const [enabled, setEnabled] = useState(base.enabled ?? true);
  const [err, setErr] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  const [busy, setBusy] = useState(false);


  const save = async () => {
    setBusy(true); setErr(null);
    const body = {
      name, proxy_host_id: hostID ? Number(hostID) : null, action,
      url, param_name: param, param_value: value, source_ip: src, protection: prot,
      comment, from_event: base.from_event ?? "", enabled,
      review_after: review || null,
    };
    try {
      if (x) await put(`/exceptions/${x.id}`, body); else await post("/exceptions", body);
      onSaved();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  // Everything this form holds, so closing it with unsaved
  // work asks instead of discarding it.
  useDirtyForm("exception-editor", { name, action, param, src, comment, enabled, hostID, url, value, prot, review }, save);

  const conditions = [url, param, value, src, prot].filter(Boolean).length;

  return (
    <Drawer title={x ? x.name : "New exception"} onClose={onClose}
      footer={<>
        {x && (
          <button className="btn danger" style={{ marginRight: "auto" }}
            onClick={async () => { await del(`/exceptions/${x.id}`); onSaved(); }}>Delete</button>
        )}
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" onClick={save} disabled={busy || !name.trim() || conditions === 0}>
          {busy ? "Saving…" : "Save"}
        </button>
      </>}>
      

      <fieldset className="fs">
        <legend>What it is</legend>
        <Field label="Name" hint="So it can be found and removed later. Say what it is for, not what it does.">
          <input className="inp" value={name} onChange={(e) => setName(e.target.value)}
            placeholder="search box false positive" autoFocus />
        </Field>
        <div style={{ marginTop: 11 }}>
          <Field label="Applies to"
            hint={hostID ? undefined : "Every host in this tenant. Occasionally right — a monitoring checker that trips a rule everywhere — but it is the blunt instrument."}>
            <select className="inp" value={hostID} onChange={(e) => setHostID(e.target.value)}>
              <option value="">every host</option>
              {hosts.map((h) => <option key={h.id} value={h.id}>{h.domains[0]}</option>)}
            </select>
          </Field>
        </div>
      </fieldset>

      <fieldset className="fs">
        <legend>When all of these match</legend>
        <div className="fr">
          <Field label="URL path"><input className="inp" value={url} onChange={(e) => setURL(e.target.value)} placeholder="/wp-admin/post.php" /></Field>
          <Field label="Parameter name"><input className="inp" value={param} onChange={(e) => setParam(e.target.value)} placeholder="q" /></Field>
        </div>
        <div className="fr">
          <Field label="Parameter value"><input className="inp" value={value} onChange={(e) => setValue(e.target.value)} /></Field>
          <Field label="Source address"><input className="inp" value={src} onChange={(e) => setSrc(e.target.value)} placeholder="203.0.113.4" /></Field>
        </div>
        <Field label="Protection" hint="Narrows the exemption to one kind of check rather than all of them.">
          <select className="inp" value={prot} onChange={(e) => setProt(e.target.value)}>
            <option value="">every protection</option>
            <option value="sql_injection">SQL injection</option>
            <option value="cross_site_scripting">Cross-site scripting</option>
            <option value="command_injection">Command injection</option>
            <option value="path_traversal">Path traversal</option>
          </select>
        </Field>
        {conditions === 0 && (
          <div className="banner b-err" style={{ marginTop: 11 }}><span className="ic">!</span>
            <div>With no conditions this would match every request and switch protection off for the
            host while the panel still showed it protected. Narrow it by at least one.</div></div>
        )}
      </fieldset>

      <fieldset className="fs">
        <legend>Then</legend>
        <Field label="Action"
          hint={action === "accept"
            ? "Stop this check blocking the request. It is still inspected and still reported \u2014 the engine offers no way to silence a finding, only to stop it acting \u2014 so expect the event to keep appearing. The other checks still apply."
            : "Block it outright, even if no protection would have."}>
          <select className="inp" value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="accept">accept — allow it through</option>
            <option value="drop">drop — block it</option>
          </select>
        </Field>
      </fieldset>

      <fieldset className="fs">
        <legend>Keeping it honest</legend>
        <Field label="Why" hint="The next person — probably you in six months — needs to know whether this is still needed.">
          <input className="inp" value={comment} onChange={(e) => setComment(e.target.value)}
            placeholder="the site search legitimately contains SQL-like text" />
        </Field>
        <div style={{ marginTop: 11 }}>
          <Field label="Review after"
            hint="Nothing is enforced on this date. It exists so a temporary exemption does not quietly become permanent.">
            <input className="inp" type="date" value={review ?? ""} onChange={(e) => setReview(e.target.value)} />
          </Field>
        </div>
        <div style={{ marginTop: 11 }}>
          <Toggle label="Enabled" on={enabled} set={setEnabled}
            hint="Switch off to test whether it is still needed, without losing the definition." />
        </div>
      </fieldset>
    </Drawer>
  );
}

/* Shown from the attack feed. Everything the panel knows about one event,
   and the action an operator takes next if it turns out to be legitimate. */
export function EventDetail({ event, hosts, onClose, onChanged }: {
  event: WAFEvent; hosts: Host[]; onClose: () => void; onChanged: () => void;
}) {
  const [making, setMaking] = useState(false);
  const row = (k: string, v: React.ReactNode) => (
    <div style={{ display: "grid", gridTemplateColumns: "140px 1fr", gap: 10, padding: "7px 0",
                  borderBottom: "1px solid var(--rule)" }}>
      <span className="mono" style={{ color: "var(--dim)" }}>{k}</span>
      <span style={{ minWidth: 0, wordBreak: "break-word" }}>{v}</span>
    </div>
  );

  if (making) {
    return <ExceptionEditor x={null} hosts={hosts}
      prefill={{
        name: `${event.attack_type || "false positive"} on ${event.matched || event.uri}`.slice(0, 60),
        proxy_host_id: event.proxy_host_id,
        param_name: event.matched_location === "url parameter" ? event.matched : "",
        url: event.matched_location === "url parameter" ? "" : event.uri.split("?")[0],
        comment: `from incident ${event.event_id || event.at}`,
        from_event: event.event_id, action: "accept", enabled: true,
      }}
      onClose={() => setMaking(false)}
      onSaved={() => { setMaking(false); onClose(); onChanged(); }} />;
  }

  return (
    <Drawer title={event.attack_type || "Attack"} onClose={onClose}
      footer={<>
        <button className="btn" onClick={onClose}>Close</button>
        <button className="btn primary" onClick={() => setMaking(true)}>
          This was legitimate — add an exception
        </button>
      </>}>
      <div className="row" style={{ marginBottom: 14 }}>
        <Pill k={event.action === "Prevent" ? "acc" : "warn"}>
          {event.action === "Prevent" ? "blocked" : "logged only"}
        </Pill>
        {event.internal && <Pill k="mute" nb>our own probe</Pill>}
        {event.threat_level > 0 && <Pill k="mute" nb>threat level {event.threat_level}</Pill>}
      </div>

      {row("when", <span className="mono">{event.at}</span>)}
      {row("incident", <span className="mono">{event.event_id || "—"}</span>)}
      {row("host", event.host || "—")}
      {row("from", <IP value={event.source_ip} />)}
      {event.country && row("country", (
        <span><span className="flagico">{flag(event.country)}</span>
          {countryName(event.country)}{" "}
          <span className="mono sec">{event.country}</span></span>
      ))}
      {row("request", <span className="mono">{event.method} {event.uri}</span>)}
      {row("matched", `${event.matched_location} ${event.matched}`.trim() || "—")}
      {row("payload", event.matched_sample
        ? <code style={{ display: "block", padding: 8, background: "var(--raise)",
                         borderRadius: 6, fontSize: 11.5 }}>{event.matched_sample}</code>
        : "—")}
      {row("confidence", event.confidence || "—")}
      {row("rule applied", <span className="mono">{event.rule_name || "the default policy"}</span>)}
      {row("practice", <span className="mono">{event.practice_name || "—"}</span>)}
      {row("seen by", <span className="mono">{event.node || "—"}</span>)}

      <p className="note">
        <b>rule applied</b> is the per-event proof that this host's own mode was in force rather than the
        fleet default. If it reads "the default policy" for a host you configured separately, the policy
        on that node is not what the panel intends.
      </p>
    </Drawer>
  );
}
