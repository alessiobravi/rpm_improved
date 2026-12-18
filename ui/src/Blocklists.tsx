import { useEffect, useState } from "react";
import { get, post, del } from "./api";
import { Sec, Drawer, Field, Loading } from "./ui";
import { StatusIcon } from "./StatusIcon";
import { Help } from "./Tip";
import { notify } from "./Toasts";
import { useNewAction } from "./NewAction";
import { useDirtyForm } from "./Dirty";
import { useAsk } from "./Ask";

type Src = {
  id: number; name: string; url: string; enabled: boolean;
  refresh_hours: number; ttl_hours: number;
  last_fetch_at?: string | null; last_count: number; last_error?: string; due: boolean;
};
const BLANK: Src = { id: 0, name: "", url: "", enabled: true,
  refresh_hours: 12, ttl_hours: 36, last_count: 0, due: true };

/** Blocklists the operator chose, beyond the community one.
 *
 *  CrowdSec's own third-party lists are Console subscriptions that
 *  arrive through CAPI, and cscli offers no way to add one locally.
 *  These are the other half: a plain list of addresses at a URL,
 *  fetched on a schedule and pushed in as decisions under its own
 *  name, so the bouncer already running on every proxy is what
 *  enforces it and it shows up beside CAPI in the counts.
 */
export function Blocklists() {
  const ask = useAsk();
  const [rows, setRows] = useState<Src[] | null>(null);
  useNewAction("Add a blocklist", () => setEdit({ ...BLANK }));
  const [edit, setEdit] = useState<Src | null>(null);
  const [busy, setBusy] = useState(false);
  const [q, setQ] = useState("");

  const load = () => get<Src[]>("/blocklists").then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, []);
  const needle = q.trim().toLowerCase();
  const shown = rows === null ? null : !needle ? rows : rows.filter((r) =>
    [r.name, (r as any).url, (r as any).description]
      .filter(Boolean).some((v) => String(v).toLowerCase().includes(needle)));

  const save = async () => {
    if (!edit) return;
    setBusy(true);
    try {
      // Only the fields this endpoint owns. It used to post the whole
      // row, last_count and due and the fetch results included, which
      // the server quietly dropped; sending a count back as though it
      // were a setting is how a save comes to depend on the server
      // ignoring half of it.
      await post("/blocklists", {
        id: edit.id, name: edit.name, url: edit.url, enabled: edit.enabled,
        refresh_hours: edit.refresh_hours, ttl_hours: edit.ttl_hours,
      });
      notify("ok", edit.id ? "Saved." : "Added. It is fetched within the hour.");
      setEdit(null); load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };

  // The open form, declared so closing it with unsaved work asks.
  useDirtyForm(`blocklist:${edit ? edit.id || "new" : "none"}`, edit, save);

  if (rows === null || shown === null) return <Loading rows={2} />;

  return (<>
    <div className="card" style={{ padding: 15, marginBottom: 16 }}>
      <p className="hint" style={{ margin: 0 }}>
        These are address lists <b>this panel</b> fetches and maintains, separate from the
        ones CrowdSec installs — those live under CrowdSec. Two kinds end up here.
        A <b>source</b> is a URL pulled on a schedule, like a public reputation feed.
        What you add here is fetched, de-duplicated and pushed into CrowdSec.
        </p>
      <p className="hint" style={{ marginBottom: 0 }}>
        If you saw <span className="mono">rpm-improved</span> on the CrowdSec screen:
        that is <b>not a list</b>. It is the origin tag CrowdSec records on every ban
        this panel pushes, so a ban made here can be told apart from one a CrowdSec
        scenario made on live traffic. The CrowdSec screen now names the scenarios
        underneath it, which is where the addresses actually came from.
      </p>
    </div>

    <div className="row filterbar" style={{ gap: 10, marginBottom: 12 }}>
      <label className="srch" style={{ flex: 1, maxWidth: 420 }}>
        <svg viewBox="0 0 16 16" width="15" height="15" fill="none"
          stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"
          strokeLinejoin="round" aria-hidden="true">
          <circle cx="7" cy="7" r="4.6" /><path d="M10.4 10.4 14 14" />
        </svg>
        <input value={q} onChange={(e) => setQ(e.target.value)}
          placeholder="Search lists by name, URL or description" />
      </label>
      {q && <button className="btn sm" onClick={() => setQ("")}>Clear</button>}
    </div>

    <Sec t="Your blocklists" n={`${rows.length} source${rows.length === 1 ? "" : "s"}`} />
    <div className="card" style={{ padding: 15, marginBottom: 20 }}>
      <p className="hint" style={{ marginTop: 0 }}>
        A plain list of addresses at a URL, pushed into CrowdSec under its own name.
        <Help text="One address or CIDR per line; blank lines and lines starting with # or ; are ignored, and anything after the address on a line is dropped. The bouncer already on every proxy is what enforces them, so they appear beside CAPI in the counts above and can be muted the same way." />
      </p>

      {rows.length === 0
        ? <p className="hint">None yet. CAPI is the only source feeding this installation.</p>
        : shown.map((b) => (
            <div className="tog" key={b.id}>
              <div style={{ minWidth: 0 }}>
                <div className="tl">
                  {b.name}
                  {b.last_count > 0 && <span className="cnt">{b.last_count.toLocaleString()}</span>}
                </div>
                <div className="th" style={{ wordBreak: "break-all" }}>
                  {b.last_error
                    ? <span style={{ color: "var(--crit)" }}>{b.last_error}</span>
                    : b.last_fetch_at
                      ? `fetched ${new Date(b.last_fetch_at).toLocaleString()} · every ${b.refresh_hours}h · entries last ${b.ttl_hours}h`
                      : "not fetched yet"}
                </div>
              </div>
              <StatusIcon
                sign={b.last_error ? "cross" : !b.enabled ? "slash" : b.last_count ? "tick" : "dash"}
                tone={b.last_error ? "crit" : !b.enabled ? "mute" : b.last_count ? "ok" : "warn"}
                title={b.last_error ? `Last fetch failed: ${b.last_error}`
                  : !b.enabled ? "Switched off — not fetched and not enforced."
                  : b.last_count ? `${b.last_count.toLocaleString()} addresses pushed at the last fetch.`
                  : "No addresses yet."} />
              <button className="btn sm" disabled={busy} onClick={async () => {
                setBusy(true);
                try {
                  const r = await post<{ added: number }>(`/blocklists/${b.id}/refresh`, {});
                  notify("ok", `${r.added.toLocaleString()} addresses from ${b.name}.`);
                  load();
                } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
              }}>Fetch now</button>
              <button className="btn sm" onClick={() => setEdit(b)}>Edit</button>
              <button className="btn sm danger" onClick={async () => {
                if (!await ask({ title: `Remove "${b.name}"?`, danger: true, confirm: "Remove",
                  body: "Its addresses expire on their own; nothing is unbanned now." })) return;
                await del(`/blocklists/${b.id}`); notify("ok", "Removed."); load();
              }}>Remove</button>
            </div>))}

    </div>

    {edit && (
      <Drawer title={edit.id ? `Edit ${edit.name}` : "Add a blocklist"} onClose={() => setEdit(null)}
        footer={<>
          <button className="btn" onClick={() => setEdit(null)}>Cancel</button>
          <button className="btn primary" onClick={save} disabled={busy}>Save</button>
        </>}>
        <Field label="Name" hint="Becomes the origin on every decision it adds, beside CAPI.">
          <input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })}
            placeholder="spamhaus-drop" />
        </Field>
        <Field label="URL" hint="One address or CIDR per line. # and ; start a comment.">
          <input value={edit.url} onChange={(e) => setEdit({ ...edit, url: e.target.value })}
            placeholder="https://example.org/drop.txt" />
        </Field>
        <div className="grid2">
          <Field label="Fetch every (hours)">
            <input type="number" min={1} max={168} value={edit.refresh_hours}
              onChange={(e) => setEdit({ ...edit, refresh_hours: Number(e.target.value) })} />
          </Field>
          <Field label="Entries last (hours)"
            hint="Must outlast the gap between fetches, or they expire before the next run.">
            <input type="number" min={2} max={720} value={edit.ttl_hours}
              onChange={(e) => setEdit({ ...edit, ttl_hours: Number(e.target.value) })} />
          </Field>
        </div>
        <div className="tog">
          <div><div className="tl">Enabled</div>
            <div className="th">{edit.enabled
              ? "Fetched on schedule and enforced at the edge."
              : "Not fetched. Addresses it already added expire on their own."}</div></div>
          <input className="sw" type="checkbox" checked={edit.enabled}
            aria-label="Enabled"
            onChange={(e) => setEdit({ ...edit, enabled: e.target.checked })} />
        </div>
      </Drawer>)}
  </>);
}
