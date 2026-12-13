import { useEffect, useRef, useState } from "react";
import { get, post, put } from "./api";
import { Sec, Field, Loading } from "./ui";
import { StatusIcon } from "./StatusIcon";
import { Help } from "./Tip";
import { notify } from "./Toasts";
import { useNewActions } from "./NewAction";
import { useDirtyForm } from "./Dirty";

type Sched = {
  enabled: boolean; every_hours: number; keep: number; directory: string;
  last_run_at?: string; last_ok_at?: string; last_error?: string;
  last_bytes: number; due: boolean;
};
type Reply = { schedule: Sched; has_passphrase: boolean; note: string };
type Archive = { name: string; bytes: number; at: string };

const mb = (n: number) => n >= 1048576
  ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`;

/** Unattended backups.
 *
 *  Backups were create-on-demand from the command line, which in
 *  practice means they happen until the week somebody forgets.
 */
export function Backups() {
  const [d, setD] = useState<Reply | null>(null);
  const [files, setFiles] = useState<Archive[]>([]);
  const [up, setUp] = useState(false);
  const [upMsg, setUpMsg] = useState<string | null>(null);
  const upRef = useRef<HTMLInputElement | null>(null);
  const [busy, setBusy] = useState(false);

  // Running a backup now is an action on this screen, so it sits
  // with the others under the list rather than inside the schedule
  // card, where it read as part of saving the schedule.
  useNewActions("backups", [{
    label: "Back up now", primary: true,
    run: async () => {
      setBusy(true);
      try {
        const r = await post<{ bytes: number }>("/backup/run", {});
        notify("ok", `Written — ${mb(r.bytes)}.`); load();
      } catch (e: any) { notify("err", e.message); load(); } finally { setBusy(false); }
    },
  }]);

  const load = () => {
    get<Reply>("/backup/schedule").then(setD).catch(() => setD(null));
    get<Archive[]>("/backup/archives").then(setFiles).catch(() => setFiles([]));
  };
  useEffect(() => { load(); }, []);

  const saveSchedule = async () => {
    if (!d) return;
    setBusy(true);
    try {
      await put("/backup/schedule", d.schedule);
      notify("ok", "Saved."); load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };
  useDirtyForm("backup-schedule", d?.schedule ?? null, saveSchedule);

  if (!d) return <Loading rows={2} />;
  const s = d.schedule;
  const set = (p: Partial<Sched>) => setD({ ...d, schedule: { ...s, ...p } });

  return (<>
    <Sec t="Scheduled backups"
      n={files.length ? `${files.length} kept` : undefined} />
    <div className="card" style={{ padding: 15, marginBottom: 20 }}>
      {!d.has_passphrase && (
        <div className="banner b-warn"><span className="ic">!</span>
          <div><b>No passphrase is set, so nothing can be written.</b> Set
          <span className="mono"> RPM_BACKUP_PASSPHRASE</span> on the panel
          container. An unencrypted backup of this database is every certificate
          key in one file, so it is never written without one.</div></div>)}

      {s.last_error && (
        <div className="banner b-err"><span className="ic">!</span>
          <div><b>The last run failed.</b> {s.last_error}</div></div>)}

      <div className="tog">
        <div>
          <div className="tl">Back up on a schedule
            <Help text="A dump of the whole control plane, encrypted with the passphrase from the environment, written to the directory below and pruned to the number you keep." /></div>
          <div className="th">{s.enabled
            ? (s.last_ok_at
                ? `Last good backup ${s.last_ok_at}, ${mb(s.last_bytes)}.`
                : "On, but nothing has been written yet.")
            : "Off. Backups happen only when you ask for one."}</div>
        </div>
        <input className="sw" type="checkbox" checked={s.enabled}
          aria-label="Back up on a schedule"
          onChange={(e) => set({ enabled: e.target.checked })} />
      </div>

      <div className="grid2">
        <Field label="Every (hours)">
          <input type="number" min={1} max={720} value={s.every_hours}
            onChange={(e) => set({ every_hours: Number(e.target.value) })} /></Field>
        <Field label="Keep"
          hint="Older archives are removed after a new one is written, never before.">
          <input type="number" min={1} max={365} value={s.keep}
            onChange={(e) => set({ keep: Number(e.target.value) })} /></Field>
      </div>
      <Field label="Directory"
        hint="Must be a mounted volume. A backup written inside the container dies with it, which is the one moment you need it.">
        <input value={s.directory} onChange={(e) => set({ directory: e.target.value })} /></Field>

      <div className="row" style={{ gap: 10, marginTop: 12, flexWrap: "wrap" }}>
        <button className="btn primary" disabled={busy} onClick={saveSchedule}>Save</button>
        <span className="sub" style={{ marginLeft: "auto" }}>{d.note}</span>
      </div>
    </div>

    <Sec t="Restore from an archive you have" />
    <div className="card" style={{ padding: 15, marginBottom: 20 }}>
      <p className="state" style={{ marginTop: 0 }}>
        Uploading puts an archive back among the ones on disk, so the restore
        command can read it. <b>Restoring itself is not done from here.</b> It
        replaces every row in the database including the account you are signed
        in with, so it belongs to someone at a shell who can watch it fail — not
        to a browser session that would lose its own login halfway through.
      </p>
      <div className="row" style={{ gap: 10, alignItems: "center", flexWrap: "wrap" }}>
        <button className="btn" disabled={up} onClick={() => upRef.current?.click()}>
          {up ? "Uploading…" : "Upload an archive"}
        </button>
        {upMsg && <span className="sub">{upMsg}</span>}
      </div>
      <input ref={upRef} type="file" accept=".backup" hidden onChange={async (e) => {
        const f = e.target.files?.[0]; e.target.value = "";
        if (!f) return;
        setUp(true); setUpMsg(null);
        try {
          const r = await fetch(`/api/v1/backup/archives?filename=${encodeURIComponent(f.name)}`, {
            method: "POST", credentials: "same-origin", body: f });
          const j = await r.json().catch(() => ({}));
          if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
          setUpMsg(j.note || "Stored.");
          notify("ok", "Archive stored.");
          get<Archive[]>("/backup/archives").then(setFiles).catch(() => {});
        } catch (err: any) { notify("err", err.message); }
        finally { setUp(false); }
      }} />
    </div>

    {files.length > 0 && (
      <div className="card" style={{ padding: 15, marginBottom: 20 }}>
        <div className="dsh" style={{ marginTop: 0 }}>Archives on disk</div>
        <table className="tt"><tbody>
          {files.map((f) => (
            <tr key={f.name}>
              <td><StatusIcon sign="tick" tone="ok"
                title={`Written ${f.at}. Restore with: rpm-core backup restore ${f.name}`} /></td>
              <td className="mono">{f.name}</td>
              <td className="mono dim">{mb(f.bytes)}</td>
              <td className="sub">{f.at}</td>
              <td><a className="btn sm primary" download
                  href={`/api/v1/backup/archives/${encodeURIComponent(f.name)}`}>
                  <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor"
                    strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M8 2.4v7.2" /><path d="M4.8 6.6 8 9.8l3.2-3.2" />
                    <path d="M2.6 12.4v.6a.6.6 0 0 0 .6.6h9.6a.6.6 0 0 0 .6-.6v-.6" />
                  </svg>Download</a></td>
            </tr>))}
        </tbody></table>
        <p className="hint" style={{ marginBottom: 0 }}>
          Read from the directory itself, not from a list this panel keeps — a row
          claiming an archive somebody deleted is worse than no row. Restoring is a
          command, deliberately: it replaces the whole control plane.
        </p>
      </div>)}
  </>);
}
