import { useState } from "react";
import type { MouseEvent, ReactNode } from "react";

/** The row actions, drawn the same way on every list.
 *
 *  The host list used icon buttons and everything else had grown a
 *  text button saying "Edit" or "Manage" — same job, different shape,
 *  different width, in a column that is supposed to look identical
 *  from screen to screen. These are the host list's buttons, as
 *  something the other screens can use rather than copy.
 *
 *  Every one carries a title: an icon that cannot be named is a
 *  guess, and a guess about a delete button is an expensive one.
 */
const P: Record<string, ReactNode> = {
  edit: <path d="M11.2 2.3 13.7 4.8 5.6 12.9 2.4 13.6 3.1 10.4z" />,
  trash: <path d="M2.8 4.3h10.4M6.4 4.3V2.8h3.2v1.5M4.2 4.3l.7 8.9h6.2l.7-8.9" />,
  diagram: <><rect x="1.4" y="5.6" width="4" height="4.8" rx="1" />
    <rect x="10.6" y="2.4" width="4" height="4" rx="1" />
    <rect x="10.6" y="9.6" width="4" height="4" rx="1" />
    <path d="M5.4 8h2.6v-3.6h2.6" /><path d="M8 8v3.6h2.6" /></>,
  log: <><path d="M2.6 4.4h10.8" /><path d="M2.6 8h10.8" /><path d="M2.6 11.6h7" /></>,
  refresh: <><path d="M13.4 8a5.4 5.4 0 1 1-1.6-3.8" /><path d="M13.4 2.6V5h-2.4" /></>,
  test: <><path d="M6.2 1.9h3.6" /><path d="M7.1 1.9v4.3L3.6 12.4a1.4 1.4 0 0 0 1.2 2.1h6.4a1.4 1.4 0 0 0 1.2-2.1L8.9 6.2V1.9" /></>,
  power: <><path d="M8 2.2v5.2" /><path d="M11.9 4.4a5.4 5.4 0 1 1-7.8 0" /></>,
};

export type ActionName = keyof typeof P;

export function Action({ name, title, onClick, danger, disabled }: {
  name: ActionName;
  /** Always said in words, for the tooltip and for a screen reader. */
  title: string;
  onClick: () => void;
  danger?: boolean;
  disabled?: boolean;
}) {
  return (
    <button className={`ib${danger ? " danger" : ""}`} title={title} aria-label={title}
      disabled={disabled}
      onClick={(e: MouseEvent) => { e.stopPropagation(); onClick(); }}>
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6"
        strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{P[name]}</svg>
    </button>
  );
}

/** The row action set, identical on every list that supports it.
 *
 *  Each screen had grown its own subset — most offered only edit, so
 *  deleting a redirection meant opening it and hunting for a button
 *  that was not there. The order matches the host list, which is the
 *  one people learn first: anything specific to the object, then
 *  edit, then delete. Whether a row is on or off stays on the right,
 *  away from the things that act on it.
 */
export function RowOps({ label, kind, onEdit, onDelete, before }: {
  /** What the thing is called, used in the confirmation. */
  label: string;
  /** The kind of thing, for the confirmation's wording. */
  kind: string;
  onEdit: () => void;
  /** Left out when the object cannot be deleted. */
  onDelete?: () => Promise<void> | void;
  /** An action only this object has, drawn first. */
  before?: ReactNode;
}) {
  const [ask, setAsk] = useState(false);
  const [busy, setBusy] = useState(false);
  return (<>
    {before}
    <Action name="edit" title={`Edit ${label}`} onClick={onEdit} />
    {onDelete && (
      <Action name="trash" danger title={`Delete ${label}`} onClick={() => setAsk(true)} />)}
    {ask && (
      <div className="scrim show" onClick={() => setAsk(false)}>
        <div className="askbox" onClick={(e) => e.stopPropagation()}>
          <h3>Delete this {kind}?</h3>
          <p className="state"><b className="mono">{label}</b> goes for good. Nothing
            is applied to the proxies until you apply the configuration.</p>
          <div className="row" style={{ gap: 10, marginTop: 16, justifyContent: "flex-end" }}>
            <button className="btn" disabled={busy} onClick={() => setAsk(false)}>Keep it</button>
            <button className="btn danger" disabled={busy} onClick={async () => {
              setBusy(true);
              try { await onDelete?.(); setAsk(false); } finally { setBusy(false); }
            }}>{busy ? "Deleting…" : "Delete"}</button>
          </div>
        </div>
      </div>)}
  </>);
}
