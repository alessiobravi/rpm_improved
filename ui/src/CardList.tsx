import { Fragment, useMemo, useState, type ReactNode } from "react";
import { Help } from "./Tip";

export type Tone = "ok" | "warn" | "crit" | "off" | null;

export type Column<T> = {
  /** Shown once in the header, and again per cell below a laptop. */
  label: string;
  /** What the column means, behind a question mark in the header. */
  help?: string;
  cell: (row: T) => ReactNode;
  /** A grid track. Defaults to a flexible one. */
  width?: string;
  /** What this column sorts on. A column without one is not sortable
   *  — a stack of icons has no order worth offering. */
  sortBy?: (row: T) => string | number | null;
};

/** One list treatment for every kind of item.
 *
 *  The host list, the certificates, the access lists and the rest were
 *  each a table with their own column widths, so the same screen furniture
 *  looked different on every page. This is the host list's layout as a
 *  component: an initial block, a name, aligned property columns under one
 *  header, a tone stripe on every row, and actions that appear on hover.
 *
 *  Every row gets a stripe, green included. A stripe only on the bad ones
 *  says nothing about the good ones, and an unmarked row reads as
 *  unchecked rather than healthy.
 */
export function CardList<T extends { id: number }>({
  rows, columns, tone, title, badge, compact, subtitle, avatar, actions, right,
  markID,
  onRow, selected, onSelect, empty, sort, expanded, detail,
}: {
  rows: T[];
  columns: Column<T>[];
  tone?: (r: T) => Tone;
  title: (r: T) => string;
  /** A short tag that sits with the name, where it describes the row —
   *  not in the actions column, which is for things you can press. */
  badge?: (r: T) => ReactNode;
  /** Name and nothing else. Used when the list is squeezed beside
   *  an open editor, where the property columns are unreadable
   *  anyway and the list is only there to switch rows. */
  compact?: boolean;
  subtitle?: (r: T) => ReactNode;
  avatar?: (r: T) => string;
  actions?: (r: T) => ReactNode;
  right?: (r: T) => ReactNode;
  /** The row an open panel is about, marked in place. */
  markID?: number | null;
  onRow?: (r: T) => void;
  selected?: Set<number>;
  onSelect?: (s: Set<number>) => void;
  empty: ReactNode;
  sort?: ReactNode;
  /** The row currently opened in place, by id. */
  expanded?: number;
  /** What that row opens into — a chart, usually. */
  detail?: (r: T) => ReactNode;
}) {
  const [, force] = useState(0);

  const cols = compact ? [] : columns;
  // A list with nothing to press reserves no column for it: the
  // statistics tables drew an Actions header over empty cells.
  const hasOps = !compact && (!!actions || !!right);
  const tracks = compact
    ? "34px minmax(0,1fr)"
    : `34px minmax(150px,1.5fr) ${cols.map((c) => c.width ?? "minmax(78px,.85fr)").join(" ")}`
      + (hasOps ? (right ? " 200px" : " 172px") : "");

  // The header is the sort control, so the list owns its own order
  // and no screen needs a sort menu above it.
  const [sk, setSK] = useState<string | null>(null);
  const [sd, setSD] = useState(false);
  const press = (k: string) => {
    if (sk === k) { if (sd) { setSK(null); setSD(false); } else setSD(true); }
    else { setSK(k); setSD(false); }
  };
  const shown = useMemo(() => {
    if (!sk) return rows;
    const of = sk === "__name"
      ? (r: T) => title(r).toLowerCase()
      : (r: T) => cols.find((c) => c.label === sk)?.sortBy?.(r) ?? null;
    const dir = sd ? -1 : 1;
    return [...rows].sort((a, b) => {
      const x = of(a), y = of(b);
      // A row with nothing to compare sinks, whichever way it runs.
      if (x == null && y == null) return 0;
      if (x == null) return 1;
      if (y == null) return -1;
      return (typeof x === "number" && typeof y === "number"
        ? x - y : String(x).localeCompare(String(y))) * dir;
    });
  }, [rows, sk, sd, cols, title]);

  // After every hook: a list that fills or empties must not change
  // how many hooks ran.
  const isEmpty = rows.length === 0;
  if (isEmpty) return <>{empty}</>;

  return (
    <div className={`card hl${compact ? " compact" : ""}`}>
      <div className="hhead" style={{ gridTemplateColumns: tracks }}>
        <span />
        <SortHead label="Name" k="__name" sort={sk} desc={sd} onSort={press} />
        {cols.map((c) => (
          <SortHead key={c.label} label={c.label} k={c.sortBy ? c.label : null}
            sort={sk} desc={sd} onSort={press}
            help={c.help && <Help text={c.help} />} />))}
        {hasOps && (sort ?? (
          <span className={`opshead${right ? " hasw" : ""}`}>
            {!compact && actions && <span className="oh-a">Actions</span>}
            {right && <span className="oh-e">Enabled</span>}
          </span>))}
      </div>

      {shown.map((r) => {
        const t = tone?.(r) ?? null;
        const name = title(r);
        const picked = selected?.has(r.id) ?? false;
        return (
          <Fragment key={r.id}>
          <div tabIndex={onRow ? 0 : -1} role={onRow ? "button" : undefined}
            aria-label={onRow ? `Open ${name}` : undefined}
            className={`hrow${t === "crit" ? " bad" : t === "warn" ? " warnrow"
              : t === "off" ? " offrow" : ""}${picked ? " picked" : ""}${markID === r.id ? " mapped" : ""}`}
            style={{ gridTemplateColumns: tracks }}
            onClick={() => onRow?.(r)}
            onKeyDown={(e) => {
              if (onRow && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onRow(r); }
            }}>
            <span className="avawrap" onClick={(e) => e.stopPropagation()}>
              <span className={`ava av-${t ?? "ok"}`} aria-hidden="true">
                {((avatar?.(r) ?? name).trim()[0] ?? "?").toUpperCase()}
              </span>
              {selected && onSelect && (
                <input className="avacb" type="checkbox" checked={picked}
                  aria-label={`Select ${name}`}
                  onChange={() => {
                    const n = new Set(selected);
                    n.has(r.id) ? n.delete(r.id) : n.add(r.id);
                    onSelect(n); force((v) => v + 1);
                  }} />
              )}
            </span>

            <div className="mid">
              <div className="dom">{name}{badge && badge(r)}</div>
              {subtitle && <div className="be">{subtitle(r)}</div>}
            </div>

            {cols.map((c) => (
              <div className="hcell" data-l={c.label} key={c.label}>{c.cell(r)}</div>
            ))}

            {/* Actions first, the switch last: the switch is the one
                control that changes whether the site serves at all, so
                it sits at the end of the row on its own. */}
            {hasOps && (
              <div className={`right${right ? " hasw" : ""}`}
                onClick={(e) => e.stopPropagation()}>
                {!compact && actions && <span className="ops">{actions(r)}</span>}
                {right && <span className="rswitch">{right(r)}</span>}
              </div>
            )}
          </div>
          {detail && expanded === r.id && (
            <div className="hdetail">{detail(r)}</div>)}
        </Fragment>
      );
      })}
    </div>
  );
}

/** A column header that sorts. Press once for ascending, again for
 *  descending, a third time to go back to the list's own order —
 *  which for most screens is "worst first", worth getting back to. */
function SortHead({ label, k, sort, desc, onSort, help, right }: {
  label: string; k: string | null; sort: string | null; desc: boolean;
  onSort: (k: string) => void; help?: ReactNode; right?: boolean;
}) {
  if (!k) return <span style={right ? { textAlign: "center" } : undefined}>{label}{help}</span>;
  const on = sort === k;
  return (
    <span className={`sorth${on ? " on" : ""}`} style={right ? { textAlign: "center" } : undefined}>
      <button type="button" onClick={() => onSort(k)}
        title={on ? (desc ? "Back to the list's own order" : "Sort the other way") : `Sort by ${label}`}>
        {label}<i aria-hidden="true">{on ? (desc ? "▾" : "▴") : "↕"}</i>
      </button>{help}
    </span>
  );
}
