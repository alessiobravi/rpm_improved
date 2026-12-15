import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type React from "react";
import { useMovable, MoveGrip } from "./MoveWindow";

/** A state, shown as a state.
 *
 *  Everything used to be a small rounded badge -- protection mode, backend
 *  health, DNS, and plain counts like "2 balanced" -- so they all carried
 *  the same visual weight and a red "missing" sat level with a grey "2
 *  balanced". Scanning a list told you nothing until you read every cell.
 *
 *  Now severity has a shape: a tick when healthy, a warning triangle that
 *  goes amber, orange and red as it worsens, a cross when something is
 *  dead. Things that are NOT states -- counts, labels, modes -- lose the
 *  badge entirely and read as text, so what remains marked is what wants
 *  attention. */
const ICONS: Record<string, ReactNode> = {
  ok: <path d="M3.5 8.2 6.3 11l6.2-6.4" />,
  warn: <><path d="M8 1.8 15 14H1z" /><path d="M8 6.2v3.4" /><path d="M8 11.5v.1" /></>,
  high: <><path d="M8 1.8 15 14H1z" /><path d="M8 6.2v3.4" /><path d="M8 11.5v.1" /></>,
  crit: <><path d="M8 1.8 15 14H1z" /><path d="M8 6.2v3.4" /><path d="M8 11.5v.1" /></>,
  dead: <><path d="M4 4l8 8" /><path d="M12 4l-8 8" /></>,
};

export const Pill = ({ k, nb, children }: { k: string; nb?: boolean; children: ReactNode }) => {
  const icon = ICONS[k];
  // No icon for the neutral tones: a count or a label is not a severity,
  // and giving it one is how everything ended up looking equally urgent.
  if (!icon || nb) return <span className={`tag t-${k}`}>{children}</span>;
  return (
    <span className={`stat s-${k}`}>
      <svg viewBox="0 0 16 16" aria-hidden="true" fill="none" stroke="currentColor"
        strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">{icon}</svg>
      {children}
    </span>
  );
};

/** A section heading. Children sit at its right, past the rule, for a
 *  control that belongs to the section rather than to a row inside it. */
export const Sec = ({ t, n, children }: { t: string; n?: string; children?: ReactNode }) => (
  <div className="sec">
    <h2>{t}</h2>
    {n && <span className="secn">{n}</span>}
    <span className="rule" />
    {children}
  </div>
);

export const Kpi = ({ k, v, s, tone }: { k: string; v: ReactNode; s: string; tone?: string }) => (
  <div className={`card st kpi ${tone || ""}`}>
    <div className="k">{k}</div><div className="v">{v}</div><div className="s">{s}</div>
  </div>
);

export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => (
  <div className="card empty"><div className="big">{title}</div>{children}</div>
);

export const Loading = ({ rows = 4 }: { rows?: number }) => (
  <div className="dtwrap" style={{ padding: 13 }}>
    {Array.from({ length: rows }, (_, i) => (
      <div key={i} className="sk" style={{ marginBottom: 9, width: `${92 - i * 11}%` }} />
    ))}
  </div>
);

/* ------------------------------------------------------------------ drawer */

export function Drawer({ title, onClose, footer, children, fit }: {
  title: string; onClose: () => void; footer?: ReactNode; children: ReactNode;
  /** Size to the content instead of filling the window. For a dialog
   *  whose body is a short list; not for the tabbed editors, where it
   *  would resize the window on every tab. */
  fit?: boolean;
}) {
  const grip = useMovable("drawer");
  // Escape closes, and the page behind must not scroll: a drawer that lets the
  // page move underneath feels broken even when it works.
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    addEventListener("keydown", k);
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    // Tells the layout to slide the list left rather than let the
    // drawer cover it. A class on the body, because the drawer is
    // fixed and has no ancestor in common with the content it moves.
    document.body.classList.add("drawered");
    return () => {
      removeEventListener("keydown", k);
      document.body.style.overflow = prev;
      document.body.classList.remove("drawered");
    };
  }, [onClose]);

  return (
    <>
      <div className="dscrim" onClick={onClose} />
      <aside className={`drawer${fit ? " fit" : ""}`} role="dialog" aria-modal="true"
        aria-label={title} style={grip.style}>
        <header className="dhead">
          <h3>{title}</h3>
          <MoveGrip {...grip} />
          <button className="iconbtn" onClick={onClose} aria-label="Close">✕</button>
        </header>
        <div className="dbody">{children}</div>
        {footer && <footer className="dfoot">{footer}</footer>}
      </aside>
    </>
  );
}

export const Field = ({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) => (
  <label className="fieldwrap" style={{ display: "block", minWidth: 0 }}>
    <span className="lab">{label}</span>
    {children}
    {hint && <p className="hint">{hint}</p>}
  </label>
);

export const Toggle = ({ label, hint, on, set, disabled }: {
  label: string; hint?: string; on: boolean; set: (v: boolean) => void; disabled?: boolean;
}) => (
  <div className="tog">
    <div style={{ minWidth: 0 }}>
      <div className="tl">{label}</div>
      {hint && <div className="th">{hint}</div>}
    </div>
    <input className="sw" type="checkbox" checked={on} disabled={disabled}
      onChange={(e) => set(e.target.checked)} />
  </div>
);

export const Seg = <T extends string>({ value, set, options }: {
  value: T; set: (v: T) => void; options: { v: T; l: string }[];
}) => (
  <div className="seg">
    {options.map((o) => (
      <button key={o.v} type="button" className={value === o.v ? "on" : ""} onClick={() => set(o.v)}>
        {o.l}
      </button>
    ))}
  </div>
);

/* ------------------------------------------------------------------- table */

export type Col<T> = {
  key: string;
  head: string;
  width?: string;
  align?: "num" | "act";
  sort?: (a: T, b: T) => number;
  cell: (row: T) => ReactNode;
};

export function DataTable<T extends { id: number }>({
  rows, cols, onRow, selected, onSelect, empty, defaultSort, defaultDesc, rowTone,
}: {
  rows: T[]; cols: Col<T>[]; onRow?: (row: T) => void;
  selected?: Set<number>; onSelect?: (ids: Set<number>) => void;
  empty: ReactNode; defaultSort?: string;
  /** Start on the newest rather than the oldest, for anything
   *  where the latest row is the one being looked for. */
  defaultDesc?: boolean;
  /** Severity for the row's left edge. Only rows that are actually wrong
   *  get one; a table where every row is marked marks nothing. */
  rowTone?: (r: T) => "crit" | "warn" | null;
}) {
  const [sort, setSort] = useState<string | null>(defaultSort ?? null);
  const [desc, setDesc] = useState(defaultDesc ?? false);

  const sorted = useMemo(() => {
    const col = cols.find((c) => c.key === sort);
    if (!col?.sort) return rows;
    const out = [...rows].sort(col.sort);
    return desc ? out.reverse() : out;
  }, [rows, cols, sort, desc]);

  if (!rows.length) return <>{empty}</>;

  const allOn = !!selected && rows.length > 0 && rows.every((r) => selected.has(r.id));
  const toggleAll = () => onSelect?.(allOn ? new Set() : new Set(rows.map((r) => r.id)));
  const toggleOne = (id: number) => {
    if (!selected || !onSelect) return;
    const next = new Set(selected);
    next.has(id) ? next.delete(id) : next.add(id);
    onSelect(next);
  };

  return (
    <div className="dtwrap">
      <table className="dt">
        <thead>
          <tr>
            {selected && (
              <th style={{ width: 34 }}>
                <input className="cb" type="checkbox" checked={allOn} onChange={toggleAll}
                  aria-label="Select all" />
              </th>
            )}
            {cols.map((c) => (
              <th key={c.key} style={{ width: c.width }}
                className={c.sort ? "sortable" : undefined}
                onClick={() => {
                  if (!c.sort) return;
                  if (sort === c.key) setDesc(!desc); else { setSort(c.key); setDesc(defaultDesc ?? false); }
                }}>
                {c.head}
                {c.sort && <span className="ar">{sort === c.key ? (desc ? "▾" : "▴") : "⇅"}</span>}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((r) => (
            <tr key={r.id}
              className={[selected?.has(r.id) ? "sel" : "",
                          rowTone?.(r) ? `edge e-${rowTone(r)}` : ""].filter(Boolean).join(" ") || undefined}
              onClick={() => onRow?.(r)}>
              {selected && (
                <td onClick={(e) => e.stopPropagation()}>
                  <input className="cb" type="checkbox" checked={selected.has(r.id)}
                    onChange={() => toggleOne(r.id)} aria-label="Select row" />
                </td>
              )}
              {cols.map((c) => (
                <td key={c.key} className={c.align}>{c.cell(r)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Protection, as severity rather than as a label.
 *
 *  "prevent" used to be an accent-coloured badge and "detect" an amber
 *  one, which read as two flavours of the same thing. They are not:
 *  prevent blocks an attack, detect watches it go through. A site with
 *  no profile at all is the serious case and now looks like it. */
export const profileTone = (m?: string) =>
  !m ? "crit" : m.startsWith("prevent") ? "ok" : m.startsWith("detect") ? "warn" : "crit";

/** What a protection mode means, in words anyone can act on.
 *
 *  "prevent" and "detect" are open-appsec's vocabulary, not the
 *  operator's. A column that says "detect" does not tell you that
 *  attacks are reaching the site; "watching only" does. The profile's
 *  own name is still shown underneath where it differs. */
export const protectionWords = (m?: string): string =>
  !m || m === "inactive" ? "Not protected"
    : m.startsWith("prevent") ? "Blocking attacks"
    : m.startsWith("detect") ? "Watching only"
    : m;

/** DNS state in the same register. */
export const dnsWords = (s?: string): string => ({
  ok: "Resolves here",
  partial: "Some proxies missing",
  elsewhere: "Points somewhere else",
  missing: "No record",
  unknown: "Not checked",
} as Record<string, string>)[s || ""] || s || "—";

/** Three steps, not two: an expiry three days out is not the same news
 *  as one a fortnight out, and a renewal that has already failed is not
 *  the same as either. */
export const certTone = (days: number | null) =>
  days == null ? "mute" : days < 0 ? "crit" : days <= 3 ? "high" : days <= 14 ? "warn" : "ok";


/** A small multi-series line chart.
 *
 *  Inline SVG rather than a charting library: three dependencies and
 *  200KB to draw a polyline is a poor trade, and a chart that cannot be
 *  read in both themes is worse than no chart. Colours come from the
 *  theme tokens, so it follows light and dark without a second palette.
 */
/** A smooth line with a readout under the pointer.
 *
 *  Straight segments between samples make a six-hour series look like
 *  a seismograph, and a chart you cannot read a value off is a shape,
 *  not a measurement. A monotone cubic keeps the curve from
 *  overshooting into values that were never recorded — a smoothing
 *  that invents a peak is worse than a jagged honest line.
 *
 *  The viewBox is the container's real width in pixels, measured.
 *  preserveAspectRatio="none" would stretch x and y differently, so a
 *  slope on screen would not be the slope in the data; leaving it at
 *  the default letterboxed a 600-wide drawing in the middle of a wide
 *  card. Measuring is the only option that is both honest and full
 *  width.
 */
export function LineChart({ series, height = 140, unit = "", yMax, yFloor, labels }: {
  series: { label: string; colour: string; points: number[] }[];
  height?: number; unit?: string; yMax?: number; labels?: string[];
  /** Start the axis here instead of zero, for a series that lives in a
   *  narrow band near the top. Uptime between 99.4% and 100% drawn from
   *  zero is a flat line: the one thing the chart exists to show is the
   *  part it throws away. A floor is only honest if it is visible, so
   *  the value is printed on the axis whenever this is set. */
  yFloor?: number;
}) {
  const [at, setAt] = useState<number | null>(null);
  const box = useRef<HTMLDivElement | null>(null);
  const [w, setW] = useState(600);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const set = () => setW(Math.max(220, Math.round(el.getBoundingClientRect().width)));
    set();
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const n = Math.max(...series.map((s) => s.points.length), 0);
  if (!n) return <p className="state">Nothing recorded yet.</p>;
  // A line needs two points, but one measurement is still a
  // measurement, and a small installation may have only one for days.
  // It used to say so and draw nothing, which read as though the
  // feature were broken rather than young. So the value is shown as a
  // figure with a dot on the axis: no line implied, nothing invented,
  // and the chart appears the moment a second sample lands.
  const drawable = n > 1 && series.some((s) => s.points.length > 1);
  if (!drawable) {
    return (
      <div className="onesample">
        {series.filter((s) => s.points.length).map((s) => (
          <div key={s.label} className="onesample-row">
            <span className="onesample-dot" style={{ background: s.colour }} />
            <span className="onesample-label">{s.label}</span>
            <span className="onesample-value">
              {s.points[s.points.length - 1].toLocaleString()}{unit}
            </span>
          </div>
        ))}
        <p className="hint" style={{ margin: "8px 0 0" }}>
          One sample so far. The line appears when the next one arrives.
        </p>
      </div>
    );
  }
  const max = yMax ?? Math.max(1, ...series.flatMap((s) => s.points));
  // Only drop the floor when the data actually sits above it; a single
  // bad day belongs on the chart, not under it.
  const lo = yFloor != null && series.every((sr) => sr.points.every((v) => v >= yFloor))
    ? yFloor : 0;
  const W = w, H = height, pad = 6;
  const x = (i: number) => (n === 1 ? W / 2 : (i / (n - 1)) * (W - pad * 2) + pad);
  const y = (v: number) =>
    H - pad - ((Math.min(v, max) - lo) / (max - lo)) * (H - pad * 2);

  // Monotone cubic: the curve may not rise above the points it joins,
  // so a smoothed chart never shows a peak that was not measured.
  const path = (pts: number[]) => {
    if (pts.length < 2) return pts.length ? `M${x(0)},${y(pts[0])}` : "";
    const xs = pts.map((_, i) => x(i)), ys = pts.map(y);
    const dx: number[] = [], dy: number[] = [], m: number[] = [];
    for (let i = 0; i < pts.length - 1; i++) {
      dx.push(xs[i + 1] - xs[i]); dy.push(ys[i + 1] - ys[i]); m.push(dy[i] / dx[i]);
    }
    const t = [m[0]];
    for (let i = 1; i < m.length; i++) {
      t.push(m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2);
    }
    t.push(m[m.length - 1]);
    for (let i = 0; i < m.length; i++) {
      if (m[i] === 0) { t[i] = 0; t[i + 1] = 0; continue; }
      const a = t[i] / m[i], b = t[i + 1] / m[i], h = Math.hypot(a, b);
      if (h > 3) { t[i] = (3 / h) * a * m[i]; t[i + 1] = (3 / h) * b * m[i]; }
    }
    let d = `M${xs[0]},${ys[0]}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const h = dx[i] / 3;
      d += ` C${xs[i] + h},${ys[i] + t[i] * h} ${xs[i + 1] - h},${ys[i + 1] - t[i + 1] * h} ${xs[i + 1]},${ys[i + 1]}`;
    }
    return d;
  };

  const move = (e: React.MouseEvent<HTMLDivElement>) => {
    const r = box.current?.getBoundingClientRect();
    if (!r) return;
    const f = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    const i = Math.round(f * (n - 1));
    // Only where at least one series actually has a sample. Pointing
    // at a gap used to answer with whatever the formatter made of
    // undefined.
    setAt(series.some((s) => typeof s.points[i] === "number") ? i : null);
  };

  const fmt = (v: number) => (v >= 100 ? Math.round(v) : Math.round(v * 10) / 10);

  return (
    <>
      <div className="lc" ref={box} style={{ height }}
        onMouseMove={move} onMouseLeave={() => setAt(null)}>
        <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", height, display: "block" }}
          role="img" aria-label="trend">
          {[0.25, 0.5, 0.75].map((f) => (
            <line key={f} x1={0} x2={W} y1={H * f} y2={H * f}
              stroke="var(--rule)" strokeWidth="1" vectorEffect="non-scaling-stroke" />
          ))}
          {series.map((s) => (
            <path key={s.label} d={path(s.points)} fill="none" stroke={s.colour}
              strokeWidth="2.2" strokeLinejoin="round" strokeLinecap="round"
              vectorEffect="non-scaling-stroke" />
          ))}
          {at !== null && (<>
            <line x1={x(at)} x2={x(at)} y1={0} y2={H} stroke="var(--dim)"
              strokeWidth="1" strokeDasharray="3 3" vectorEffect="non-scaling-stroke" />
            {series.map((s) => s.points[at] === undefined ? null : (
              <circle key={s.label} cx={x(at)} cy={y(s.points[at])} r="3.4"
                fill="var(--card)" stroke={s.colour} strokeWidth="2.2"
                vectorEffect="non-scaling-stroke" />
            ))}
          </>)}
        </svg>
        {lo > 0 && <span className="lcfloor">{fmt(lo)}{unit}</span>}
        {at !== null && (
          <div className="lctip" style={{
            left: `${(x(at) / W) * 100}%`,
            transform: at > n * 0.6 ? "translateX(-100%) translateX(-10px)" : "translateX(10px)",
          }}>
            {labels?.[at] && <div className="lctl">{labels[at]}</div>}
            {series.map((s) => s.points[at] === undefined ? null : (
              <div key={s.label} className="lctr">
                <i style={{ background: s.colour }} />
                <span>{s.label}</span>
                <b>{fmt(s.points[at])}{unit}</b>
              </div>))}
          </div>)}
      </div>
      <div className="row" style={{ gap: 14, marginTop: 6, flexWrap: "wrap" }}>
        {series.map((s) => (
          <span key={s.label} className="mono" style={{ fontSize: 11 }}>
            <span style={{ display: "inline-block", width: 9, height: 2,
              background: s.colour, marginRight: 5, verticalAlign: "middle" }} />
            {s.label}
            {s.points.length ? ` · now ${fmt(s.points[s.points.length - 1])}${unit}` : ""}
          </span>
        ))}
        <span className="mono" style={{ fontSize: 11, opacity: .6 }}>peak {fmt(max)}{unit}</span>
      </div>
    </>
  );
}


/** A box that scrolls, sized to whatever height is actually left.
 *
 *  A fraction of the viewport is a guess: the chrome above this
 *  differs per screen and changes as filters wrap, so 66vh either
 *  leaves a gap below or pushes the page into a second scrollbar.
 *  Measuring the box's own top and taking the rest is exact.
 */
/** A settings section that starts closed.
 *
 *  The page had nine headings open at once, which is not a page of
 *  settings so much as a wall of them: the thing somebody came to
 *  change is below four things they did not. Closed by default, with
 *  the heading still readable, so the page is a list of topics and
 *  opening one is a decision.
 */
export function Section({ t, n, children, open }: {
  t: string; n?: string; children: ReactNode; open?: boolean;
}) {
  return (
    <details className="fold setfold" open={open}>
      <summary>
        <span className="setfold-t">{t}</span>
        {n && <span className="setfold-n">{n}</span>}
      </summary>
      <div className="setfold-b">{children}</div>
    </details>
  );
}

export function ScrollBox({ children, min = 240, gap = 20, onScroll, innerRef }: {
  children: ReactNode; min?: number; gap?: number;
  /** For a list that loads more as it is scrolled. */
  onScroll?: () => void;
  innerRef?: { current: HTMLDivElement | null };
}) {
  const box = useRef<HTMLDivElement | null>(null);
  const [h, setH] = useState<number | null>(null);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const fit = () => {
      const top = el.getBoundingClientRect().top;
      // Whatever is pinned along the bottom — the status bar, and a
      // trial countdown when one is running — is space this box does
      // not have.
      const bar = document.querySelector(".statusbar") as HTMLElement | null;
      const below = bar ? bar.getBoundingClientRect().height : 0;
      setH(Math.max(min, Math.round(window.innerHeight - top - below - gap)));
    };
    fit();
    const ro = new ResizeObserver(fit);
    ro.observe(document.body);
    window.addEventListener("resize", fit);
    // The filters above can wrap to a second line after data lands,
    // which moves this box without resizing the body.
    const t = setInterval(fit, 1000);
    return () => { ro.disconnect(); window.removeEventListener("resize", fit); clearInterval(t); };
  }, [min, gap]);
  return (
    <div
      ref={(el) => { box.current = el; if (innerRef) innerRef.current = el; }}
      className="scrollbox" onScroll={onScroll}
      style={h ? { maxHeight: h, height: h } : undefined}>
      {children}
    </div>
  );
}
