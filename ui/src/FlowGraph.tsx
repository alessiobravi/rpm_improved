import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { get, put } from "./api";

/** The diagram's nodes and edges in one coordinate space.
 *
 *  Before this, every fan drew its curves in a private <svg> sized to
 *  itself, so a curve could only start at that svg's own left edge —
 *  never at the node it was supposed to come from. The backends
 *  looked attached to the pool only because they happened to sit
 *  beside it; the routes, in a separate block further down, had
 *  nothing joining them at all.
 *
 *  Here every node has an (x, y) in the same space and every edge is
 *  drawn between two of them, so an edge cannot be wrong about where
 *  it starts. Positions can be dragged, and what you arrange is kept
 *  per site.
 */
export type GNode = {
  id: string;
  x: number; y: number; w: number; h: number;
  /** Where an edge meets this node, as a fraction of its height. */
  anchor?: number;
  /** The width of the part you can see, when it is narrower than the
   *  box. Edges attach to this rather than to the box's edges. */
  port?: number;
  body: ReactNode;
};

/** What travels an edge.
 *
 *  raw    — arrived, nothing has looked at it yet
 *  clean  — passed every check this site applies
 *  bad    — malicious, still travelling because nothing has stopped
 *           it yet; it ends at the stage that refuses it
 */
export type Flowing =
  | "raw"      // arrived, nothing has looked at it
  | "clean"    // passed every check this site applies
  | "bad"      // malicious, and nothing has filtered it yet
  | "screened" // past reputation: not a known-bad source
  | "allowed"  // past the access and country rules as well
  | "learning" // a copy going to the model the engine is building
  ;

export type GEdge = {
  from: string; to: string;
  tone?: "warn" | "crit" | "learn";
  /** The pips this edge carries. Defaults to one "clean". */
  flow?: Flowing[];
  /** Nothing has inspected what travels here yet. */
  raw?: boolean;
  /** Drawn on the line, at its midpoint. Used for the control that
   *  adds a stage here, which belongs on the connector rather than
   *  in a chip that breaks it. */
  at?: ReactNode;
  /** Leaves the source downward rather than to the right. */
  drop?: boolean;
  /** Drawn dashed and grey, with no pip: a path nothing travels. */
  dead?: boolean;
};

type Pos = Record<string, [number, number]>;

export function FlowGraph({ nodes, edges, host, pad = 20, onBlank }: {
  nodes: GNode[]; edges: GEdge[]; host: number; pad?: number;
  /** A press on the empty canvas that was not a drag. */
  onBlank?: () => void;
}) {
  // A key to a colour that is not on this diagram is noise.
  const learns = edges.some((e) => e.tone === "learn");
  const [moved, setMoved] = useState<Pos>({});
  // A different site is a different arrangement.
  useEffect(() => {
    let live = true;
    setMoved({});
    get<{ nodes: Pos }>(`/hosts/${host}/flow/layout`)
      .then((d) => { if (live) setMoved(d.nodes || {}); })
      .catch(() => { /* no arrangement stored is the normal case */ });
    return () => { live = false; };
  }, [host]);

  // Saving an arrangement changes nothing about how the site is
  // served, so it needs no apply and says nothing if it fails: the
  // diagram still shows what the viewer just did.
  const save = useCallback((p: Pos) => {
    put(`/hosts/${host}/flow/layout`, { nodes: p }).catch(() => {});
  }, [host]);

  const at = (n: GNode) => {
    const m = moved[n.id];
    return m ? { ...n, x: m[0], y: m[1] } : n;
  };
  const placed = nodes.map(at);
  const by = new Map(placed.map((n) => [n.id, n]));

  const w = Math.max(320, ...placed.map((n) => n.x + n.w)) + pad;
  const h = Math.max(120, ...placed.map((n) => n.y + n.h)) + pad;

  // Dragging. Pointer capture keeps the gesture even when the cursor
  // leaves the node, which it always does.
  const drag = useRef<
    {
      id: string; ox: number; oy: number; sx: number; sy: number;
      moved: boolean; el: HTMLElement; ptr: number;
    } | null>(null);
  const justDragged = useRef(false);
  const [held, setHeld] = useState<string | null>(null);
  const [live, setLive] = useState<Pos>({});
  const surface = useRef<HTMLDivElement | null>(null);
  const els = useRef(new Map<string, HTMLElement>());
  const [mid, setMid] = useState<Record<string, number>>({});

  useLayoutEffect(() => {
    const next: Record<string, number> = {};
    els.current.forEach((el, id) => {
      const disc = el.querySelector(".fdisc") as HTMLElement | null;
      if (disc) next[id] = disc.offsetTop + disc.offsetHeight / 2;
    });
    setMid((prev) => {
      const same = Object.keys(next).length === Object.keys(prev).length
        && Object.keys(next).every((k) => Math.abs((prev[k] ?? -1) - next[k]) < 0.5);
      return same ? prev : next;
    });
  });
  const view = useRef<HTMLDivElement | null>(null);
  const [zoom, setZoom] = useState(1);
  // Panning by dragging the space between the nodes. The surface
  // itself scrolls, so this moves the scroll rather than the
  // content — which keeps it in step with the scrollbars.
  const [panning, setPanning] = useState(false);
  const pan = useRef<{ x: number; y: number; l: number; t: number } | null>(null);
  const moved0 = useRef(false);
  const startPan = (e: React.PointerEvent) => {
    if (e.button !== 0) return;
    // A press that lands on a node belongs to that node.
    if ((e.target as HTMLElement).closest(".fgnode,.fgat")) return;
    const v = view.current;
    if (!v) return;
    pan.current = { x: e.clientX, y: e.clientY, l: v.scrollLeft, t: v.scrollTop };
    moved0.current = false;
    setPanning(true);
    v.setPointerCapture(e.pointerId);
  };
  const doPan = (e: React.PointerEvent) => {
    const d = pan.current, v = view.current;
    if (!d || !v) return;
    if (Math.abs(e.clientX - d.x) + Math.abs(e.clientY - d.y) > 4) moved0.current = true;
    v.scrollLeft = d.l - (e.clientX - d.x);
    v.scrollTop = d.t - (e.clientY - d.y);
  };
  const endPan = () => {
    // A press on the empty canvas that went nowhere is a click, and
    // a click on nothing means nothing is selected.
    if (pan.current && !moved0.current) onBlank?.();
    pan.current = null;
    setPanning(false);
  };

  const SLOP = 4;

  const down = (e: React.PointerEvent, n: GNode) => {
    if (e.button !== 0) return;
    const p = at(n);
    drag.current = {
      id: n.id, ox: e.clientX - p.x * zoom, oy: e.clientY - p.y * zoom,
      sx: e.clientX, sy: e.clientY, moved: false,
      el: e.currentTarget as HTMLElement, ptr: e.pointerId,
    };
  };

  const move = (e: React.PointerEvent) => {
    const d = drag.current;
    if (!d) return;
    if (!d.moved) {
      if (Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) < SLOP) return;
      d.moved = true;
      // Now it is a drag, so keep the pointer even off the node.
      try { d.el.setPointerCapture(d.ptr); } catch { /* already gone */ }
      setHeld(d.id);
    }
    setLive({ [d.id]: [Math.max(0, (e.clientX - d.ox) / zoom),
                       Math.max(0, (e.clientY - d.oy) / zoom)] });
  };

  const up = () => {
    const d = drag.current;
    if (!d) return;
    drag.current = null;
    setHeld(null);
    if (!d.moved) return;          // a click; leave it to the node
    // The click event arrives after this one; swallow just that one.
    justDragged.current = true;
    setTimeout(() => { justDragged.current = false; }, 0);
    setLive((l) => {
      const to = l[d.id];
      if (to) setMoved((m) => { const n = { ...m, [d.id]: to }; save(n); return n; });
      return {};
    });
  };

  // A drag that ends over the node would otherwise fire its click
  // too, selecting a stage every time you reposition it.
  const click = (e: React.MouseEvent) => {
    if (justDragged.current) { e.preventDefault(); e.stopPropagation(); }
  };

  const pos = (id: string) => {
    const n = by.get(id);
    if (!n) return null;
    const l = live[id];
    return l ? { ...n, x: l[0], y: l[1] } : n;
  };

  // Half a disc, or half the node when it is smaller than one —
  // a badge is shorter than a disc and a line must reach it.
  const rad = (n: GNode) => Math.min(21, n.h / 2);

  const ends = (e: GEdge) => {
    const a = pos(e.from), b = pos(e.to);
    if (!a || !b) return null;
    const cy = (k: GNode) => k.y + (mid[k.id] ?? k.h * (k.anchor ?? 0.5));
    const ac = { x: a.x + a.w / 2, y: cy(a) };
    const bc = { x: b.x + b.w / 2, y: cy(b) };
    const ai = (a.w - (a.port ?? a.w)) / 2, bi = (b.w - (b.port ?? b.w)) / 2;
    const dx = bc.x - ac.x, dy = bc.y - ac.y;
    // Only a refusal hangs below its stage; everything else is part
    // of a path that reads left to right, however the nodes have
    // been dragged. The edge says which it is rather than the
    // geometry guessing — two earlier guesses were each right for
    // one case and wrong for the other.
    if (e.drop) {
      return {
        x1: ac.x, y1: ac.y + (dy > 0 ? rad(a) : -rad(a)),
        x2: bc.x, y2: bc.y + (dy > 0 ? -rad(b) : rad(b)), down: true,
      };
    }
    const right = dx >= 0;
    return {
      x1: right ? a.x + a.w - ai : a.x + ai, y1: ac.y,
      x2: right ? b.x + bi : b.x + b.w - bi, y2: bc.y, down: false,
    };
  };

  const path = (e: GEdge) => {
    const p = ends(e);
    if (!p) return null;
    const { x1, y1, x2, y2, down } = p;
    if (down) {
      const k = Math.max(8, Math.min(40, Math.abs(y2 - y1) * 0.55) - Math.abs(x2 - x1) * 0.3);
      return `M${x1} ${y1} C${x1} ${y1 + k} ${x2} ${y2 - k} ${x2} ${y2}`;
    }
    const span = Math.abs(x2 - x1), rise = Math.abs(y2 - y1);
    const k = Math.max(26, Math.min(130, span * 0.5 + rise * 0.18));
    const s = x2 >= x1 ? 1 : -1;
    return `M${x1} ${y1} C${x1 + k * s} ${y1} ${x2 - k * s} ${y2} ${x2} ${y2}`;
  };

  const dirty = Object.keys(moved).length > 0;

  // Fit measures the viewport rather than guessing: a diagram with
  // eight backends and one with none need very different scales, and
  // the window itself changes size.
  const fit = useCallback(() => {
    const v = view.current;
    if (!v) return;
    const z = Math.min(1, (v.clientWidth - 16) / w);
    setZoom(Math.max(0.65, Number(z.toFixed(3))));
  }, [w, h]);
  useEffect(() => { fit(); }, [fit]);

  return (
    <div className="fgwrap">
      <div className="fgbar">
        <button className="iconbtn sm" title="Smaller"
          onClick={() => setZoom((z) => Math.max(0.25, +(z - 0.15).toFixed(2)))}>&minus;</button>
        <span className="fgz">{Math.round(zoom * 100)}%</span>
        <button className="iconbtn sm" title="Bigger"
          onClick={() => setZoom((z) => Math.min(2, +(z + 0.15).toFixed(2)))}>+</button>
        <button className="btn sm" onClick={fit}>Fit to window</button>
        <button className="btn sm" disabled={!dirty}
          onClick={() => { setMoved({}); save({}); }}>Redraw</button>
        <span className="fglegend">
          <i className="raw" /> not inspected
          <span className="fgl" title={
            "Red: nothing has filtered it yet. "
            + "Orange: past reputation, so not from a known-bad address. "
            + "Yellow: past the access list and country rules as well. "
            + "All three are still unproven \u2014 only inspection clears a request."}>
            <i className="bad" /><i className="screened" /><i className="allowed" />
            {" "}potentially malicious
          </span>
          <i className="clean" /> inspected, nothing found
          {learns && <><i className="learning" /> building a model</>}
        </span>
      </div>
      <div className={`fgview${panning ? " panning" : ""}`} ref={view}
        onPointerDown={startPan} onPointerMove={doPan}
        onPointerUp={endPan} onPointerCancel={endPan}>
      <div className="fgsizer" style={{ width: w * zoom, height: h * zoom }}>
      <div className="fgsurface" ref={surface}
        style={{ width: w, height: h, transform: `scale(${zoom})` }}
        onPointerMove={move} onPointerUp={up} onPointerCancel={up}>
          <svg className="fgedges" width={w} height={h} aria-hidden="true">
            {edges.map((e, i) => {
              const d = path(e);
              if (!d) return null;
              const cls = `${e.tone ?? ""}${e.dead ? " dead" : ""}${e.raw ? " uninspected" : ""}`;
              return (
                <g key={i} className={cls}>
                  <path d={d} />
                  {!e.dead && (e.flow ?? ["clean"]).map((f, j) => (
                    <circle key={f} r="3.3" className={`pip ${f}`}>
                      <animateMotion dur="2.8s" repeatCount="indefinite" path={d}
                        begin={`${(i % 4) * 0.35 + j * 0.9}s`} />
                    </circle>))}
                </g>);
            })}
          </svg>
          {edges.map((e, i) => {
            // Halfway along the line it belongs to. Both curve shapes put
            // their control points at equal and opposite offsets, so the
            // midpoint is exactly the average of the endpoints.
            const p2 = ends(e);
            if (!e.at || !p2) return null;
            return (
              <div key={`at${i}`} className="fgat"
                style={{ left: (p2.x1 + p2.x2) / 2, top: (p2.y1 + p2.y2) / 2 }}>
                {e.at}
              </div>);
          })}
        {placed.map((n) => {
          const p = pos(n.id)!;
          return (
            <div key={n.id} className={`fgnode${held === n.id ? " dragging" : ""}`}
              ref={(el) => { if (el) els.current.set(n.id, el); else els.current.delete(n.id); }}
              style={{ left: p.x, top: p.y, width: n.w }}
              onPointerDown={(e) => down(e, n)} onClickCapture={click}>
              {n.body}
            </div>);
        })}
      </div>
      </div>
      </div>
    </div>
  );
}
