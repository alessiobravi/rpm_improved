import { useCallback, useEffect, useRef, useState } from "react";
import { get, put } from "./api";

/** Lets a floating window be dragged, and remembers where.
 *
 *  The request diagram and the host editor are both overlays. On a
 *  short screen the second one opens on top of the first, and the
 *  thing you opened it to compare against is behind it. Dragging
 *  only helps if the next one opens where you left it — so the
 *  offset is a preference on the person, not on the host and not on
 *  the browser.
 */
type Pt = { x: number; y: number };
type Prefs = Record<string, [number, number]>;

let cache: Prefs | null = null;
let pending: Promise<Prefs> | null = null;

function read(): Promise<Prefs> {
  if (cache) return Promise.resolve(cache);
  if (!pending) {
    pending = get<{ window_prefs?: Prefs }>("/auth/profile")
      .then((p) => (cache = p.window_prefs || {}))
      .catch(() => (cache = {}));
  }
  return pending;
}

export function useMovable(key: string) {
  const [at, setAt] = useState<Pt | null>(null);
  const drag = useRef<{ dx: number; dy: number } | null>(null);

  useEffect(() => {
    let live = true;
    read().then((p) => {
      const v = p[key];
      if (live && v) setAt({ x: v[0], y: v[1] });
    });
    return () => { live = false; };
  }, [key]);

  const save = useCallback((p: Pt | null) => {
    const next: Prefs = { ...(cache || {}) };
    if (p) next[key] = [Math.round(p.x), Math.round(p.y)];
    else delete next[key];
    cache = next;
    // Where a window sits changes nothing about the fleet, so a
    // failure here is not worth a message.
    put("/auth/profile", { window_prefs: next }).catch(() => {});
  }, [key]);

  const onGrab = (e: React.PointerEvent) => {
    if (e.button !== 0) return;
    e.preventDefault();
    drag.current = { dx: e.clientX - (at?.x ?? 0), dy: e.clientY - (at?.y ?? 0) };
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
  };
  const onMove = (e: React.PointerEvent) => {
    const d = drag.current;
    if (!d) return;
    setAt({ x: e.clientX - d.dx, y: e.clientY - d.dy });
  };
  const onDrop = () => {
    if (!drag.current) return;
    drag.current = null;
    setAt((p) => { save(p); return p; });
  };
  const reset = () => { setAt(null); save(null); };

  // Applied as a translation so the window keeps whatever centring
  // or docking its own rules give it.
  const style = at ? { transform: `translate(${at.x}px, ${at.y}px)` } : undefined;
  return { style, onGrab, onMove, onDrop, reset, moved: at !== null };
}

/** The grab handle, beside the close button. */
export function MoveGrip({ onGrab, onMove, onDrop, moved, reset }: {
  onGrab: (e: React.PointerEvent) => void;
  onMove: (e: React.PointerEvent) => void;
  onDrop: () => void;
  moved: boolean;
  reset: () => void;
}) {
  return (
    <button className={`iconbtn grip${moved ? " moved" : ""}`}
      onPointerDown={onGrab} onPointerMove={onMove}
      onPointerUp={onDrop} onPointerCancel={onDrop}
      onDoubleClick={reset}
      title={moved ? "Drag to move — double-click to put it back" : "Drag to move"}
      aria-label="Move this window">
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7"
        strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M8 1.6v12.8M1.6 8h12.8" />
        <path d="M8 1.6 6.3 3.4M8 1.6l1.7 1.8M8 14.4l-1.7-1.8M8 14.4l1.7-1.8" />
        <path d="M1.6 8l1.8-1.7M1.6 8l1.8 1.7M14.4 8l-1.8-1.7M14.4 8l-1.8 1.7" />
      </svg>
    </button>
  );
}
