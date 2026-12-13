import { useEffect, useRef, useState } from "react";

export type Tone = "ok" | "err" | "warn" | "info";
export type Toast = {
  id: number; tone: Tone; text: string; href?: string; hold?: boolean;
  /** A standing condition rather than an event: it is raised while
   *  something is true and withdrawn when it stops being true, so it
   *  must not time out. A misconfiguration that scrolls away after
   *  five seconds has been hidden, not reported. */
  keep?: boolean;
  /** Identifies a standing notice so raising it again replaces it
   *  rather than stacking another copy on every poll. */
  key?: string;
};

type Standing = (key: string, tone: Tone, text: string) => void;
let standingSink: Standing | null = null;
export function setStandingSink(fn: Standing | null) { standingSink = fn; }

/** Raise a standing notice, or withdraw it by passing an empty text.
 *
 *  For something that is true until somebody fixes it -- two hosts
 *  claiming one name, say. It sits with the other notices rather than
 *  as a block inside a screen, and it does not time out, because the
 *  condition does not. */
export function standing(key: string, tone: Tone, text: string) {
  standingSink?.(key, tone, text);
}

/** Raised from anywhere, drawn once at the top.
 *
 *  Screens used to report "Saved." as a green block inside themselves,
 *  which pushed the actual work down and stayed until something else
 *  redrew it. This says the same thing above the page and then goes. */
type Sink = (tone: Tone, text: string, href?: string) => void;
let sink: Sink | null = null;
export function setNotifySink(fn: Sink | null) { sink = fn; }
export function notify(tone: Tone, text: string, href?: string) {
  if (sink) sink(tone, text, href);
  else console.info("[rpm]", tone, text);
}

/** Send a screen's error state to the toast rail instead of drawing
 *  it inside the page.
 *
 *  Forms kept their failure in a `err` state and rendered a block
 *  above the fields. That block pushed the form down as it appeared,
 *  sat in a different place on every screen, and stayed until
 *  something else redrew it -- so the same failure looked like three
 *  different mechanisms depending on where you hit it. Notices belong
 *  in one place, and that place is the top.
 *
 *  The state is cleared once reported, so pressing Save twice on the
 *  same failure raises the notice twice, as it should. */
export function useErrorToast(err: string | null | undefined, clear: () => void) {
  useEffect(() => {
    if (!err) return;
    notify("err", err);
    clear();
  });
}

const ICON: Record<Tone, JSX.Element> = {
  ok: <path d="M3.5 8.2 6.3 11l6.2-6.4" />,
  err: <><path d="M8 1.8 15 14H1z" /><path d="M8 6.2v3.4" /><path d="M8 11.5v.1" /></>,
  warn: <><path d="M8 1.8 15 14H1z" /><path d="M8 6.2v3.4" /><path d="M8 11.5v.1" /></>,
  info: <><circle cx="8" cy="8" r="6.4" /><path d="M8 7.4v4" /><path d="M8 4.8v.1" /></>,
};

/** Transient notices, above the page rather than inside it.
 *
 *  An apply finishing, or failing, or happening in another window, is an
 *  event. Reporting it as a card in the content meant every screen grew a
 *  block that pushed the actual work down and stayed until dismissed.
 *  These say the same thing and then go.
 *
 *  An error holds longer than a success, because it is likely to be read
 *  rather than glanced at, and can be pinned by pointing at it. */
export function Toasts({ items, onGone }: { items: Toast[]; onGone: (id: number) => void }) {
  if (!items.length) return null;
  return (
    <div className="toasts" role="status" aria-live="polite">
      {items.map((t) => <One key={t.id} t={t} onGone={onGone} />)}
    </div>
  );
}

function One({ t, onGone }: { t: Toast; onGone: (id: number) => void }) {
  const [leaving, setLeaving] = useState(false);
  const paused = useRef(false);
  const left = useRef(t.hold ? 11000 : t.tone === "err" ? 7000
    : t.tone === "warn" ? 5000 : 3000);

  useEffect(() => {
    if (t.keep) return;
    const tick = setInterval(() => {
      if (paused.current) return;
      left.current -= 250;
      if (left.current <= 0) { clearInterval(tick); setLeaving(true); }
    }, 250);
    return () => clearInterval(tick);
  }, []);

  useEffect(() => {
    if (!leaving) return;
    const t2 = setTimeout(() => onGone(t.id), 320);
    return () => clearTimeout(t2);
  }, [leaving]);

  return (
    <div className={`toast t-${t.tone}${leaving ? " out" : ""}`}
      onMouseEnter={() => { paused.current = true; }}
      onMouseLeave={() => { paused.current = false; }}>
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="2"
        strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{ICON[t.tone]}</svg>
      <span className="tx">
        {t.text}{" "}
        {t.href && <a href={t.href} onClick={(e) => { e.stopPropagation(); setLeaving(true); }}>See the log</a>}
      </span>
      <button className="x" aria-label="Dismiss" onClick={() => setLeaving(true)}>×</button>
    </div>
  );
}
