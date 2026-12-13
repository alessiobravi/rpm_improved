import { useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

/** A tooltip that appears when you ask for it.
 *
 *  The browser's own `title` waits about a second before it shows and
 *  then renders in the operating system's style, which is both slow and
 *  foreign to the page. This shows after 120ms — long enough not to
 *  flicker while the pointer crosses a row, short enough to feel like
 *  an answer rather than a delay.
 *
 *  Positioned with fixed coordinates taken from the trigger, so it
 *  escapes the scrolling containers and clipped cells it lives in.
 */
export function Tip({ text, children, className }: {
  text: string; children: ReactNode; className?: string;
}) {
  const [at, setAt] = useState<{ x: number; y: number } | null>(null);
  const timer = useRef<number | undefined>(undefined);
  const ref = useRef<HTMLSpanElement | null>(null);

  const show = () => {
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => {
      const r = ref.current?.getBoundingClientRect();
      if (r) setAt({ x: r.left + r.width / 2, y: r.top });
    }, 120);
  };
  const hide = () => { clearTimeout(timer.current); setAt(null); };

  const has = text.trim().length > 0;

  return (
    <>
      <span ref={ref} className={className}
        onMouseEnter={has ? show : undefined} onMouseLeave={has ? hide : undefined}
        onFocus={has ? show : undefined} onBlur={has ? hide : undefined}
        tabIndex={has ? 0 : undefined}
        aria-label={has ? text : undefined} role={has ? "img" : undefined}>
        {children}
      </span>
      {has && at && createPortal(
        <span className="tipbub" style={{ left: at.x, top: at.y }} role="tooltip">{text}</span>,
        document.body)}
    </>
  );
}

/** A question mark that exists only to carry an explanation. */
export function Help({ text }: { text: string }) {
  return (
    <Tip text={text} className="helpdot">
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7"
        strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="8" cy="8" r="6.2" />
        <path d="M6.3 6.2a1.8 1.8 0 1 1 2.4 1.7c-.5.2-.7.6-.7 1.1v.3" />
        <path d="M8 11.8v.1" />
      </svg>
    </Tip>
  );
}
