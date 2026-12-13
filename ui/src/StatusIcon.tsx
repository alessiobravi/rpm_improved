import { Tip } from "./Tip";

/** A state as a sign, with the words on hover.
 *
 *  A list column that spells out "Answering · 200 in 2 ms" on every row
 *  is a paragraph repeated fifteen times; the row only has to say
 *  whether anything is wrong. The detail moves to the tooltip, which is
 *  where it is wanted — when you have already decided to look.
 *
 *  The signs are chosen for what they mean, not for severity alone: a
 *  stop sign because the WAF stops things, a warning triangle because
 *  detect-only watches them go past, an open padlock because plain HTTP
 *  is not closed.
 */
const P: Record<string, JSX.Element> = {
  // A prohibition sign rather than an octagon: at this size an
  // octagon's flat faces turn to mush, while a circle and a bar stay
  // crisp and read as "refused" immediately.
  // The learning variants of the two actions.
  //
  // Same symbol as the settled mode, drawn with a broken stroke: the
  // engine is doing this AND still forming its model of the site.
  // A separate symbol would imply a separate action, and bars implied
  // no action at all — at 16px a rounded rectangle is a blob.
  denyLearn: <><circle cx="8" cy="8" r="6.3" strokeDasharray="2.6 2.2" />
    <path d="M3.9 12.1 12.1 3.9" /></>,
  warnLearn: <><path d="M8 1.9 15 14H1z" strokeDasharray="3 2.4" />
    <path d="M8 6.3v3.4" /><path d="M8 11.6v.1" /></>,
  // Traffic going straight through, unexamined.
  arrow: <><path d="M2.2 8h10.4" /><path d="M9.2 4.6 12.8 8l-3.6 3.4" /></>,
  deny: <><circle cx="8" cy="8" r="6.3" /><path d="M3.9 12.1 12.1 3.9" /></>,
  warn: <><path d="M8 1.7 15.1 14H.9z" /><path d="M8 6.1v3.5" /><path d="M8 11.5v.1" /></>,
  slash: <><circle cx="8" cy="8" r="6.2" /><path d="M3.6 3.6l8.8 8.8" /></>,
  tick: <path d="M3.4 8.2 6.3 11.1l6.3-6.5" />,
  cross: <><path d="M4 4l8 8" /><path d="M12 4l-8 8" /></>,
  lockClosed: <><rect x="3" y="7.1" width="10" height="6.3" rx="1.5" /><path d="M5.5 7.1V5.3a2.5 2.5 0 0 1 5 0v1.8" /></>,
  lockOpen: <><rect x="3" y="7.1" width="10" height="6.3" rx="1.5" /><path d="M5.5 7.1V5.3a2.5 2.5 0 0 1 4.6-1.4" /></>,
  dash: <path d="M3.6 8h8.8" />,
  flame: <path d="M8 1.6c2.6 2.6 1 4 2.4 5.3 1-.5 1.3-1.6 1.3-1.6 1.6 2.2 1.3 4.6.2 6.2-1.1 1.6-2.5 2.3-3.9 2.3s-2.8-.7-3.9-2.3c-1.3-1.9-1-4.6 1.1-6.6 0 0 .3 1.4 1.2 1.8C7.3 4.9 5.6 3.8 8 1.6z" />,
};

export type Sign = keyof typeof P;

export function StatusIcon({ sign, tone, title, fill }: {
  sign: Sign; tone: "ok" | "warn" | "high" | "crit" | "mute"; title: string; fill?: boolean;
}) {
  // Tip rather than the browser's title: that waits about a second,
  // which on a list of fifteen rows is long enough to give up.
  return (
    <Tip text={title} className={`sicon s-${tone}`}>
      <svg viewBox="0 0 16 16" fill={fill ? "currentColor" : "none"} stroke="currentColor"
        strokeWidth={fill ? 1.2 : 1.9} strokeLinecap="round" strokeLinejoin="round"
        aria-hidden="true">{P[sign]}</svg>
    </Tip>
  );
}
