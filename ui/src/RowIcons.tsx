import type { ReactNode } from "react";

/** Icon buttons for a row's actions.
 *
 *  Row actions were words in boxes -- "Lock out", "Stand down",
 *  "Remove" -- three to a row, each a different width, which made every
 *  row a different shape and the dangerous one no louder than the rest.
 *
 *  An icon with its name on hover reads faster and lines up, so a column
 *  of rows scans as a column. The name is on the button's title AND its
 *  aria-label: the tooltip is for people who are unsure, the label is
 *  for anybody who cannot see it at all.
 */
const S = {
  viewBox: "0 0 16 16", fill: "none", stroke: "currentColor",
  strokeWidth: 1.7, strokeLinecap: "round" as const, strokeLinejoin: "round" as const,
  "aria-hidden": true, width: 15, height: 15,
};

export const Icons = {
  lock: (<svg {...S}><rect x="3.2" y="7" width="9.6" height="6.4" rx="1.4" />
    <path d="M5.4 7V5.1a2.6 2.6 0 0 1 5.2 0V7" /></svg>),
  unlock: (<svg {...S}><rect x="3.2" y="7" width="9.6" height="6.4" rx="1.4" />
    <path d="M5.4 7V5.1a2.6 2.6 0 0 1 4.9-1.2" /></svg>),
  shield: (<svg {...S}><path d="M8 2.2 13 4v4c0 3-2.1 5.1-5 5.8C5.1 13.1 3 11 3 8V4z" />
    <path d="m6.1 7.9 1.4 1.4 2.5-2.7" /></svg>),
  shieldOff: (<svg {...S}><path d="M8 2.2 13 4v4c0 3-2.1 5.1-5 5.8C5.1 13.1 3 11 3 8V4z" />
    <path d="M6.2 8h3.6" /></svg>),
  trash: (<svg {...S}><path d="M3.4 4.6h9.2" /><path d="M6.4 4.6V3.4h3.2v1.2" />
    <path d="M4.6 4.6 5.2 13h5.6l.6-8.4" /><path d="M6.9 7v3.6M9.1 7v3.6" /></svg>),
  tenants: (<svg {...S}><rect x="2.3" y="5.4" width="4.8" height="8" rx="1" />
    <rect x="8.9" y="2.6" width="4.8" height="10.8" rx="1" />
    <path d="M4 8h1.4M4 10.4h1.4M10.6 5.3H12M10.6 7.7H12M10.6 10.1H12" /></svg>),
  pencil: (<svg {...S}><path d="M11.2 2.3 13.7 4.8 5.6 12.9 2.4 13.6 3.1 10.4z" />
    <path d="m9.9 3.6 2.5 2.5" /></svg>),
  key: (<svg {...S}><circle cx="5.6" cy="10.4" r="2.6" />
    <path d="m7.5 8.5 5-5M11 5l1.4 1.4M9.6 6.4 11 7.8" /></svg>),
};

export type IconName = keyof typeof Icons;

/** One row action. `danger` is for the irreversible one, and only ever
 *  one per row -- a row where everything is red says nothing. */
export function RowBtn({
  icon, label, onClick, danger, disabled, on,
}: {
  icon: IconName; label: string; onClick: () => void;
  danger?: boolean; disabled?: boolean; on?: boolean;
}) {
  return (
    <button
      type="button"
      className={`rowbtn${danger ? " danger" : ""}${on ? " on" : ""}`}
      title={label}
      aria-label={label}
      disabled={disabled}
      onClick={onClick}
    >
      {Icons[icon]}
    </button>
  );
}

/** The actions of one row, kept in a fixed order so the same control is
 *  in the same place on every row -- including the rows where one of
 *  them is missing. */
export function RowActions({ children }: { children: ReactNode }) {
  return <div className="rowacts">{children}</div>;
}
