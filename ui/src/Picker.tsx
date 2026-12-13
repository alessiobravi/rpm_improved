import { useRef, type ReactNode } from "react";

/** A choice, with room to say what it means.
 *
 *  `<select>` gives one line per option and no space for the part that
 *  decides it. "Prevent — prevent" told nobody anything; "high" told
 *  them less. Every option here carries its own trade, so the choice
 *  is made against what it costs rather than against its name.
 */
export type Choice = {
  /** Stored value. The empty string is a real choice ("none"), not a gap. */
  value: string;
  name: string;
  desc?: ReactNode;
  /** A chip beside the name — a mode, "default", a count. */
  tag?: string;
  /** Extra class for the chip, for the ones that carry a colour. */
  tagClass?: string;
  /** What the closed row shows on the right once this is chosen.
   *  Falls back to `tag`. */
  summary?: string;
};

export function Picker({ value, choices, onPick, disabled }: {
  value: string;
  choices: Choice[];
  onPick: (v: string) => void;
  disabled?: boolean;
}) {
  const box = useRef<HTMLDetailsElement>(null);
  // No silent fallback to choices[0].
  //
  // This read `?? choices[0]`, so a value matching no choice displayed
  // the FIRST one. On the request-inspection picker that is "Not
  // inspected", and the profile list is fetched after the editor
  // renders -- so for a moment, and permanently if that fetch fails,
  // every inspected site read as uninspected. The control said nothing
  // was looking at the requests while the diagram beside it, reading
  // the same host, drew the engine in amber. Reported three times
  // before it was found here rather than in the diagram.
  //
  // An empty value still means "none" and matches the choice that
  // carries it. A value we cannot resolve says so.
  const match = choices.find((c) => c.value === value);
  const cur = match ?? (value === "" ? choices[0] : undefined);
  const chip = cur?.summary ?? cur?.tag;

  return (
    <details className="fold wafpick" ref={box}>
      <summary>
        <span>{cur?.name ?? (value ? "loading…" : "—")}</span>
        {chip && <b className={cur?.tagClass ? `has ${cur.tagClass}` : "has"}>{chip}</b>}
      </summary>
      <div className="pickrows">
        {choices.map((c) => (
          <button type="button" key={c.value || "__none"} disabled={disabled}
            className={`pickrow${value === c.value ? " on" : ""}`}
            onClick={() => {
              onPick(c.value);
              // Leaving it open after a choice meant the next field was
              // somewhere else on the page every time one was made.
              if (box.current) box.current.open = false;
            }}>
            <span className="pn">
              {c.name}
              {c.tag && <i className={`pm${c.tagClass ? ` ${c.tagClass}` : ""}`}>{c.tag}</i>}
            </span>
            {c.desc && <span className="pd">{c.desc}</span>}
          </button>))}
      </div>
    </details>
  );
}
