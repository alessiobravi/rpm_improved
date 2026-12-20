import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

/** The "create one" actions, drawn below the list they belong to.
 *
 *  These lived in the page header for a while, which put them beside
 *  Apply — a control that changes every proxy — and left the top bar
 *  holding three unrelated kinds of thing. The header is now only
 *  Apply, theme and search; a screen's own actions sit under its
 *  list, in the same place on every screen.
 */
export type Action = { label: string; run: () => void; primary?: boolean; icon?: IconName };
export type IconName = "pencil" | "upload";

const Ctx = createContext<{ set: (k: string, a: Action[]) => void; drop: (k: string) => void }>({
  set: () => {}, drop: () => {},
});
const Read = createContext<Action[]>([]);

export function NewActionProvider({ children }: { children: ReactNode }) {
  const [m, setM] = useState<Record<string, Action[]>>({});
  const api = useMemo(() => ({
    set: (k: string, a: Action[]) => setM((c) => ({ ...c, [k]: a })),
    drop: (k: string) => setM((c) => { const n = { ...c }; delete n[k]; return n; }),
  }), []);
  const all = useMemo(() => Object.values(m).flat(), [m]);
  return (
    <Ctx.Provider value={api}>
      <Read.Provider value={all}>{children}</Read.Provider>
    </Ctx.Provider>
  );
}

/** Declared by a list screen; cleared when it unmounts, so a button
 *  never outlives the screen that owns it. */
export function useNewActions(key: string, actions: Action[]) {
  const { set, drop } = useContext(Ctx);
  const sig = actions.map((a) => a.label + (a.primary ? "!" : "") + (a.icon ?? "")).join("|");
  useEffect(() => {
    set(key, actions);
    return () => drop(key);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, sig, set, drop]);
}

/** An empty label means the screen has no action to offer -- the caller
 *  is usually deciding on a permission. It used to register the action
 *  anyway, which drew a primary button with no text on it. */
export function useNewAction(label: string, run: () => void) {
  useNewActions(label, useMemo(
    () => (label ? [{ label, run, primary: true }] : []), [label, run]));
}

const SVG = {
  viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", strokeWidth: 1.7,
  strokeLinecap: "round" as const, strokeLinejoin: "round" as const,
  "aria-hidden": true,
  style: { width: 15, height: 15, marginRight: 7, verticalAlign: "-2px" },
};

const UPLOAD = (
  <svg {...SVG}>
    <path d="M8 10.5V2.6" />
    <path d="M5.1 5.5 8 2.6l2.9 2.9" />
    <path d="M2.8 10.6v1.9a1 1 0 0 0 1 1h8.4a1 1 0 0 0 1-1v-1.9" />
  </svg>
);

const PENCIL = (
  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7"
    strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"
    style={{ width: 15, height: 15, marginRight: 7, verticalAlign: "-2px" }}>
    <path d="M11.2 2.3 13.7 4.8 5.6 12.9 2.4 13.6 3.1 10.4z" />
    <path d="M9.9 3.6l2.5 2.5" />
  </svg>
);

/** Drawn once, under whatever screen is showing. */
export function NewBar() {
  const a = useContext(Read);
  if (!a.length) return null;
  return (
    <div className="newbar">
      {a.map((x) => (
        <button key={x.label} className={`btn${x.primary ? " primary" : ""}`}
          onClick={x.run} title={x.label}>
          {x.icon === "upload" ? UPLOAD : PENCIL}{x.label}
        </button>
      ))}
    </div>
  );
}
