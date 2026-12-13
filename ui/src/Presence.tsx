import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { post } from "./api";

export type Other = {
  user_id: number; name: string; email: string; route: string;
  object_kind?: string; object_id?: string; object_label?: string;
  editing: boolean; seconds_ago: number;
};

type Claim = { kind: string; id: string; label: string; editing: boolean } | null;

const Ctx = createContext<{
  others: Other[];
  /** Say what this screen has open, so colleagues can see it. */
  claim: (c: Claim) => void;
}>({ others: [], claim: () => {} });

export const usePresence = () => useContext(Ctx);

/** Who else is in here, and what they are touching.
 *
 *  Two people could edit the same installation with no sign of each
 *  other at all. The first hint that somebody else was working was
 *  your own change being overwritten, or a revision appearing that you
 *  did not make — neither is a good way to find out.
 *
 *  Advisory, never a lock. A lock that can be held by a closed laptop
 *  is one somebody has to be able to break, and a system that lets you
 *  break locks has not really got locks.
 */
export function PresenceProvider({ route, children }: { route: string; children: ReactNode }) {
  const [others, setOthers] = useState<Other[]>([]);
  const held = useRef<Claim>(null);
  const [tick, setTick] = useState(0);

  const claim = (c: Claim) => { held.current = c; setTick((v) => v + 1); };

  useEffect(() => {
    let alive = true;
    const beat = async () => {
      try {
        const r = await post<{ others: Other[] }>("/presence", {
          route,
          object_kind: held.current?.kind ?? "",
          object_id: held.current?.id ?? "",
          object_label: held.current?.label ?? "",
          editing: held.current?.editing ?? false,
        });
        if (alive) setOthers(r.others ?? []);
      } catch { /* a blip is not worth a message */ }
    };
    beat();
    // Twenty seconds against a ninety-second window: somebody has to
    // miss four in a row before they appear to have left.
    const t = setInterval(beat, 20000);
    return () => { alive = false; clearInterval(t); };
  }, [route, tick]);

  // Leaving should look like leaving rather than like a timeout.
  useEffect(() => {
    const go = () => {
      try {
        navigator.sendBeacon?.("/api/v1/presence",
          new Blob([JSON.stringify({ leaving: true })], { type: "application/json" }));
      } catch { /* best effort */ }
    };
    addEventListener("pagehide", go);
    return () => removeEventListener("pagehide", go);
  }, []);

  return <Ctx.Provider value={{ others, claim }}>{children}</Ctx.Provider>;
}

const initials = (n: string) =>
  (n || "?").trim().split(/\s+/).slice(0, 2).map((w) => w[0]).join("").toUpperCase();

/** The faces in the header. Quiet when you are alone. */
export function PresenceBar() {
  const { others } = usePresence();
  if (!others.length) return null;
  const editing = others.filter((o) => o.editing);
  return (
    <span className="pbar" title={others.map((o) =>
      `${o.name}${o.editing && o.object_label ? ` — editing ${o.object_label}` : ` — on ${o.route || "the panel"}`}`
    ).join("\n")}>
      {others.slice(0, 4).map((o) => (
        <span key={o.user_id} className={`pav${o.editing ? " editing" : ""}`}>{initials(o.name)}</span>
      ))}
      {others.length > 4 && <span className="pav more">+{others.length - 4}</span>}
      <span className="pwho">
        {others.length === 1 ? `${others[0].name} is here` : `${others.length} others here`}
        {editing.length > 0 && " · editing"}
      </span>
    </span>
  );
}

/** Shown inside an editor when somebody else has the same thing open. */
export function AlsoEditing({ kind, id }: { kind: string; id: string | number }) {
  const { others } = usePresence();
  const same = others.filter((o) =>
    o.editing && o.object_kind === kind && o.object_id === String(id));
  if (!same.length) return null;
  const who = same.map((o) => o.name).join(", ");
  return (
    <div className="banner b-warn"><span className="ic">!</span>
      <div>
        <b>{who} {same.length === 1 ? "has" : "have"} this open too.</b> Whoever saves
        last wins, and the other edit goes without warning. Agree who is doing it before
        you both save.
      </div>
    </div>
  );
}
