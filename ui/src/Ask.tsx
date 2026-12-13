import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from "react";

/** The panel's own confirmation, in place of the browser's.
 *
 *  window.confirm() has one failure mode that matters here: a
 *  browser may refuse to show it — Chrome stops after a page has
 *  put up several dialogs, and offers the person a tick box to
 *  suppress the rest. A suppressed confirm() returns false, so the
 *  destructive action it was guarding silently does nothing and the
 *  panel looks broken rather than careful.
 *
 *  It also cannot be styled, cannot say which button is dangerous,
 *  and looks like a browser warning rather than part of the thing
 *  being used.
 */
type Question = {
  title: string;
  body?: ReactNode;
  /** The wording on the button that goes ahead. */
  confirm?: string;
  /** Draw that button as destructive. */
  danger?: boolean;
};

const Ctx = createContext<(q: Question) => Promise<boolean>>(async () => false);

export function AskProvider({ children }: { children: ReactNode }) {
  const [q, setQ] = useState<Question | null>(null);
  const answer = useRef<(ok: boolean) => void>(() => {});

  const ask = useCallback((question: Question) => new Promise<boolean>((resolve) => {
    answer.current = resolve;
    setQ(question);
  }), []);

  const done = (ok: boolean) => { setQ(null); answer.current(ok); };

  return (
    <Ctx.Provider value={ask}>
      {children}
      {q && (
        <div className="scrim show" onClick={() => done(false)}>
          <div className="askbox" onClick={(e) => e.stopPropagation()}>
            <h3>{q.title}</h3>
            {q.body && <div className="state">{q.body}</div>}
            <div className="row" style={{ gap: 10, marginTop: 16, justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => done(false)}>Cancel</button>
              <button className={`btn ${q.danger ? "danger" : "primary"}`} autoFocus
                onClick={() => done(true)}>{q.confirm ?? "Yes"}</button>
            </div>
          </div>
        </div>)}
    </Ctx.Provider>
  );
}

export const useAsk = () => useContext(Ctx);
