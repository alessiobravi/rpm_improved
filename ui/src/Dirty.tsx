import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";

/** One place that knows whether a screen has unsaved edits.
 *
 *  Settings had five Save buttons because each section saved itself.
 *  That is five chances to save one and walk away from the other
 *  four, and no way to tell from looking. A screen registers what it
 *  can save; the page shows one button and stops you leaving with
 *  work in hand.
 */
type Saver = { dirty: boolean; save: () => Promise<void>; label?: string };

/** Set when the panel is reloading itself on purpose, so the
 *  browser's own confirmation does not hold the reload open. */
let leaving = false;
export function leavingOnPurpose() { leaving = true; }

const Ctx = createContext<{
  register: (key: string, s: Saver) => void;
  unregister: (key: string) => void;
  dirty: boolean;
  saveAll: () => Promise<void>;
  guard: (go: () => void, stay?: () => void) => void;
}>({ register: () => {}, unregister: () => {}, dirty: false,
     saveAll: async () => {}, guard: (go) => go() });

export function DirtyProvider({ children }: { children: ReactNode }) {
  const savers = useRef(new Map<string, Saver>());
  const [dirty, setDirty] = useState(false);
  const [pending, setPending] = useState<null | (() => void)>(null);
  const [busy, setBusy] = useState(false);

  const recount = useCallback(() => {
    setDirty([...savers.current.values()].some((s) => s.dirty));
  }, []);
  const register = useCallback((key: string, s: Saver) => {
    savers.current.set(key, s); recount();
  }, [recount]);
  const unregister = useCallback((key: string) => {
    savers.current.delete(key); recount();
  }, [recount]);

  const saveAll = useCallback(async () => {
    for (const s of savers.current.values()) {
      if (s.dirty) await s.save();
    }
    recount();
  }, [recount]);

  // Leaving with unsaved work asks first. Closing the tab gets the
  // browser's own prompt, which is the only one it will show.
  const stayRef = useRef<null | (() => void)>(null);
  const guard = useCallback((go: () => void, stay?: () => void) => {
    if (![...savers.current.values()].some((s) => s.dirty)) { go(); return; }
    stayRef.current = stay ?? null;
    setPending(() => go);
  }, []);
  useEffect(() => {
    const h = (e: BeforeUnloadEvent) => {
      if (dirty && !leaving) { e.preventDefault(); e.returnValue = ""; }
    };
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, [dirty]);

  return (
    <Ctx.Provider value={{ register, unregister, dirty, saveAll, guard }}>
      {children}
      {pending && (
        <div className="scrim show" onClick={() => { stayRef.current?.(); setPending(null); }}>
          <div className="askbox" onClick={(e) => e.stopPropagation()}>
            <h3>Save your changes?</h3>
            <p className="state">
              This page has edits that have not been saved. Leaving now loses them.
            </p>
            <div className="row" style={{ gap: 10, marginTop: 16, justifyContent: "flex-end" }}>
              <button className="btn" disabled={busy}
                onClick={() => { stayRef.current?.(); setPending(null); }}>Stay here</button>
              <button className="btn danger" disabled={busy} onClick={() => {
                savers.current.clear(); setDirty(false);
                const go = pending; setPending(null); go?.();
              }}>Discard</button>
              <button className="btn primary" disabled={busy} onClick={async () => {
                setBusy(true);
                try { await saveAll(); const go = pending; setPending(null); go?.(); }
                finally { setBusy(false); }
              }}>{busy ? "Saving…" : "Save and go"}</button>
            </div>
          </div>
        </div>)}
    </Ctx.Provider>
  );
}

/** Register a section's unsaved state and how to save it. */
export function useSaver(key: string, dirty: boolean, save: () => Promise<void>) {
  const { register, unregister } = useContext(Ctx);
  const ref = useRef(save);
  ref.current = save;
  useEffect(() => {
    register(key, { dirty, save: () => ref.current() });
    return () => unregister(key);
  }, [key, dirty, register, unregister]);
}

export const useDirty = () => useContext(Ctx);

/** Registers a form by what it holds, rather than by a flag.
 *
 *  Setting a `dirty` flag in every onChange means one missed field
 *  is a form that silently loses work, and nothing about the code
 *  shows which field was missed. A form already builds an object of
 *  its values to save; comparing that object against what it held
 *  when it opened covers every field by construction.
 */
export function useDirtyForm(key: string, values: unknown, save: () => Promise<void>) {
  const now = JSON.stringify(values ?? null);
  const base = useRef<string | null>(null);
  const on = useRef<string | null>(null);
  if (on.current !== key) { on.current = key; base.current = null; }
  if (base.current === null && values != null) base.current = now;

  // After a save there is nothing outstanding, so the next close
  // asks nothing — and a later edit is measured from here.
  const run = useCallback(async () => {
    await save();
    base.current = JSON.stringify(values ?? null);
  }, [save, values]);

  // Nothing to compare against yet is not the same as unchanged.
  useSaver(key, base.current !== null && base.current !== now, run);
}

/** One button for a whole page, the way Settings does it.
 *
 *  A section with its own Save button looked complete and was not: the
 *  dirty baseline only resets when a save goes through this bar, so
 *  saving a phone number in place and then leaving still asked whether
 *  to keep the changes. One button per page, one answer to one
 *  question.
 */
export function SaveBar({ formKey, ownSave, busy, values }: {
  /** Unique per page, so two pages do not register the same saver. */
  formKey: string;
  ownSave: () => Promise<void> | void; busy: boolean;
  /** What the page holds, so "unsaved" means something was typed. */
  values: unknown;
}) {
  const { dirty, saveAll } = useDirty();
  // The page's own fields are a saver like any other, so one press
  // covers them and every section at once — but only when they have
  // actually been edited, or leaving an untouched page would ask.
  useDirtyForm(formKey, values, async () => { await ownSave(); });
  const any = dirty;
  return (
    <div className="savebar">
      <button className="btn primary" disabled={busy || !any}
        onClick={() => saveAll()}>
        {busy ? "Saving…" : any ? "Save changes" : "Everything saved"}
      </button>
    </div>
  );
}
