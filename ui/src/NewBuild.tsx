import { useEffect, useRef, useState } from "react";
import { get } from "./api";
import { useDirty, leavingOnPurpose } from "./Dirty";

/** Notices when the server is serving a newer interface, and reloads.
 *
 *  A tab left open across an upgrade keeps running whatever was
 *  deployed when it was opened. It looks completely normal, which is
 *  the problem: the person is using an old interface against a newer
 *  API, and the first sign is something quietly not working.
 *
 *  The build id is the cache-busting token the build already puts on
 *  app.js, so it changes when the interface changes and not
 *  otherwise — a core restart with the same interface says nothing.
 */
const GRACE = 15;

/** What this page was loaded with, read from its own script tag. */
function mine(): string {
  const el = document.querySelector('script[src*="app.js"]') as HTMLScriptElement | null;
  const m = el?.src.match(/[?&]v=([a-f0-9]+)/);
  return m ? m[1] : "";
}

export function NewBuild() {
  const [left, setLeft] = useState<number | null>(null);
  const { dirty, saveAll } = useDirty();
  const here = useRef(mine());

  // Checked on a timer and whenever the tab is looked at again:
  // coming back to a tab after an upgrade is the common case.
  useEffect(() => {
    if (!here.current) return;        // not a built page; nothing to compare
    let stop = false;

    const look = async () => {
      if (stop || document.hidden) return;
      try {
        const d = await get<{ build: string }>("/ui-build");
        if (!stop && d.build && d.build !== here.current) setLeft((v) => v ?? GRACE);
      } catch { /* offline, or mid-restart: ask again later */ }
    };

    const t = window.setInterval(look, 60_000);
    const onShow = () => { if (!document.hidden) look(); };
    document.addEventListener("visibilitychange", onShow);
    look();
    return () => { stop = true; clearInterval(t); document.removeEventListener("visibilitychange", onShow); };
  }, []);

  // The countdown, and then the reload.
  useEffect(() => {
    if (left === null) return;
    if (left <= 0) {
      // reload(), not replace(): replacing the current URL when the
      // hash is unchanged is a same-document navigation, so nothing
      // happens. A reload adds no history entry of its own.
      leavingOnPurpose();
      location.reload();
      return;
    }
    const t = window.setTimeout(() => setLeft(left - 1), 1000);
    return () => clearTimeout(t);
  }, [left]);

  if (left === null) return null;

  return (
    <div className="toasts" role="status" aria-live="polite">
      <div className="toast t-info newbuild">
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="2"
          strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M13.4 8a5.4 5.4 0 1 1-1.6-3.8" /><path d="M13.6 2.2v3.2h-3.2" />
        </svg>
        <div className="tx">
          <b className="tt">A newer Web App version is ready</b>
          Reloading in {left} second{left === 1 ? "" : "s"} to pick it up.
          {dirty && " You have unsaved changes."}
        </div>
        {dirty && (
          <button className="btn sm primary" onClick={async () => {
            try { await saveAll(); } finally { setLeft(0); }
          }}>Save and reload</button>)}
        <button className="btn sm" onClick={() => setLeft(0)}>Reload now</button>
      </div>
    </div>
  );
}
