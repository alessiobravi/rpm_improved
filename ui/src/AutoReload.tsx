import { useEffect, useRef, useState } from "react";

/** Refreshing a screen that is about attacks happening now.
 *
 *  The Attacks screen and the map both answered the question "what is
 *  happening" with data fetched when you opened them, so the answer
 *  aged while you watched it and the only way to see a new attack was
 *  to press reload. On by default for that reason: a stale security
 *  screen is worse than a busy one.
 *
 *  Off is remembered per browser, because somebody who turned it off
 *  while reading a payload does not want it back on the next time they
 *  open the screen. localStorage can throw in a private window, so
 *  every read and write is guarded and the default survives it.
 *
 *  A hidden tab is not refreshed. There is nobody looking at it, and a
 *  phone on a desk should not poll every five seconds all afternoon.
 */
const KEY = "rpm.autoreload";
export const RELOAD_MS = 5000;

function remembered(): boolean {
  try {
    return localStorage.getItem(KEY) !== "off";
  } catch {
    return true;
  }
}

function remember(on: boolean) {
  try {
    localStorage.setItem(KEY, on ? "on" : "off");
  } catch {
    /* a private window; the setting lasts for this page and that is fine */
  }
}

export function useAutoReload(reload: () => void, deps: unknown[] = []) {
  const [on, setOnState] = useState(remembered);
  const fn = useRef(reload);
  fn.current = reload;

  const setOn = (v: boolean) => {
    remember(v);
    setOnState(v);
  };

  useEffect(() => {
    if (!on) return;
    const tick = () => {
      if (document.visibilityState === "visible") fn.current();
    };
    const t = setInterval(tick, RELOAD_MS);
    // Catch up at once when the tab comes back, rather than showing
    // whatever was on screen when it was hidden for an extra interval.
    const wake = () => { if (document.visibilityState === "visible") fn.current(); };
    document.addEventListener("visibilitychange", wake);
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", wake); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [on, ...deps]);

  return { on, setOn };
}

/** The control, so it reads the same on both screens. */
export function AutoReloadToggle({ on, setOn }: { on: boolean; setOn: (v: boolean) => void }) {
  return (
    <button
      type="button"
      className={`btn sm${on ? "" : " ghost"}`}
      aria-pressed={on}
      onClick={() => setOn(!on)}
      title={on
        ? `Refreshing every ${RELOAD_MS / 1000} seconds. Switch off to hold what is on screen.`
        : "Not refreshing. Switch on to follow attacks as they arrive."}>
      <span className={`liveled${on ? " on" : ""}`} aria-hidden="true" />
      {on ? `live · ${RELOAD_MS / 1000}s` : "paused"}
    </button>
  );
}
