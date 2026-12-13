import { useEffect, useState } from "react";
import { get } from "./api";
import { UpdateBadge } from "./UpdateBadge";

type Part = { name: string; ok: boolean; detail: string };

/** What this installation is doing, along the bottom.
 *
 *  One dot per part, named. It used to show four aggregate dots, and
 *  "2/2 proxies" is a decent summary and a poor diagnosis: when one is
 *  wrong you want to know which one, and that answer was two clicks
 *  away on another screen.
 *
 *  Almost always quiet. The point is that when it is not quiet you
 *  have already seen it, without having gone looking.
 */
export function StatusBar() {
  const [parts, setParts] = useState<Part[]>([]);

  useEffect(() => {
    let live = true;
    const pull = () => {
      get<Part[]>("/health/systems")
        .then((d) => { if (live) setParts(d); })
        .catch(() => {});
    };
    pull();
    const t = setInterval(pull, 30000);
    return () => { live = false; clearInterval(t); };
  }, []);

  // The bar draws for the update badge alone: an available release is
  // worth saying even when nothing has reported health yet.
  if (!parts.length) {
    return (
      <div className="statusbar" role="status" aria-live="polite">
        <span style={{ marginLeft: "auto" }}><UpdateBadge /></span>
      </div>
    );
  }
  const bad = parts.filter((p) => !p.ok).length;

  return (
    <div className="statusbar" role="status" aria-live="polite">
      {bad > 0 && (
        <span className="sb-lead">{bad} of {parts.length} need attention</span>)}
      {parts.map((p) => (
        <span className="sb-item" key={p.name} title={`${p.name}: ${p.detail}`}>
          <i className={`sb-dot ${p.ok ? "ok" : "bad"}`} />
          {p.name}
        </span>))}
    </div>
  );
}
