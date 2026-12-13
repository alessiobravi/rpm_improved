export type Theme = "auto" | "light" | "dark";

// Absent data-theme means "follow the system", so a machine that switches at
// sunset switches the panel with it. An explicit choice wins in both directions.
export function getTheme(): Theme {
  try {
    const t = localStorage.getItem("rpm-theme");
    if (t === "light" || t === "dark") return t;
  } catch { /* private window: fall through to auto */ }
  return "auto";
}

export function setTheme(t: Theme) {
  try {
    if (t === "auto") localStorage.removeItem("rpm-theme");
    else localStorage.setItem("rpm-theme", t);
  } catch { /* storage blocked; the attribute below still applies for this tab */ }
  if (t === "auto") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", t);
}

export function systemIsDark(): boolean {
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
}

export function effective(t: Theme): "light" | "dark" {
  return t === "auto" ? (systemIsDark() ? "dark" : "light") : t;
}

// Watch the system so "auto" really tracks it while the tab stays open.
export function onSystemChange(fn: () => void): () => void {
  const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
  if (!mq) return () => {};
  mq.addEventListener("change", fn);
  return () => mq.removeEventListener("change", fn);
}
