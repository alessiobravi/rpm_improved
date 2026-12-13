  // What malicious traffic looks like as it gets further along.
  // Each check it survives changes what it can still be, and the
  // colour says which checks it has already got past.
  const NARROWS: Record<string, Flowing> = {
    crowdsec: "screened",   // not a known-bad source
    geo: "allowed", access: "allowed", maint: "allowed",
  };
  // A stage only narrows anything if it is actually in the path.
  const live = (st: FlowStage) => st.state !== "absent";

import { useEffect, useRef, useState } from "react";
import { FlowGraph, type GNode, type GEdge, type Flowing } from "./FlowGraph";
import { useMovable, MoveGrip } from "./MoveWindow";
import { get, type Flow, type FlowTarget, type FlowStage } from "./api";

/** The request path, over the whole screen.
 *
 *  It lived inside the site drawer, where it had a third of the window
 *  and had to be scrolled sideways. It is its own overlay now: the
 *  diagram is the thing you came to look at, so it gets the room.
 *
 *  Each stage links to the setting that controls it. A diagram that
 *  shows you a problem and then makes you go and find the switch is
 *  only half of an answer.
 */
const TAB: Record<string, string> = {
  tls: "ssl", mtls: "ssl", crowdsec: "security", geo: "access", maint: "access",
  access: "access", shaping: "limits", waf: "security", cache: "cache", pool: "general",
};

/** Stages whose setting is not on the host at all.
 *
 *  Reputation is fleet-wide: configured once under CrowdSec, not per
 *  site. It had an empty TAB entry, so the detail panel rendered no
 *  action at all — selecting an active stage and being offered
 *  nothing reads as the diagram being broken. */
const ROUTE: Record<string, string> = { crowdsec: "crowdsec" };

const ICON: Record<string, JSX.Element> = {
  internet: <><circle cx="8" cy="8" r="6.1" /><path d="M1.9 8h12.2" /><path d="M8 1.9a10 10 0 0 1 0 12.2" /><path d="M8 1.9a10 10 0 0 0 0 12.2" /></>,
  tls: <><rect x="3" y="7" width="10" height="6.4" rx="1.4" /><path d="M5.4 7V5.2a2.6 2.6 0 0 1 5.2 0V7" /></>,
  mtls: <><circle cx="6" cy="5.6" r="2.4" /><path d="M2.2 13.4c.4-2.4 1.9-3.6 3.8-3.6s3.4 1.2 3.8 3.6" /><path d="M11.4 7.6l1.4 1.4 2.2-2.2" /></>,
  crowdsec: <><path d="M8 1.9 13.4 4v4c0 3-2.3 5.1-5.4 6.1C4.9 13.1 2.6 11 2.6 8V4z" /><path d="M5.9 8.1 7.4 9.6l2.8-3" /></>,
  geo: <><circle cx="8" cy="8" r="6.1" /><ellipse cx="8" cy="8" rx="2.6" ry="6.1" /><path d="M2.2 6h11.6" /><path d="M2.2 10h11.6" /></>,
  maint: <path d="M10.4 2.6a3.6 3.6 0 0 0-4.6 4.6L2.4 10.6a1.5 1.5 0 0 0 2.1 2.1l3.4-3.4a3.6 3.6 0 0 0 4.6-4.6L10.8 6.4 9.1 4.7z" />,
  access: <><circle cx="5.6" cy="8" r="2.9" /><path d="M8.5 8H14" /><path d="M11.6 8v2.4" /></>,
  shaping: <><path d="M2.4 4.2h11.2" /><path d="M4.4 8h7.2" /><path d="M6.4 11.8h3.2" /></>,
  waf: <><path d="M8 1.9 13.4 4v4c0 3-2.3 5.1-5.4 6.1C4.9 13.1 2.6 11 2.6 8V4z" /><path d="M8 5.6v3" /><path d="M8 10.6v.1" /></>,
  cache: <><ellipse cx="8" cy="4.2" rx="5.2" ry="2.1" /><path d="M2.8 4.2v7.6c0 1.1 2.3 2 5.2 2s5.2-.9 5.2-2V4.2" /><path d="M2.8 8c0 1.1 2.3 2 5.2 2s5.2-.9 5.2-2" /></>,
  pool: <><rect x="2" y="2.6" width="12" height="4" rx="1.2" /><rect x="2" y="9.4" width="12" height="4" rx="1.2" /><path d="M8 6.6v2.8" /></>,
  generic: <circle cx="8" cy="8" r="5.6" />,
};

/** A path that forks away from the main line. */
const PATHICON = (<><path d="M2.4 3.4h4.2l2.4 4.6 2.4 4.6h2.2" />
  <path d="M2.4 12.6h4.2L9 8" /><circle cx="13.2" cy="12.6" r="1.3" />
  <circle cx="13.2" cy="3.4" r="1.3" /><path d="M11.9 3.4H9.6" /></>);

const BE: Record<string, JSX.Element> = {
  serving: <><rect x="2.2" y="3" width="11.6" height="4" rx="1.2" />
    <rect x="2.2" y="9" width="11.6" height="4" rx="1.2" />
    <path d="M4.6 5h.01" /><path d="M4.6 11h.01" /></>,
  backup: <><rect x="2.2" y="3" width="11.6" height="4" rx="1.2" strokeDasharray="2.4 2" />
    <rect x="2.2" y="9" width="11.6" height="4" rx="1.2" strokeDasharray="2.4 2" /></>,
  down: <><circle cx="8" cy="8" r="6.2" /><path d="M4.4 4.4 11.6 11.6" /></>,
};

/** The learning mark.
 *
 *  Filled rather than stroked, and drawn at 463 so the shape survives
 *  being put in a 13px badge: the detail blurs, the silhouette does
 *  not, and the silhouette is what makes it read as a brain.
 */
const BRAIN = (
  <svg viewBox="0 0 463 463" fill="currentColor" aria-hidden="true">
    <path d="M151.245,222.446C148.054,237.039,135.036,248,119.5,248c-4.142,0-7.5,3.357-7.5,7.5s3.358,7.5,7.5,7.5 c23.774,0,43.522-17.557,46.966-40.386c14.556-1.574,27.993-8.06,38.395-18.677c2.899-2.959,2.85-7.708-0.109-10.606 c-2.958-2.897-7.707-2.851-10.606,0.108C184.947,202.829,172.643,208,159.5,208c-26.743,0-48.5-21.757-48.5-48.5 c0-4.143-3.358-7.5-7.5-7.5s-7.5,3.357-7.5,7.5C96,191.715,120.119,218.384,151.245,222.446z" />
    <path d="M183,287.5c0-4.143-3.358-7.5-7.5-7.5c-35.014,0-63.5,28.486-63.5,63.5c0,0.362,0.013,0.725,0.019,1.088 C109.23,344.212,106.39,344,103.5,344c-4.142,0-7.5,3.357-7.5,7.5s3.358,7.5,7.5,7.5c26.743,0,48.5,21.757,48.5,48.5 c0,4.143,3.358,7.5,7.5,7.5s7.5-3.357,7.5-7.5c0-26.611-16.462-49.437-39.731-58.867c-0.178-1.699-0.269-3.418-0.269-5.133 c0-26.743,21.757-48.5,48.5-48.5C179.642,295,183,291.643,183,287.5z" />
    <path d="M439,223.5c0-17.075-6.82-33.256-18.875-45.156c1.909-6.108,2.875-12.426,2.875-18.844 c0-30.874-22.152-56.659-51.394-62.329C373.841,91.6,375,85.628,375,79.5c0-19.557-11.883-36.387-28.806-43.661 C317.999,13.383,287.162,0,263.5,0c-13.153,0-24.817,6.468-32,16.384C224.317,6.468,212.653,0,199.5,0 c-23.662,0-54.499,13.383-82.694,35.839C99.883,43.113,88,59.943,88,79.5c0,6.128,1.159,12.1,3.394,17.671 C62.152,102.841,40,128.626,40,159.5c0,6.418,0.965,12.735,2.875,18.844C30.82,190.244,24,206.425,24,223.5 c0,13.348,4.149,25.741,11.213,35.975C27.872,270.087,24,282.466,24,295.5c0,23.088,12.587,44.242,32.516,55.396 C56.173,353.748,56,356.626,56,359.5c0,31.144,20.315,58.679,49.79,68.063C118.611,449.505,141.965,463,167.5,463 c27.995,0,52.269-16.181,64-39.674c11.731,23.493,36.005,39.674,64,39.674c25.535,0,48.889-13.495,61.71-35.437 c29.475-9.385,49.79-36.92,49.79-68.063c0-2.874-0.173-5.752-0.516-8.604C426.413,339.742,439,318.588,439,295.5 c0-13.034-3.872-25.413-11.213-36.025C434.851,249.241,439,236.848,439,223.5z M167.5,448c-21.029,0-40.191-11.594-50.009-30.256 c-0.973-1.849-2.671-3.208-4.688-3.751C88.19,407.369,71,384.961,71,359.5c0-3.81,0.384-7.626,1.141-11.344 c0.702-3.447-1.087-6.92-4.302-8.35C50.32,332.018,39,314.626,39,295.5c0-8.699,2.256-17.014,6.561-24.379 C56.757,280.992,71.436,287,87.5,287c4.142,0,7.5-3.357,7.5-7.5s-3.358-7.5-7.5-7.5C60.757,272,39,250.243,39,223.5 c0-14.396,6.352-27.964,17.428-37.221c2.5-2.09,3.365-5.555,2.14-8.574C56.2,171.869,55,165.744,55,159.5 c0-26.743,21.757-48.5,48.5-48.5s48.5,21.757,48.5,48.5c0,4.143,3.358,7.5,7.5,7.5s7.5-3.357,7.5-7.5 c0-33.642-26.302-61.243-59.421-63.355C104.577,91.127,103,85.421,103,79.5c0-13.369,8.116-24.875,19.678-29.859 c0.447-0.133,0.885-0.307,1.308-0.527C127.568,47.752,131.447,47,135.5,47c12.557,0,23.767,7.021,29.256,18.325 c1.81,3.727,6.298,5.281,10.023,3.47c3.726-1.809,5.28-6.296,3.47-10.022c-6.266-12.903-18.125-22.177-31.782-25.462 C165.609,21.631,184.454,15,199.5,15c13.509,0,24.5,10.99,24.5,24.5v97.051c-6.739-5.346-15.25-8.551-24.5-8.551 c-4.142,0-7.5,3.357-7.5,7.5s3.358,7.5,7.5,7.5c13.509,0,24.5,10.99,24.5,24.5v180.279c-9.325-12.031-22.471-21.111-37.935-25.266 c-3.999-1.071-8.114,1.297-9.189,5.297c-1.075,4.001,1.297,8.115,5.297,9.189C206.8,343.616,224,366.027,224,391.5 C224,422.654,198.654,448,167.5,448z M395.161,339.807c-3.215,1.43-5.004,4.902-4.302,8.35c0.757,3.718,1.141,7.534,1.141,11.344 c0,25.461-17.19,47.869-41.803,54.493c-2.017,0.543-3.716,1.902-4.688,3.751C335.691,436.406,316.529,448,295.5,448 c-31.154,0-56.5-25.346-56.5-56.5c0-2.109-0.098-4.2-0.281-6.271c0.178-0.641,0.281-1.314,0.281-2.012V135.5 c0-13.51,10.991-24.5,24.5-24.5c4.142,0,7.5-3.357,7.5-7.5s-3.358-7.5-7.5-7.5c-9.25,0-17.761,3.205-24.5,8.551V39.5 c0-13.51,10.991-24.5,24.5-24.5c15.046,0,33.891,6.631,53.033,18.311c-13.657,3.284-25.516,12.559-31.782,25.462 c-1.81,3.727-0.256,8.214,3.47,10.022c3.726,1.81,8.213,0.257,10.023-3.47C303.733,54.021,314.943,47,327.5,47 c4.053,0,7.933,0.752,11.514,2.114c0.422,0.22,0.86,0.393,1.305,0.526C351.883,54.624,360,66.13,360,79.5 c0,5.921-1.577,11.627-4.579,16.645C322.302,98.257,296,125.858,296,159.5c0,4.143,3.358,7.5,7.5,7.5s7.5-3.357,7.5-7.5 c0-26.743,21.757-48.5,48.5-48.5s48.5,21.757,48.5,48.5c0,6.244-1.2,12.369-3.567,18.205c-1.225,3.02-0.36,6.484,2.14,8.574 C417.648,195.536,424,209.104,424,223.5c0,26.743-21.757,48.5-48.5,48.5c-4.142,0-7.5,3.357-7.5,7.5s3.358,7.5,7.5,7.5 c16.064,0,30.743-6.008,41.939-15.879c4.306,7.365,6.561,15.68,6.561,24.379C424,314.626,412.68,332.018,395.161,339.807z" />
    <path d="M359.5,240c-15.536,0-28.554-10.961-31.745-25.554C358.881,210.384,383,183.715,383,151.5c0-4.143-3.358-7.5-7.5-7.5 s-7.5,3.357-7.5,7.5c0,26.743-21.757,48.5-48.5,48.5c-13.143,0-25.447-5.171-34.646-14.561c-2.898-2.958-7.647-3.007-10.606-0.108 s-3.008,7.647-0.109,10.606c10.402,10.617,23.839,17.103,38.395,18.677C315.978,237.443,335.726,255,359.5,255 c4.142,0,7.5-3.357,7.5-7.5S363.642,240,359.5,240z" />
    <path d="M335.5,328c-2.89,0-5.73,0.212-8.519,0.588c0.006-0.363,0.019-0.726,0.019-1.088c0-35.014-28.486-63.5-63.5-63.5 c-4.142,0-7.5,3.357-7.5,7.5s3.358,7.5,7.5,7.5c26.743,0,48.5,21.757,48.5,48.5c0,1.714-0.091,3.434-0.269,5.133 C288.462,342.063,272,364.889,272,391.5c0,4.143,3.358,7.5,7.5,7.5s7.5-3.357,7.5-7.5c0-26.743,21.757-48.5,48.5-48.5 c4.142,0,7.5-3.357,7.5-7.5S339.642,328,335.5,328z" />
  </svg>
);

type Item = { kind: "stage"; stage: FlowStage } | { kind: "skip"; stages: FlowStage[] };
/** A stage nobody has configured is not worth a box of its own.
 *
 *  An un-inspected WAF reaches here as "crit" rather than "absent",
 *  because it is a reason to look rather than merely missing. It is
 *  still nothing on the request's path, so it folds in with the rest
 *  and the + carries the warning instead -- see `unguarded`.
 */
const notSetUp = (s: FlowStage) =>
  s.state === "absent" || (s.id === "waf" && s.state === "crit");

/** True when what folded away includes a site nothing inspects. */
export const unguarded = (stages: FlowStage[]) =>
  stages.some((s) => s.id === "waf" && s.state === "crit");

function collapse(stages: FlowStage[]): Item[] {
  const out: Item[] = [];
  for (const s of stages) {
    if (notSetUp(s)) {
      const last = out[out.length - 1];
      if (last && last.kind === "skip") { last.stages.push(s); continue; }
      out.push({ kind: "skip", stages: [s] });
    } else out.push({ kind: "stage", stage: s });
  }
  return out;
}

export function FlowMap({ hostID, onClose, onEdit, onGo, docked, onDock, tick }: {
  hostID: number; onClose: () => void; onEdit: (tab: string) => void;
  /** Go to a screen outside the host editor. */
  onGo?: (route: string) => void;
  /** Docked: a strip across the top that survives navigating away, so
   *  the diagram stays in view while its settings are being changed. */
  docked?: boolean;
  onDock?: () => void;
  /** Bumped by the app whenever anything is saved, so the diagram
   *  shows the change rather than the state it was opened with. */
  tick?: number;
}) {
  const [flow, setFlow] = useState<Flow | null>(null);
  // Which gap is open, by its position in the row. A single boolean
  // opened every chip at once, so asking what one of them hid showed
  // you everything the whole path was missing.
  const [openGap, setOpenGap] = useState<string | null>(null);
  const [picked, setPicked] = useState<FlowStage | null>(null);
  const box = useRef<HTMLDivElement | null>(null);
  const grip = useMovable("flowmap");

  useEffect(() => {
    get<Flow>(`/hosts/${hostID}/flow`).then((f) => {
      setFlow(f);
      // Keep the selection pointing at the live stage, not the copy
      // captured when it was chosen — otherwise the panel underneath
      // describes a setting as it was before the edit.
      setPicked((cur) => (cur ? f.stages.find((x) => x.id === cur.id) ?? null : null));
    }).catch(() => setFlow(null));
  }, [hostID, tick]);
  useEffect(() => {
    if (docked) return;
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    addEventListener("keydown", k);
    return () => removeEventListener("keydown", k);
  }, [onClose, docked]);


  if (!flow) return null;
  const items = collapse(flow.stages);

  // ---- what each node looks like ---------------------------------
  const stageBody = (st: FlowStage) => (
    <button className={`fnode ${st.state}${picked?.id === st.id ? " chosen" : ""}`}
      onClick={() => setPicked(st)}>
      <span className="fdisc">
        {TAB[st.id] && (
          <span className="fpen" title={`Edit ${st.label.toLowerCase()} on this site`}
            onClick={(e) => { e.stopPropagation(); onDock?.(); onEdit(TAB[st.id]); }}>
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor"
              strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
              <path d="M11.2 2.3 13.7 4.8 5.6 12.9 2.4 13.6 3.1 10.4z" />
            </svg>
          </span>)}
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6"
          strokeLinecap="round" strokeLinejoin="round">{ICON[st.id] ?? ICON.generic}</svg>
      </span>
      <span className="fnl">{st.label}</span>
    </button>
  );

  const refuseBody = (what: string) => (
    <div className="frefuse"><span className="ec">refused &rarr; {what}</span></div>
  );

  const learnBody = () => (
    <div className="flearn"><span className="ec">{BRAIN}learning</span></div>
  );

  const addBody = (key: string, stages: FlowStage[]) => (
    <>
      <button className="fadd" aria-expanded={openGap === key}
        title={`${stages.length} more can be configured here`}
        onClick={(e) => { e.stopPropagation(); setOpenGap(openGap === key ? null : key); }}>
        +
      </button>
      {openGap === key && (
        <div className="fskiplist">
          {stages.map((x) => (
            <button className="fskipitem" key={x.id}
              title={TAB[x.id] ? `Set up ${x.label}` : x.detail}
              onClick={() => {
                // Close the list as soon as one is chosen. It used to stay
                // open behind the editor, so after setting a stage up you
                // came back to the same menu of things to add, including
                // the one you had just added.
                setOpenGap(null);
                setPicked(x);
                if (TAB[x.id]) { onDock?.(); onEdit(TAB[x.id]); }
              }}>
              <span className="fsi">
                <svg viewBox="0 0 16 16" fill="none" stroke="currentColor"
                  strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
                  {ICON[x.id] ?? ICON.generic}</svg>
              </span>
              <span className="fsn">{x.label}</span>
              {TAB[x.id] && <span className="fsg">set up</span>}
            </button>))}
        </div>)}
    </>
  );

  // active / passive / down, said in the same words the stages use,
  // so one set of colour rules covers every node on the canvas.
  const tone = (st: string) =>
    st === "down" ? "crit" : st === "passive" ? "passive" : "active";

  const pencil = (what: string, tab: string) => (
    <span className="fpen" title={`Edit ${what} on this site`}
      onClick={(e) => { e.stopPropagation(); onDock?.(); onEdit(tab); }}>
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor"
        strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M11.2 2.3 13.7 4.8 5.6 12.9 2.4 13.6 3.1 10.4z" />
      </svg>
    </span>
  );

  // Clickable, like a stage. One of these is drawn red when a proxy has
  // not caught up with the configuration, and clicking it did nothing:
  // the footer that explains every other node on the canvas stayed
  // empty for the one node actually asking for attention.
  const frontBody = (b: FlowTarget) => (
    <div className={`fnode ${tone(b.state)}`} title={b.detail}
      role="button" tabIndex={0}
      onClick={() => setPicked({
        id: "fe:" + b.label, label: b.label,
        state: (b.state === "down" ? "crit" : b.state === "passive" ? "passive" : "active"),
        detail: b.detail,
        note: b.state === "down"
          ? "This proxy is serving a configuration older than the one the "
            + "database intends. Applying again usually settles it; if it "
            + "does not, the node is unreachable or its agent refused the "
            + "bundle, and the revision history says which."
          : undefined,
      })}>
      <span className="fdisc">
        {pencil("which proxies serve this site", "proxies")}
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6"
          strokeLinecap="round" strokeLinejoin="round">
          <rect x="2.2" y="2.6" width="11.6" height="7.4" rx="1.4" />
          <path d="M5.4 13.4h5.2M8 10v3.4" />
        </svg>
      </span>
      <span className="fnl mono">{b.label}</span>
      <span className="frmatch">{b.detail}</span>
    </div>
  );

  const backendBody = (b: FlowTarget) => (
    <div className={`fnode ${tone(b.state)}`} title={b.detail}>
      <span className="fdisc">
        {pencil("the backends", "general")}
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6"
          strokeLinecap="round" strokeLinejoin="round">
          {b.state === "down" ? BE.down
            : /backup/i.test(b.detail) ? BE.backup : BE.serving}
        </svg>
      </span>
      <span className="fnl mono">{b.label}</span>
      <span className="frmatch">{b.detail}</span>
    </div>
  );

  const routeBody = (r: Flow["routes"][0], edit: () => void, pick: () => void) => (
    <button className="fnode route" onClick={pick}
      title={`${r.path} — goes to its own backends`}>
      <span className="fdisc">
        <span className="fpen" title="Edit the routes on this site"
          onClick={(e) => { e.stopPropagation(); edit(); }}>
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor"
            strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <path d="M11.2 2.3 13.7 4.8 5.6 12.9 2.4 13.6 3.1 10.4z" />
          </svg>
        </span>
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6"
          strokeLinecap="round" strokeLinejoin="round">{PATHICON}</svg>
      </span>
      <span className="fnl mono">{r.path}</span>
      <span className="frmatch">
        {r.match === "exact" ? "exact" : r.match === "regex" ? "regex" : "prefix"}
      </span>
    </button>
  );

  // ---- layout ----------------------------------------------------
  // Default positions, in the diagram's own coordinates. Anything the
  // viewer drags overrides these; the rest stay where the shape of
  // the configuration puts them.
  const SW = 104, SH = 92, SP = 42;   // a stage: box, and the disc inside it
  const BW = 118, BH = 82;            // a backend or a proxy
  const GAP = 52, FANX = 74, PITCH = 108;
  // The name sits above the disc, so an edge meets the disc lower
  // down than it used to: one label line, the gap, then half a disc.
  const DISC = 15 + 7 + 21;
  const SA = DISC / SH;

  const nodes: GNode[] = [];
  const edges: GEdge[] = [];
  // Carried along the walk: what is travelling this segment right
  // now. It starts as a request nobody has looked at, plus an
  // attack nothing has filtered, and both change as stages pass.
  let carry: Flowing[] = ["raw", "bad"];
  // Whether anything downstream still inspects. Until the last
  // check has had its say the request is not clean, it is just
  // not refused yet.
  const lastCheck = items.reduce(
    (acc, it, i) => (it.kind !== "skip" && it.stage.refuses ? i : acc), -1);

  let x = 10;
  let prev: string[] = [];
  // What could still be configured before the next stage.
  let gap: FlowStage[] | null = null;
  // Where the proxies meet, if there are any.
  let join: GNode | null = null;

  items.forEach((it, n) => {
    if (it.kind === "skip") {
      gap = it.stages;
      return;
    }
    const id = `stage:${it.stage.id}`;
    nodes.push({ id, x, y: 10, w: SW, h: SH, anchor: SA, port: SP,
      body: stageBody(it.stage) });
    const onJoin = gap && join && prev.length === 1 && prev[0] === join.id;
    if (onJoin && gap && join) join.body = addBody(`g:${it.stage.id}`, gap);
    prev.forEach((q, k) => edges.push({
      from: q, to: id, flow: [...carry], raw: carry.includes("raw"),
      // One control per gap: on the meeting point when the proxies
      // have just converged, otherwise on the first line in.
      ...(gap && !onJoin && k === 0 ? { at: addBody(`g:${it.stage.id}`, gap) } : {}),
    }));
    gap = null;
    join = null;
    // Where a stage turns traffic away, that outcome hangs below it
    // on a dashed red line with its own flow.
    // Learning hangs ABOVE, because it is not something that happens
    // to the request: nothing is refused and nothing is held up, a
    // copy of what was seen goes into the model being built. Below is
    // where outcomes live.
    if (it.stage.learning) {
      const lid = `learn:${it.stage.id}`;
      nodes.push({ id: lid, x: x + SW / 2 - 134, y: 10 + DISC + 43 + 24 + 34, w: 104, h: 24,
        body: learnBody() });
      edges.push({ from: id, to: lid, tone: "learn", drop: true, flow: ["learning"] });
    }
    if (it.stage.refuses) {
      const rid = `refuse:${it.stage.id}`;
      nodes.push({ id: rid, x: x + SW / 2 - 14, y: 10 + DISC + 43, w: 126, h: 24,
        body: refuseBody(it.stage.refuses) });
      edges.push({ from: id, to: rid, tone: "crit", drop: true, flow: ["bad"] });
    }
    // Passing a stage changes what carries on from it.
    if (live(it.stage)) {
      const to = NARROWS[it.stage.id];
      if (to) carry = carry.map((f) =>
        (f === "bad" || f === "screened") && to ? to : f);
      // Inspection is the last word: it either stops the attack or
      // it does not, and after it a surviving request is clean.
      if (it.stage.id === "waf") {
        if (it.stage.refuses) carry = carry.filter((f) =>
          f !== "bad" && f !== "screened" && f !== "allowed");
      }
    }
    if (n >= lastCheck) carry = carry.map((f) => (f === "raw" ? "clean" : f));

    prev = [id];
    x += SW + GAP;

    // The proxies that answer for this name, in their own column
    // right after the internet. Each runs the whole path to its
    // right, so everything downstream is fed by all of them.
    // Only when there is more than one. A fleet of one is every
    // installation on its first day, and a column headed "local ·
    // PRIMARY" with a join dot after it said nothing: there is
    // nothing to choose between, and this diagram is about what
    // happens to a request, not what the deployment is called. The
    // moment a second frontend exists the choice is real, and so is
    // the column.
    if (it.stage.id === "internet" && (flow.frontends?.length ?? 0) > 1) {
      const cy = 10 + DISC;
      const top = cy - ((flow.frontends.length - 1) * PITCH) / 2 - DISC;
      const fes = flow.frontends.map((fr, m) => {
        const fid = `fe:${m}`;
        nodes.push({ id: fid, x, y: top + m * PITCH, w: BW, h: BH,
          anchor: DISC / BH, port: SP, body: frontBody(fr) });
        edges.push({ from: id, to: fid, flow: ["raw", "bad"], raw: true,
          dead: fr.state === "down" });
        return fid;
      });
      x += BW + GAP;
      join = { id: "join:fe", x, y: cy - 11, w: 22, h: 22, body: <span className="fjoin" /> };
      nodes.push(join);
      fes.forEach((f) => edges.push({ from: f, to: "join:fe", flow: ["raw", "bad"], raw: true }));
      prev = ["join:fe"];
      x += 22 + GAP;
    }
  });

  const pool = nodes.find((n) => n.id === "stage:pool");
  const rowsFor = (k: number) => Math.max(SH, k * PITCH - (PITCH - BH));



  // The pool's own backends, fanned to its right.
  if (pool && flow.backends.length) {
    const cx = pool.y + DISC;
    const top = cx - ((flow.backends.length - 1) * PITCH) / 2 - DISC;
    flow.backends.forEach((b, i) => {
      const id = `be:${i}`;
      nodes.push({ id, x: pool.x + SW + FANX, y: top + i * PITCH, w: BW, h: BH,
        anchor: DISC / BH, port: SP, body: backendBody(b) });
      edges.push({ from: "stage:pool", to: id, flow: [...carry],
        dead: b.state === "down" || b.state === "passive" });
    });
  }

  // Routes, below, each with the backends only it reaches.
  const col = pool ? pool.x + SW + FANX : 30;
  let y = Math.max(...nodes.map((n) => n.y + n.h)) + 16;
  flow.routes.forEach((r, i) => {
    const id = `route:${i}`;
    const tall = rowsFor(r.backends.length);
    nodes.push({ id, x: col, y: y + (tall - SH) / 2, w: SW, h: SH, anchor: SA, port: SP,
      body: routeBody(r, () => { onDock?.(); onEdit("routes"); },
        () => setPicked({
          id: `route:${i}`, label: r.path, state: "active",
          detail: `${r.match === "exact" ? "exact match"
            : r.match === "regex" ? "regular expression" : "prefix"} — `
            + `${r.backends.length} backend${r.backends.length === 1 ? "" : "s"} of its own`,
          note: "A request matching this path never reaches the backend router.",
        } as FlowStage)) });
    if (pool) edges.push({ from: "stage:pool", to: id, flow: [...carry] });
    const top = y + (tall - SH) / 2 + DISC
      - ((r.backends.length - 1) * PITCH) / 2 - DISC;
    r.backends.forEach((b, m) => {
      const bid = `rbe:${i}:${m}`;
      nodes.push({ id: bid, x: col + SW + FANX, y: top + m * PITCH, w: BW, h: BH,
        anchor: DISC / BH, port: SP, body: backendBody(b) });
      edges.push({ from: id, to: bid, flow: [...carry],
        dead: b.state === "down" || b.state === "passive" });
    });
    y += tall + 8;
  });

  // Nothing may sit above the top edge: a fan centred on a disc 21px
  // down goes negative as soon as it has three members.
  const lift = Math.min(0, ...nodes.map((k) => k.y)) - 10;
  if (lift < 0) nodes.forEach((k) => { k.y -= lift; });
  const shift = Math.min(0, ...nodes.map((k) => k.x)) - 10;
  if (shift < 0) nodes.forEach((k) => { k.x -= shift; });

  const g = { nodes, edges };

  return (
    <>
      {!docked && <div className="mscrim" onClick={onClose} />}
      <div ref={box} className={`fmap ${docked ? "docked" : "overlay"}`}
        role={docked ? "region" : "dialog"} aria-modal={docked ? undefined : true}
        aria-label="How a request reaches this site">
        <header className="fmhead">
          <div>
            <h3>How a request reaches {flow.host}</h3>
            {!docked && (
              <p>Left to right, in the order the configuration applies. Select a stage to see
                 what it does and jump to its setting.</p>)}
          </div>
          <MoveGrip {...grip} />
          <button className="iconbtn" onClick={onClose} aria-label="Close">✕</button>
        </header>

        <div className="fmbody">
          <FlowGraph host={hostID} nodes={g.nodes} edges={g.edges}
            onBlank={() => { setPicked(null); setOpenGap(null); }} />
        </div>

        <footer className="fmfoot">
          {picked ? (
            <div className="fmsel">
              <div>
                <b>{picked.label}</b>
                <div className="d">{picked.detail}</div>
                {picked.note && <div className="n">{picked.note}</div>}
                {picked.refuses && (
                  <div className="r">A request stopped here is answered <b>{picked.refuses}</b> and
                    never reaches anything further along.</div>)}
              </div>
            </div>
          ) : (
            null
          )}
        </footer>
      </div>
    </>
  );
}
