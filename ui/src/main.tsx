import { StrictMode, useCallback, useEffect, useRef, useState } from "react";
import { AddressDrawer } from "./AddressCard";
import { createRoot } from "react-dom/client";
import { Lockup } from "./brand";
import { AuthScreen, ChangePassword, type AuthState } from "./auth";
import { getTheme, setTheme, effective, onSystemChange, type Theme } from "./theme";
import { Pill, Sec, Kpi, Loading, LineChart } from "./ui";
import { Hosts, Certificates, AccessLists, Fleet, Revisions, Profiles, AuditLog } from "./screens";
import { HostEditor } from "./HostEditor";
import { usePlan, ApplyPreview } from "./ApplyPlan";
import { Toasts, type Toast } from "./Toasts";
import { NavIcon } from "./NavIcons";
import { NewHost } from "./NewHost";
import { Statistics } from "./Stats";
import { AccountScreen } from "./Profile";
import { Users } from "./Users";
import { Tenants } from "./Tenants";
import { NewActionProvider, NewBar } from "./NewAction";
import { DirtyProvider, useDirty } from "./Dirty";
import { AskProvider } from "./Ask";
import { Boundary } from "./Boundary";
import { NewBuild } from "./NewBuild";
import { setNotifySink, setStandingSink, standing } from "./Toasts";
import { StatusBar } from "./StatusBar";
import { Blocklists } from "./Blocklists";
import { Alerts } from "./Alerts";
import { GeoIPScreen } from "./GeoIP";
import { LiveAttacks } from "./LiveAttacks";
import { Backups } from "./Backups";
import { FlowMap } from "./FlowMap";
import { PresenceProvider, PresenceBar, usePresence } from "./Presence";
import { EventSources } from "./EventSources";
import { Presets } from "./Presets";
import { CSLists } from "./CSLists";
import { SiteDetail } from "./SiteDetail";
import { SettingsScreen } from "./Settings";
import { Attacks } from "./Attacks";
import { Exceptions } from "./Exceptions";
import { CacheScreen } from "./Cache";
import { Uptime } from "./Uptime";
import { Unblock } from "./Unblock";
import { About } from "./About";
import { onNotice, onConnection } from "./live";
import { CrowdSec, ManualBans } from "./CrowdSec";
import { Redirects, Streams } from "./Routing";
import {
  get, patch, del, Unauthorized, whenSignedOut, actOrg, actingOrg,
  type Host, type Cert, type AccessList, type Node, type Revision, type Profile, type Audit, type Dash,
  type Capacity, type Protection, type HostHealth, type Me,
  whoAmI,
} from "./api";

type ApplyNode = { node: string; stage: string; ok: boolean; output: string; rolled_back_to?: number; duration_ms: number };
type ApplyResult = { revision: number; sha256: string; ok: boolean; state: string; nodes: ApplyNode[]; message?: string };

const NAV = [
  { group: "Overview", tone: "ov", items: [
    { id: "dashboard", label: "Dashboard" },
    { id: "statistics", label: "Statistics" }] },
  { group: "Hosts", tone: "ho", items: [
    { id: "hosts", label: "Proxy hosts" },
    { id: "certificates", label: "Certificates" },
    { id: "access", label: "Access lists" },
    { id: "redirects", label: "Redirections" },
    { id: "streams", label: "Streams" },
    { id: "cache", label: "Cache" }] },
  { group: "Security", tone: "se", items: [
    { id: "profiles", label: "WAF profiles" },
    { id: "attacks", label: "Attacks" },
    { id: "live", label: "Attack map" },
    { id: "exceptions", label: "Exceptions" },
    { id: "crowdsec", label: "CrowdSec" },
    { id: "lists", label: "Blocklists" },
    { id: "geoip", label: "GeoIP" },
    { id: "unblock", label: "Unblock requests" }] },
  { group: "Tenancy", tone: "te", items: [
    { id: "users", label: "Users" },
    { id: "tenants", label: "Tenants", platform: true }] },
  { group: "Infrastructure", tone: "in", items: [
    { id: "alerts", label: "Alerts" },
    { id: "backups", label: "Backups" },
    { id: "settings", label: "Settings" },
    { id: "fleet", label: "Fleet" },
    { id: "uptime", label: "Uptime" },
    { id: "revisions", label: "Revisions" },
    { id: "audit", label: "Audit log" },
    { id: "about", label: "About" }] },
];

/** What each screen is for, in a sentence or two.
 *
 *  The eyebrow above the title is a label; this is the explanation. It
 *  can be turned off wholesale in Settings, because it is useful once
 *  and then in the way — and the same preference hides the inline
 *  hints inside the drawers, which have the same problem. */
const INTRO: Record<string, string> = {
  about: "What this installation is running, where it came from, and what it is made of — versions, licences and the health of the pieces underneath.",
  users: "Who can sign in to this tenant, and what each of them may change. An owner administers the tenant and its users; read-write covers day-to-day configuration; read-only sees everything and changes nothing.",
  tenants: "Every tenant on this installation, each with its own sites, certificates, protection, alerts and users. What they share is the machinery underneath, and only a platform owner changes that.",
  dashboard: "What is wrong across the fleet right now, and nothing else. If this screen is quiet, nothing needs you.",
  statistics: "Numbers that cut across sites: which backend is slowest and how many sites it would take with it, which certificate is oldest, whether the cache is earning its memory, and what the proxies themselves are costing.",
  hosts: "Every site this fleet serves. A row says whether it is protected, whether its backend answers, whether its name resolves here, and whether its certificate is near expiry. Open one for the detail.",
  certificates: "TLS material: what has been issued, when it expires, and which sites use it. A requested certificate renews on its own at two thirds of its lifetime, or earlier if the CA asks.",
  access: "Named sets of address rules and passwords. Attach one to a site from that site's Access tab; a list on its own does nothing.",
  redirects: "Names that send a visitor somewhere else instead of proxying them. Useful for retired domains and for pointing a bare name at a www one.",
  streams: "Raw TCP and UDP forwarding, for things that are not HTTP. These are not inspected: the WAF cannot read a protocol it does not understand.",
  profiles: "Protection settings defined once and attached to many sites. Changing a profile changes every site using it, and the editor shows which before saving.",
  attacks: "What was tried against these sites and whether it was stopped. Paste an incident id from a refusal page into the search to find the exact request.",
  exceptions: "Where protection is deliberately narrowed, by parameter, URL or source. Every exception is a hole you chose; this screen is the list of them.",
  crowdsec: "Reputation: addresses banned for behaviour seen here or reported across the CrowdSec network. Checked before the WAF, so a banned address never reaches it.",
  fleet: "The proxies themselves — whether each is reachable, what it is actually running, and what it is costing in CPU, memory and disk.",
  uptime: "Whether each site has been answering, and the windows when it was not. The public status page, if enabled, is built from this.",
  cache: "Shared cache profiles. A profile is the switch: attach one to a site and it is cached. A cached hit is still inspected, because the WAF runs before the cache.",
  revisions: "Every configuration that has been applied, what it changed, and what each proxy said while taking it. Open one for the full per-node transcript.",
  audit: "Who did what, and with which token. Kept whether or not the change reached a proxy.",
  profile: "Your own name, email and phone, your password, and the two ways to make a stolen password useless on its own: an authenticator app and a passkey.",
  alerts: "Where this installation tells you something is wrong: by email, Telegram or a webhook. Each destination chooses which alerts it wants, and can be tested before you need it.",
  backups: "An encrypted dump of everything this panel holds — hosts, certificates, keys, credentials. Scheduled here; restored with a command, because it replaces the lot.",
  lists: "Address lists this panel maintains itself, separate from CrowdSec's own. Each says where it came from and when it was last pulled.",
  geoip: "The database that turns an address into a country. Country rules refuse to apply without one, and the attack map cannot place anything.",
  live: "Attacks as they arrive, and where in the world they come from. The feed is pushed as each one is recorded, not polled, so it scrolls the way a log does.",
  settings: "Fleet-wide settings: the allowlist, trusted proxies, mail, GeoIP and where the proxies are.",
  unblock: "Requests from people who believe they were banned in error. Granting one lifts the ban.",
  notifications: "Where alerts go: webhooks with HMAC signing, or email over SMTP.",
};

// The hash is user input, and it was trusted twice over: it became the
// route, and the route became the heading when no title matched. So
// #settings/../../etc/password put "settings/../../etc/password" at the
// top of the panel in the product's own voice. React escapes it, so it
// was never script -- but a page that will print whatever a link tells
// it to is a page that can be made to say anything, and the address bar
// is the one part of a URL people check.
//
// A screen or the dashboard. Nothing else gets through.
function screenOrDashboard(raw: string): string {
  const r = (raw || "").split("?")[0];
  return Object.prototype.hasOwnProperty.call(TITLES, r) ? r : "dashboard";
}

const TITLES: Record<string, [string, string]> = {
  users: ["Who may sign in to this tenant", "Users"],
  tenants: ["Separate customers on one installation", "Tenants"],
  statistics: ["Numbers across the fleet", "Statistics"],
  alerts: ["Who hears about it", "Alerts"],
  lists: ["Addresses refused at the door", "Blocklists"],
  geoip: ["Which country an address is in", "GeoIP"],
  live: ["Where attacks come from, as they happen", "Attack map"],
  backups: ["The whole control plane, encrypted", "Backups"],
  profile: ["Your own details and sign-in", "Your account"],
  dashboard: ["What needs attention", "Dashboard"],
  hosts: ["Sites this fleet serves", "Proxy hosts"],
  certificates: ["TLS material and expiry", "Certificates"],
  access: ["Who may reach a host", "Access lists"],
  redirects: ["Names that send visitors elsewhere", "Redirections"],
  streams: ["Raw TCP and UDP forwarding", "Streams"],
  profiles: ["Shared protection settings", "WAF profiles"],
  attacks: ["What was tried, and whether it was stopped", "Attacks"],
  exceptions: ["Where protection is deliberately narrowed", "Exceptions"],
  crowdsec: ["Reputation and behavioural banning", "CrowdSec"],
  fleet: ["Nodes serving traffic", "Fleet"],
  revisions: ["Every configuration rollout", "Revisions"],
  audit: ["Who changed what", "Audit log"],
  settings: ["Allowlist, trusted proxies and GeoIP", "Settings"],
  cache: ["What a proxy may serve from memory", "Cache"],
  uptime: ["Whether sites answered, and when they did not", "Uptime"],
  unblock: ["Visitors asking to be let back in", "Unblock requests"],
  about: ["This build, and what it is made of", "About"],
};

/* Global search. Keyboard-first because the people who use it most are the
   ones who already know what they are looking for: / to open, arrows to
   move, Enter to go. */
function Search({ onGo }: {
  onGo: (route: string, hostID?: number) => void;
}) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);

  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const typing = t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable);
      if (e.key === "/" && !typing) { e.preventDefault(); setOpen(true); }
      if (e.key === "Escape") setOpen(false);
    };
    addEventListener("keydown", k);
    return () => removeEventListener("keydown", k);
  }, []);

  // Asked of the server, not of whatever this screen happens to have
  // loaded. The browser-side version found hosts and certificates and
  // quietly missed redirections, streams, exceptions and the rest —
  // and an empty result from a partial search reads as "not there".
  type Hit = { label: string; sub: string; kind: string; route: string; host_id?: number };
  const [hits, setHits] = useState<Hit[]>([]);
  useEffect(() => {
    const needle = q.trim();
    if (needle.length < 2) { setHits([]); return; }
    let live = true;
    // Debounced: otherwise it is a query per keystroke.
    const t = setTimeout(() => {
      get<Hit[]>(`/search?q=${encodeURIComponent(needle)}`)
        .then((r) => { if (live) setHits(r); })
        .catch(() => { if (live) setHits([]); });
    }, 160);
    return () => { live = false; clearTimeout(t); };
  }, [q]);

  if (!open) {
    return (
      <button className="iconbtn" title="Search everything  (press /)" aria-label="Search"
        onClick={() => setOpen(true)}>
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8"
          strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="7" cy="7" r="4.6" /><path d="M10.4 10.4 14 14" />
        </svg>
      </button>
    );
  }

  const go = (h: Hit) => {
    setOpen(false); setQ("");
    onGo(h.route, h.host_id);
  };

  return (
    <>
      <div className="dscrim" onClick={() => setOpen(false)} />
      <div style={{ position: "fixed", top: "12vh", left: "50%", transform: "translateX(-50%)",
                    width: "min(620px, 92vw)", zIndex: 82 }}>
        <div className="card" style={{ padding: 0, overflow: "hidden", boxShadow: "var(--shadow)" }}>
          <input className="inp" autoFocus value={q}
            onChange={(e) => { setQ(e.target.value); setSel(0); }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(s + 1, hits.length - 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
              if (e.key === "Enter" && hits[sel]) go(hits[sel]);
            }}
            placeholder="A domain, a backend, a path, a certificate, a port, an address…"
            style={{ border: 0, borderRadius: 0, fontSize: 15.5, padding: "15px 17px" }} />
          {q.trim().length >= 2 && hits.length === 0 && (
            <div className="empty" style={{ padding: "22px 18px" }}>Nothing matches.</div>
          )}
          {hits.slice(0, 8).map((h, i) => (
            <button key={i} onClick={() => go(h)}
              onMouseEnter={() => setSel(i)}
              style={{ display: "flex", alignItems: "center", gap: 11, width: "100%",
                       textAlign: "left", border: 0, cursor: "pointer", padding: "10px 17px",
                       borderTop: "1px solid var(--rule)", color: "var(--ink)",
                       background: i === sel ? "var(--raise)" : "var(--card)" }}>
              <span className="mono" style={{ fontSize: 9.5, color: "var(--dim)", width: 76 }}>{h.kind}</span>
              <span style={{ minWidth: 0, flex: 1 }}>
                <div style={{ fontWeight: 600, fontSize: 13.5 }}>{h.label}</div>
                <div className="sec" style={{ fontFamily: "var(--mono)", fontSize: 11 }}>{h.sub}</div>
              </span>
            </button>
          ))}
        </div>
      </div>
    </>
  );
}

function ThemeButton() {
  const [t, setT] = useState<Theme>(getTheme());
  const [, force] = useState(0);
  useEffect(() => onSystemChange(() => force((n) => n + 1)), []);
  const eff = effective(t);
  return (
    <button className="iconbtn"
      title={t === "auto" ? `Following the system — currently ${eff}` : `Always ${t}`}
      aria-label="Switch between day and night"
      onClick={() => {
        const next: Theme = t === "auto" ? "light" : t === "light" ? "dark" : "auto";
        setTheme(next); setT(next);
      }}>
      {t === "auto" ? "◐" : eff === "dark" ? "☾" : "☀"}
    </button>
  );
}

function Dashboard({ d, nodes, protection, health, go }: {
  d: Dash | null; nodes: Node[]; protection: Protection[]; health: HostHealth[];
  go: (r: string) => void }) {
  const mismatched = protection.filter((p) => !p.agrees && !p.unknown);
  if (!d) return <div className="grid g4">{[0, 1, 2, 3].map((i) => (
    <div key={i} className="card"><div className="sk" style={{ width: "52%" }} />
      <div className="sk" style={{ width: "72%", marginTop: 12, height: 22 }} /></div>))}</div>;
  const drifted = nodes.reduce((a, n) => a + (n.drifted || 0), 0);
  const down = health.filter((h) => h.backend_ok === false).length;
  const dnsWrong = health.filter((h) => ["elsewhere", "partial"].includes(h.dns_state)).length;
  return (<>
    <div className="grid g4">
      <Kpi k="proxy hosts" v={d.hosts} s={`${d.hosts_enabled} enabled`} tone="info" />
      <Kpi k="blocking" v={d.protected} s={`${d.detecting} detecting only`} tone={d.protected ? "ok" : "warn"} />
      <Kpi k="unprotected" v={d.unprotected}
        s={d.unprotected ? "enabled, inspecting nothing" : "every enabled host is inspected"}
        tone={d.unprotected ? "crit" : "ok"} />
      <Kpi k="fleet" v={`${nodes.filter((n) => n.reachable).length}/${nodes.length}`} s="proxies reachable"
        tone={nodes.length && nodes.every((n) => n.reachable) ? "ok" : "warn"} />
      {drifted > 0 && (
        <Kpi k="changed on a node" v={drifted} s="configuration nobody here wrote" tone="crit" />
      )}
      {down > 0 && (
        <Kpi k="backend down" v={down} s="nothing answering upstream" tone="crit" />
      )}
      {dnsWrong > 0 && (
        <Kpi k="dns points away" v={dnsWrong} s="some or all records miss this fleet" tone="warn" />
      )}
      {mismatched.length > 0 && (
        <Kpi k="not what it says" v={mismatched.length}
          s="protection differs from the setting" tone="crit" />
      )}
    </div>
    <div className="grid g2" style={{ marginTop: 13 }}>
      <div>
        <Sec t="Needs attention" />
        <div className="watch">
          {d.watch.map((w) => (
            <button key={w.key} onClick={() => go(w.key.startsWith("certs") ? "certificates" : "hosts")}>
              <span className={`n ${w.tone}`}>{w.count}</span><span className="l">{w.label}</span>
            </button>))}
        </div>
        <p className="note">Every row is a filter, not a statistic. A count you cannot click is a count you
        cannot act on.</p>
      </div>
        <div>
          <Sec t="How the fleet is protected" />
          <ProfileMix profiles={d.profiles} />
        </div>
      </div>

      <FleetTrend />

    <Sec t="Other host types" />
    <div className="grid g4">
      <Kpi k="redirections" v={d.redirections} s="301 / 302 hosts" />
      <Kpi k="404 hosts" v={d.dead_hosts} s="dead hosts" />
      <Kpi k="streams" v={d.streams} s="TCP / UDP" />
      <Kpi k="access lists" v={d.access_lists} s="basic auth + address rules" />
    </div>
  </>);
}

function Shell({ onSignedOut }: { onSignedOut: () => void }) {
  const [route, setRoute] = useState(screenOrDashboard(location.hash.slice(1)));
  // The router effect runs once, so it reads these through refs
  // rather than closing over a stale route and a stale guard.
  const routeRef = useRef(route);
  routeRef.current = route;
  const guardRef = useRef<(go: () => void, stay: () => void) => void>((go) => go());
  const { guard: guardNav } = useDirty();
  guardRef.current = guardNav as any;
  const [open, setOpen] = useState(false);
  const [me, setMe] = useState<Me | null>(null);
  const [dash, setDash] = useState<Dash | null>(null);
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [certs, setCerts] = useState<Cert[] | null>(null);
  const [lists, setLists] = useState<AccessList[] | null>(null);
  const [nodes, setNodes] = useState<Node[] | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [capacity, setCapacity] = useState<Capacity[]>([]);
  const [protection, setProtection] = useState<Protection[]>([]);
  const [health, setHealth] = useState<HostHealth[]>([]);
  const [busy, setBusy] = useState(false);
  const [applying, setApplying] = useState(false);
  const [live, setLive] = useState(false);
  // What another operator did while this screen was open. Shown rather
  // than applied silently: the person looking at this needs to know the
  // thing they are reading may no longer be what is running.
  // Transient notices live above the page, not in it.
  const [toasts, setToasts] = useState<Toast[]>([]);
  const toastID = useRef(0);
  const notify = useCallback((tone: Toast["tone"], text: string, href?: string) => {
    const id = ++toastID.current;
    setToasts((xs) => [...xs.slice(-2), { id, tone, text, href, hold: tone === "err" }]);
  }, []);
  // A standing notice replaces the one with the same key rather than
  // stacking, and is withdrawn by raising it with no text.
  const standingFn = useCallback((key: string, tone: Toast["tone"], text: string) => {
    setToasts((xs) => {
      const rest = xs.filter((x) => x.key !== key);
      if (!text) return rest;
      const id = ++toastID.current;
      return [...rest, { id, key, tone, text, keep: true }];
    });
  }, []);

  const refreshRef = useRef<(() => void) | null>(null);
  const [conflicts, setConflicts] = useState<{ domain: string; host_ids: number[] }[]>([]);
  // "Is there anything to apply?" is a question for the SERVER, not a flag
  // this screen sets when it thinks something happened. The flag version
  // was set by any refresh, so the button stayed lit with nothing
  // outstanding and pressing it produced an empty revision.
  const [planTick, setPlanTick] = useState(0);
  // The request-path diagram lives here, not in the hosts screen, so it
  // can stay on screen while its settings are being changed.
  const [mapHost, setMapHost] = useState<Host | null>(null);
  // Leaving the hosts screen closes the diagram: it describes one
  // site, and left open over Certificates or Settings it is a window
  // onto something nobody is looking at.
  useEffect(() => {
    if (route !== "hosts" && mapHost) setMapHost(null);
  }, [route]);
  // Which site the attack map opens on, when it was reached by
  // clicking that site’s attack count.
  const [liveHost, setLiveHost] = useState("all");
  const [mapDocked, setMapDocked] = useState(true);
  // Seconds left on a trial apply, counted down here so the bar is
  // honest about how long is left rather than saying "soon".
  const [trialLeft, setTrialLeft] = useState(0);
  const [trialTotal, setTrialTotal] = useState(0);
  const plan = usePlan(planTick);
  const pending = plan?.pending ?? false;
  const [preview, setPreview] = useState(false);
  const [routeQuery, setRouteQuery] = useState("");
  // A per-viewer display preference, so it belongs in this browser
  // rather than in the tenant's settings: two people sharing an
  // account should not switch each other's explanations off.
  const [tips, setTips] = useState(() => {
    try { return localStorage.getItem("rpm.tips") !== "off"; } catch { return true; }
  });
  useEffect(() => {
    try { localStorage.setItem("rpm.tips", tips ? "on" : "off"); } catch { /* private window */ }
    document.body.classList.toggle("no-tips", !tips);
  }, [tips]);
  const [editing, setEditing] = useState<number | "new" | null>(null);
  const [viewing, setViewing] = useState<number | null>(null);
  // The flow map can open a host straight at the setting it is about.
  const [editTab, setEditTab] = useState<string | null>(null);

  useEffect(() => {
    // Navigating away closes whatever is open over the page. A detail
    // pane left standing while the list behind it becomes another
    // screen is showing a host that is no longer part of the view.
    const h = () => {
      const raw = screenOrDashboard(location.hash.slice(1));
      const [r, qs] = raw.split("?");
      const go = () => {
        setRoute(r || "dashboard");
        setRouteQuery(new URLSearchParams(qs || "").get("q") ?? "");
        setOpen(false); setViewing(null); setEditing(null); setPreview(false);
      };
      // The hash is already the new one, so staying means putting it
      // back — otherwise the address bar and the screen disagree.
      const here = routeRef.current;
      guardRef.current(go, () => { if (here) location.hash = here; });
    };
    addEventListener("hashchange", h);
    return () => removeEventListener("hashchange", h);
  }, []);

  const guard = (e: unknown) => {
    if (e instanceof Unauthorized) { onSignedOut(); return; }
    const m = e instanceof Error ? e.message : String(e);
    console.error("[rpm]", e);
    notify("err", m);
  };

  // Live notices. A nudge to refetch, not a data feed: a busy fleet emits
  // thousands of events a minute and no screen can use them.
  useEffect(() => onConnection(setLive), []);
  useEffect(() => onNotice((n) => {
    if (n.kind === "apply") {
      const st = n.payload?.state;
      // Logged either way; only a failure is worth interrupting for.
      // "Revision 162 was applied elsewhere" is housekeeping, and it
      // was being shown as a card that pushed the page down.
      console.info("[rpm] apply elsewhere:", n.payload);
      if (st === "failed") notify("err", "An apply failed in another window.", "#revisions");
      refreshRef.current?.();
    } else if (n.kind === "hosts") {
      console.info("[rpm] host changed elsewhere");
      refreshRef.current?.();
    }
  }), []);

  // Who is signed in. Fetched once and kept out of refresh(): it does
  // not change while the panel is open, and a failure here must not
  // make the dashboard look broken.
  useEffect(() => {
    whoAmI().then(setMe).catch(() => {
      if (actingOrg()) {
        actOrg("");
        whoAmI().then(setMe).catch(() => setMe(null));
        return;
      }
      setMe(null);
    });
  }, []);

  const refresh = useCallback(async () => {
    try {
      const [d, h, n, p, c, l] = await Promise.all([
        get<Dash>("/dashboard"), get<Host[]>("/hosts"), get<Node[]>("/nodes"),
        get<Profile[]>("/waf-profiles"),
        get<Cert[]>("/certificates"), get<AccessList[]>("/access-lists"),
      ]);
      setCapacity(await get<Capacity[]>("/capacity"));
      setConflicts(await get<{ domain: string; host_ids: number[] }[]>("/conflicts").catch(() => []));
      setProtection(await get<Protection[]>("/protection"));
      setHealth(await get<HostHealth[]>("/health-checks"));
      setDash(d); setHosts(h); setNodes(n);
      setProfiles(p); setCerts(c); setLists(l);
    } catch (e) { guard(e); }
  }, [onSignedOut]);
  useEffect(() => { refreshRef.current = refresh; }, [refresh]);

  // Any call anywhere that meets a dead session sends us back to the
  // sign-in screen, not just the ones whose caller remembered to check.
  useEffect(() => { setNotifySink(notify); return () => setNotifySink(null); }, [notify]);
  useEffect(() => { setStandingSink(standingFn); return () => setStandingSink(null); }, [standingFn]);
  // Two hosts on one name stays true until somebody fixes it, so it
  // is a standing notice rather than a block in the page: nginx
  // serves the first and silently ignores the rest, which is exactly
  // the kind of thing that must not be somewhere you can scroll past.
  useEffect(() => {
    standing("conflicts", "err", conflicts.length
      ? "Two hosts claim the same name — "
        + conflicts.map((c) => `${c.domain} (hosts ${c.host_ids.join(" and ")})`).join("; ")
        + ". nginx serves the first and silently ignores the rest, so the others look "
        + "configured, report healthy, and never serve a request. Disable or rename one."
      : "");
  }, [conflicts]);

  // Tell the others what is open here. An editor is a claim; merely
  // looking at a list is not, or everyone would appear to be editing
  // everything.
  const { claim } = usePresence();
  useEffect(() => {
    if (editing === "new") { claim({ kind: "host", id: "new", label: "a new proxy host", editing: true }); }
    else if (typeof editing === "number") {
      const h = (hosts ?? []).find((x) => x.id === editing);
      claim({ kind: "host", id: String(editing), label: h?.domains[0] ?? `host ${editing}`, editing: true });
    } else { claim(null); }
  }, [editing, hosts]);

  useEffect(() => {
    if (trialLeft <= 0) return;
    const t = setInterval(() => setTrialLeft((v) => (v > 0 ? v - 1 : 0)), 1000);
    return () => clearInterval(t);
  }, [trialLeft > 0]);

  // The page shifts down while a trial runs, so the bar sits above
  // the header rather than over it.
  useEffect(() => {
    document.body.classList.toggle("trialing", trialLeft > 0);
  }, [trialLeft > 0]);

  // The countdown comes from the server: a sleeping tab would otherwise
  // show time remaining on a trial that expired minutes ago.
  useEffect(() => {
    if (trialLeft <= 0) return;
    const t = setInterval(async () => {
      try {
        const r = await get<{ armed: boolean; trial?: { seconds_left: number } }>("/apply/trial");
        if (!r.armed) {
          setTrialLeft(0);
          notify("info", "The trial ended and the previous configuration is back.");
          setPlanTick((v) => v + 1); refresh();
          return;
        }
        {
          const left = r.trial?.seconds_left ?? 0;
          setTrialLeft(left);
          setTrialTotal((t) => Math.max(t, left));
        }
      } catch { /* a blip should not cancel the countdown */ }
    }, 3000);
    return () => clearInterval(t);
  }, [trialLeft > 0]);

  // A trial may already be running when this screen loads.
  useEffect(() => {
    get<{ armed: boolean; trial?: { seconds_left: number } }>("/apply/trial")
      .then((r) => { if (r.armed) setTrialLeft(r.trial?.seconds_left ?? 0); })
      .catch(() => {});
  }, []);

  useEffect(() => whenSignedOut(() => {
    console.info("[rpm] session expired");
    onSignedOut();
  }), [onSignedOut]);

  useEffect(() => { refresh(); const t = setInterval(refresh, 15000); return () => clearInterval(t); }, [refresh]);

  const touched = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    try { await fn(); await refresh(); setPlanTick((t) => t + 1); }
    catch (e) { guard(e); } finally { setBusy(false); }
  };

  const apply = async (message: string, trialSeconds = 0) => {
    setApplying(true);
    try {
      const res = await (await import("./api")).post<ApplyResult>("/apply",
        trialSeconds ? { message, trial_seconds: trialSeconds } : { message });
      setPreview(false);
      console.info("[rpm] apply:", res);
      if ((res as any).skipped) {
        notify("info", "Nothing to apply — every node already matches.");
      } else if (res.ok && trialSeconds) {
        setTrialLeft(trialSeconds);
        notify("info", `Applied on trial. It reverts in ${trialSeconds}s unless you keep it.`);
      } else if (res.ok) {
        const n = res.nodes?.length ?? 0;
        // nginx has the configuration the moment this returns. The WAF does
        // not: the inspection engine reloads its policy on its own schedule,
        // and a mode change takes roughly half a minute to be enforced. Said
        // here because the alternative is an operator switching a host to
        // prevent, testing it immediately, seeing the attack go through, and
        // concluding the WAF does not work -- which is exactly what happened
        // to the person who built it.
        notify("ok", `Revision ${res.revision} is live on ${n} node${n === 1 ? "" : "s"}. Protection changes take about a minute to be enforced.`, "#revisions");
      } else {
        notify("err", `Revision ${res.revision} failed. ${res.message ?? ""} Nothing was activated.`, "#revisions");
      }
      setPlanTick((t) => t + 1);
      await refresh();
    } catch (e) { guard(e); } finally { setApplying(false); }
  };

  const signOut = async () => {
    try { await (await import("./api")).post("/auth/logout", {}); } catch { /* already gone */ }
    actOrg("");
    onSignedOut();
  };

  // From the menu, not from a second list: a screen missing from that
  // list showed its route id in lower case, which is how "cache"
  // happened. The eyebrow stays — it says what the screen is for, and
  // the menu has no room for that.
  const navItem = NAV.flatMap((g) => g.items.map((it) => ({ ...it, tone: g.tone })))
    .find((it) => it.id === route);
  const eyebrow = TITLES[route]?.[0] ?? "";
  const title = navItem?.label ?? TITLES[route]?.[1] ?? "Dashboard";
  const unprotected = dash?.unprotected ?? 0;

  return (
    <div className="shell">
      <nav className={`nav${open ? " open" : ""}`}>
        <div className="brand"><Lockup size={30} /></div>
        <div className="scroll">
          {NAV.filter((g) =>
            g.items.some((it) => !(it as any).platform || me?.platform_admin)).map((g) => (
            <div key={g.group} className={`g-${g.tone}`}>
              <div className="grp">{g.group}</div>
              {g.items.filter((it) => !(it as any).platform || me?.platform_admin).map((it) => (
                <a key={it.id} href={`#${it.id}`} className={route === it.id ? "on" : ""}>
                  <NavIcon name={it.id} />{it.label}
                  {it.id === "hosts" && unprotected > 0 && (
                      <span className="badge" title={`${unprotected} site${unprotected === 1 ? " is" : "s are"} unprotected`}>
                        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.9"
                          strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                          <path d="M8 1.9 15 14H1z" /><path d="M8 6.3v3.4" /><path d="M8 11.6v.1" />
                        </svg>
                      </span>)}
                </a>))}
            </div>))}
        </div>
        {/* Below the work: the account, then the way out. */}
        <div className="navend">
          <a href="#profile" className={route === "profile" ? "on" : ""}>
            <NavIcon name="profile" />Your account
          </a>
          <button className="signout" onClick={signOut} title="Sign out of this session">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7"
              strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M6.2 2.3H3.4a1 1 0 0 0-1 1v9.4a1 1 0 0 0 1 1h2.8" />
              <path d="M10.4 11 13.6 8l-3.2-3" /><path d="M13.6 8H6.4" />
            </svg>
            Sign out
          </button>
        </div>
      </nav>
      <div className={`scrim${open ? " show" : ""}`} onClick={() => setOpen(false)} />

      <div className="main">
        <header className="top"><div className="topin">
          <button className="burger" onClick={() => setOpen((v) => !v)} aria-label="Menu">☰</button>
          <div style={{ minWidth: 0 }}>
            <p className="eyebrow">{eyebrow}</p>
            <h1 className={navItem ? `g-${navItem.tone}` : undefined}>
              {navItem && <span className="h1ic"><NavIcon name={route} /></span>}
              {title}
            </h1>
          </div>
          <span style={{ flex: 1 }} />
          {/* Only shown when the stream is DOWN. A green "live" badge on a
              working system is decoration; the useful signal is that this
              screen has stopped hearing about changes. */}
          {!live && <Pill k="mute" nb>not live</Pill>}
          {/* Left of the search lens, and only present when there is
              something to say. */}
          <Search
            onGo={(route, hostID) => {
              location.hash = route;
              if (hostID) setViewing(hostID);
            }} />
          {/* Whatever this screen creates, in the same place on every
              screen rather than stranded above its filter row. */}
          <PresenceBar />
          <ThemeButton />
          <button className={`btn primary${pending && !applying ? " pulse" : ""}`}
            onClick={() => setPreview(true)}
            disabled={applying || !pending}
            title={pending ? "Review what will change, then confirm"
                           : "Every node already matches this configuration"}>
            {applying ? "Applying…" : pending ? "Review and apply" : "Nothing to apply"}
          </button>
        </div></header>

        <main className="content">
          <NewBuild />
          <Boundary where={route}>
          <NewBar />
          {/* A hint, styled as one. Every screen's opening line is the same
              kind of thing as the hints beside the controls below it --
              something you read once and then stop seeing -- and it was the
              only explanatory text in the panel with a size and a rule of
              its own. A comment cannot sit beside the element inside these
              parentheses without a fragment, which is how the build broke
              the first time. */}
          {tips && INTRO[route] && (
            <p className="hint" style={{ maxWidth: "76ch", margin: "0 0 16px" }}>
              {INTRO[route]}
            </p>
          )}
          {route === "statistics" && <Statistics nodes={nodes} />}
          {route === "alerts" && <Alerts />}
          {route === "live" && <LiveAttacks initialHost={liveHost} />}
          {route === "backups" && <Backups />}
          {route === "profile" && <AccountScreen onChanged={refresh} />}
          {route === "dashboard" && <Dashboard d={dash} nodes={nodes ?? []} protection={protection} health={health} go={(r) => { location.hash = r; }} />}
          {route === "hosts" && (
            <Hosts hosts={hosts} protection={protection} health={health} busy={busy}
              onNew={() => setEditing("new")}
              onEdit={(id, tab) => { setEditing(id); setEditTab(tab ?? null); }}
              mappedID={mapHost?.id ?? null}
              onMap={(h) => { setMapDocked(true); setMapHost(h); }}
              onWatch={(id) => { setLiveHost(String(id)); setRoute("live"); }}
              onToggle={(id, v) => touched(() => patch(`/hosts/${id}`, { enabled: v }))}
              onDelete={(ids) => touched(async () => { for (const id of ids) await del(`/hosts/${id}`); })} />)}
            {/* Below the list, never above it: the diagram's height
                changes with the host -- routes, backends, how many
                proxies serve it -- and anything above it that is not a
                fixed height moves every time the selection does. While
                this is open the list is a three-row reel, which is. */}
          {mapHost && (
            <FlowMap hostID={mapHost.id} docked={mapDocked} tick={planTick}
              onDock={() => setMapDocked(true)}
              onClose={() => setMapHost(null)}
              onGo={(r) => { setMapHost(null); setRoute(r); }}
              onEdit={(tab) => { setEditing(mapHost.id); setEditTab(tab); }} />)}
          {route === "certificates" && <Certificates certs={certs} onChanged={() => touched(refresh)} />}
          {route === "access" && <AccessLists lists={lists} onChanged={() => touched(refresh)} />}
          {route === "redirects" && <Redirects onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />}
          {route === "streams" && <Streams onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />}
          {route === "attacks" && <Attacks key={routeQuery} hosts={hosts} initialQuery={routeQuery}
            onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />}
          {route === "exceptions" && (<>
            <Exceptions hosts={hosts} onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />
            <div style={{ height: 26 }} />
            <Sec t="Presets" />
            <p className="hint" style={{ marginTop: -4 }}>
              Named bundles for software that is known to trip particular rules.
              Each says what it gives up and which sites have it on.
            </p>
            <Presets hosts={hosts} onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />
          </>)}
          {route === "profiles" && <Profiles profiles={profiles} onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />}
          {route === "fleet" && (<><Fleet nodes={nodes} capacity={capacity} onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} /><EventSources nodes={nodes} /></>)}
          {route === "revisions" && <Revisions />}
          {route === "audit" && <AuditLog />}
          {route === "users" && <Users me={me} />}
          {/* Switching organisation changes what every other screen is
              about, so the whole panel reloads. A dashboard from one
              organisation beside a host list from another is how the
              wrong site gets taken offline. */}
          {route === "tenants" && (
            <Tenants me={me} onSwitch={() => window.location.reload()} />)}
          {route === "settings" && <SettingsScreen onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />}
          {route === "crowdsec" && (
            <CSLists lead={<><CrowdSec /><ManualBans /></>} />)}
          {route === "lists" && <Blocklists />}
          {route === "geoip" && <GeoIPScreen onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />}
      {route === "cache" && <CacheScreen onChanged={() => { refresh(); setPlanTick((t) => t + 1); }} />}
      {route === "uptime" && <Uptime />}
      {route === "unblock" && <Unblock />}
      {route === "about" && <About />}
          </Boundary>
        </main>
        {trialLeft > 0 && (
          <div className="trialbar" role="alert" aria-live="polite">
            {/* The border drains rather than a bar filling: what is running
                out is the time, and a line that shortens says so without
                needing a label. */}
            <span className="tb-edge" style={{
              width: `${trialTotal ? Math.max(0, (trialLeft / trialTotal) * 100) : 100}%` }} />
            <span className="tb-count" aria-hidden="true">{trialLeft}s</span>
            <div>
              <b>This change is on trial.</b> The previous configuration comes back on
              its own unless you keep it. If this locked you out of something, do nothing.
            </div>
            <button className="btn sm" disabled={applying} onClick={async () => {
              try {
                await (await import("./api")).post("/apply/rollback", {});
                setTrialLeft(0); notify("info", "Put back. Your changes are still here, unapplied.");
                setPlanTick((t) => t + 1); refresh();
              } catch (e: any) { notify("err", e.message); }
            }}>Put it back now</button>
            <button className="btn sm primary" disabled={applying} onClick={async () => {
              try {
                await (await import("./api")).post("/apply/keep", {});
                setTrialLeft(0); notify("ok", "Kept.");
              } catch (e: any) { notify("err", e.message); }
            }}>Keep it</button>
          </div>)}
        <StatusBar />
      </div>

      {viewing !== null && (
        <SiteDetail hostID={viewing} health={health} protection={protection}
          onClose={() => setViewing(null)}
          onEdit={() => { const id = viewing; setViewing(null); setEditing(id); }} />)}

      <Toasts items={toasts} onGone={(id) => setToasts((xs) => xs.filter((x) => x.id !== id))} />
      {/* One drawer for the whole panel: any address anywhere raises
          it, so no screen has to thread a prop down to reach it. */}
      <AddressDrawer />

      {preview && plan && (
        <ApplyPreview plan={plan} busy={applying}
          onConfirm={apply}
          onCancelPending={async () => {
            setApplying(true);
            try {
              const r = await (await import("./api"))
                .post<{ rows?: number; skipped?: boolean }>("/apply/cancel", { confirm: true });
              setPreview(false);
              notify("ok", r.skipped
                ? "There was nothing pending."
                : `Discarded. ${r.rows ?? 0} settings are back to what the proxies run.`);
              setPlanTick((t) => t + 1); refresh();
            } catch (e: any) { notify("err", e.message); } finally { setApplying(false); }
          }}
          onClose={() => setPreview(false)} />)}

      {editing === "new" && (
        <NewHost profiles={profiles} busy={busy}
          onCancel={() => setEditing(null)}
          onCreate={async (h) => {
            setBusy(true);
            try {
              await (await import("./api")).post("/hosts", h);
              setEditing(null);
              notify("ok", `${h.domains[0]} created — not live until you apply.`);
              await refresh();
              setPlanTick((t) => t + 1);
            } catch (e) { guard(e); } finally { setBusy(false); }
          }} />)}

      {editing !== null && editing !== "new" && (
        <HostEditor id={editing} openTab={editTab ?? undefined}
          onClose={() => setEditing(null)}
          onSaved={() => { refresh(); setPlanTick((t) => t + 1); }} />)}
    </div>
  );
}

function App() {
  const [state, setState] = useState<AuthState | null>(null);
  const load = useCallback(async () => {
    try {
      const r = await fetch("/api/v1/auth/state");
      setState(await r.json());
    } catch { setState({ needs_bootstrap: false, authenticated: false, mfa_pending: false }); }
  }, []);
  useEffect(() => { load(); }, [load]);

  if (!state) return <div className="auth"><div className="authbox"><div className="authlogo"><Lockup size={38} /></div></div></div>;
  if (!state.authenticated) return <AuthScreen state={state} onDone={load} />;
  if (state.user?.must_change_password) return <ChangePassword email={state.user.email} onDone={load} />;
  return <Shell onSignedOut={load} />;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode><NewActionProvider><DirtyProvider><AskProvider><Root /></AskProvider></DirtyProvider></NewActionProvider></StrictMode>);

/** Presence needs the route, and the route lives in the hash. */
function Root() {
  const [route, setRoute] = useState(() => screenOrDashboard(location.hash.slice(1)));
  useEffect(() => {
    const h = () => setRoute(location.hash.slice(1).split("?")[0] || "dashboard");
    addEventListener("hashchange", h);
    return () => removeEventListener("hashchange", h);
  }, []);
  return <PresenceProvider route={route}><App /></PresenceProvider>;
}


/** Where the fleet's sites sit on the protection scale.
 *
 *  A card per profile said how many sites used each and filled the
 *  screen with descriptions nobody reads twice. What matters at a
 *  glance is the shape: how much of the fleet is refusing, how much
 *  is only watching, how much is inspecting nothing at all.
 */
function ProfileMix({ profiles }: { profiles: any[] }) {
  const used = profiles.filter((p) => p.site_count > 0);
  const total = used.reduce((a, p) => a + p.site_count, 0);
  if (!total) {
    return <p className="state">No site uses a profile yet.</p>;
  }
  const band = (m: string) => m?.startsWith("prevent") ? "blocked"
    : m?.startsWith("detect") ? "detected" : "off";
  const order = { blocked: 0, detected: 1, off: 2 } as Record<string, number>;
  const rows = [...used].sort((a, b) => order[band(a.mode)] - order[band(b.mode)]);
  return (
    <div className="card" style={{ padding: 15 }}>
      <div className="mixbar">
        {rows.map((p) => (
          <span key={p.id} className={`seg ${band(p.mode)}`}
            style={{ width: `${(p.site_count / total) * 100}%` }}
            title={`${p.name}: ${p.site_count} of ${total}`} />))}
      </div>
      <div style={{ marginTop: 12 }}>
        {rows.map((p) => (
          <div className="mixrow" key={p.id}>
            <i className={`lgd ${band(p.mode)}`} />
            <span className="nm">{p.name}</span>
            <span className="sub">{p.mode}</span>
            <b className="num">{p.site_count}</b>
            <span className="sub">{Math.round((p.site_count / total) * 100)}%</span>
          </div>))}
      </div>
      <p className="hint" style={{ marginBottom: 0 }}>
        Red refuses a matching request, amber records it and lets it through,
        grey inspects nothing — the same language as the site list.
      </p>
    </div>
  );
}

/** The fleet over the last thirty days.
 *
 *  Four questions an operator actually asks on arriving: is traffic
 *  normal, is anything attacking us, is it being stopped, and did
 *  anything fall over. Lines rather than numbers, because a single
 *  figure cannot say whether today is ordinary.
 */
function FleetTrend() {
  const [d, setD] = useState<{ days: any[] } | null>(null);
  useEffect(() => {
    get<{ days: any[] }>("/dashboard/trend?days=30").then(setD).catch(() => setD({ days: [] }));
  }, []);
  if (!d) return null;
  const days = d.days ?? [];
  const labels = days.map((x) => x.day);
  const sum = (k: string) => days.reduce((a, x) => a + (Number(x[k]) || 0), 0);
  const upDays = days.filter((x) => x.uptime != null);
  const avgUp = upDays.length
    ? upDays.reduce((a, x) => a + x.uptime, 0) / upDays.length : null;
  const anyTraffic = sum("requests") > 0;
  const anyAttack = sum("blocked") + sum("detected") > 0;

  return (<>
    <Sec t="The last thirty days"
      n={avgUp != null ? `${avgUp.toFixed(2)}% up` : undefined} />
    <div className="grid g2">
      <div className="card" style={{ padding: 15 }}>
        <div className="dsh" style={{ marginTop: 0 }}>Requests served</div>
        {anyTraffic ? (
          <LineChart height={130} labels={labels}
            series={[{ label: "requests", colour: "var(--accent)",
              points: days.map((x) => Number(x.requests) || 0) }]} />
        ) : (
          <p className="state" style={{ margin: 0 }}>
            No request counts yet. These are rolled up from the proxies&rsquo; own
            logs once a day, so the first figures appear after a full day of traffic.
          </p>)}
      </div>

      <div className="card" style={{ padding: 15 }}>
        <div className="dsh" style={{ marginTop: 0 }}>Attacks, refused and recorded</div>
        {anyAttack ? (
          <LineChart height={130} labels={labels} series={[
            { label: "refused", colour: "var(--crit)",
              points: days.map((x) => Number(x.blocked) || 0) },
            { label: "recorded only", colour: "var(--warn)",
              points: days.map((x) => Number(x.detected) || 0) },
          ]} />
        ) : (
          <p className="state" style={{ margin: 0 }}>
            Nothing recorded in this window. The attack map shows attacks as
            they arrive; this is the daily roll-up behind it.
          </p>)}
      </div>

      <div className="card" style={{ padding: 15 }}>
        <div className="dsh" style={{ marginTop: 0 }}>Reliability</div>
        {upDays.length ? (
          <LineChart height={130} unit="%" yMax={100} yFloor={99} labels={upDays.map((x) => x.day)}
            series={[{ label: "up", colour: "var(--ok)",
              points: upDays.map((x) => x.uptime) }]} />
        ) : (
          <p className="state" style={{ margin: 0 }}>
            No health checks have been recorded. A day nobody sampled is left out
            rather than drawn as 100% — the most flattering lie a reliability
            chart can tell.
          </p>)}
      </div>

      <div className="card" style={{ padding: 15 }}>
        <div className="dsh" style={{ marginTop: 0 }}>In the window</div>
        <div className="mixrow"><span className="nm">requests served</span>
          <b className="num">{sum("requests").toLocaleString()}</b></div>
        <div className="mixrow"><span className="nm">attacks refused</span>
          <b className="num">{sum("blocked").toLocaleString()}</b></div>
        <div className="mixrow"><span className="nm">recorded, let through</span>
          <b className="num">{sum("detected").toLocaleString()}</b></div>
        <div className="mixrow"><span className="nm">days measured</span>
          <b className="num">{days.length}</b></div>
        <p className="hint" style={{ marginBottom: 0 }}>
          The same daily rows the usage export bills from, so this and the
          invoice cannot disagree.
        </p>
      </div>
    </div>
  </>);
}


/** The proxies themselves: reachable, in step, and how loaded.
 *
 *  Ordered before the sites deliberately. If a proxy is down or has
 *  drifted, every number below it is describing a fleet
 *  that is not doing what the screen says it is.
 */
function NodeHealth({ nodes, metrics, go }: {
  nodes: any[]; metrics: Record<string, any>; go: (r: string) => void;
}) {
  if (!nodes.length) {
    return <p className="state">No proxies are enabled.</p>;
  }
  const pct = (u?: number, t?: number) => (u && t ? Math.round((u / t) * 100) : null);
  return (
    <div className="grid g2">
      {nodes.map((n) => {
        const m = metrics[String(n.id)] || {};
        const mem = pct(m.mem_used_mb, m.mem_total_mb);
        const disk = pct(m.disk_used_mb, (m.disk_used_mb || 0) + (m.disk_free_mb || 0));
        const bad = !n.reachable || (n.drifted || 0) > 0;
        return (
          <button key={n.id} className={`card nodecard${bad ? " bad" : ""}`}
            onClick={() => go("fleet")} title="Open the fleet">
            <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
              <b>{n.name}</b>
              <span className="row" style={{ gap: 6 }}>
                <Pill k={n.reachable ? "ok" : "crit"} nb>
                  {n.reachable ? "reachable" : "not answering"}</Pill>
                {(n.drifted || 0) > 0 && <Pill k="crit" nb>{n.drifted} drifted</Pill>}
              </span>
            </div>
            {m.at ? (
              <div className="meters">
                <Meter label="cpu" pct={Math.round(m.cpu_percent ?? 0)} />
                <Meter label="memory" pct={mem}
                  note={m.mem_total_mb ? `${Math.round(m.mem_used_mb / 1024 * 10) / 10} of ${Math.round(m.mem_total_mb / 1024 * 10) / 10} GB` : undefined} />
                <Meter label="disk" pct={disk} />
                <div className="sub" style={{ marginTop: 6 }}>
                  load {m.load1?.toFixed(2)} · {n.nginx || "nginx"} · sampled {String(m.at).replace("T", " ").slice(11, 16)}
                </div>
              </div>
            ) : (
              <p className="state" style={{ margin: "8px 0 0" }}>
                No samples from this proxy yet.
              </p>)}
          </button>);
      })}
    </div>
  );
}

function Meter({ label, pct, note }: { label: string; pct: number | null; note?: string }) {
  if (pct == null) return null;
  // Amber from 75, red from 90: a proxy at 80% is worth seeing before
  // it is worth waking somebody for.
  const tone = pct >= 90 ? "crit" : pct >= 75 ? "warn" : "ok";
  return (
    <div className="meter">
      <span className="ml">{label}</span>
      <span className="mt"><i className={tone} style={{ width: `${Math.min(100, pct)}%` }} /></span>
      <span className="mv mono">{pct}%</span>
      {note && <span className="sub">{note}</span>}
    </div>
  );
}
