export class Unauthorized extends Error {}

/** What to do when the server says the session is gone.
 *
 *  This was handled per call site, and several screens caught the
 *  error and showed an empty list instead — a session could expire and
 *  leave somebody looking at a page of nothing, with no sign that they
 *  had been signed out. Handling it here means every call is covered,
 *  including the ones whose own catch throws the answer away.
 */
let onUnauthorized: (() => void) | null = null;
export function whenSignedOut(fn: () => void) { onUnauthorized = fn; }
let firing = false;

/** The proxy in front of us is one we reconfigure.
 *
 *  Applying a change reloads nginx and the inspection policy, and for a
 *  second or two in the middle of that the panel's own requests do not
 *  make it through: the attachment has no verdict to give and, failing
 *  closed, refuses them. The panel then told you "Failed to fetch"
 *  three times for something it had started itself.
 *
 *  A refusal from in front of the API is easy to tell from one the API
 *  meant: ours is JSON with an error in it, nginx's is HTML. So a
 *  non-JSON 403, a gateway status, or fetch throwing outright is read
 *  as "the road is closed for a moment" and tried again, rather than
 *  reported as though the request itself was wrong.
 *
 *  Only for GETs. Retrying a POST that may already have been applied
 *  is how one apply becomes two.
 */
// Measured, not guessed: a WAF policy change takes the proxy out for
// about four seconds, seventeen failed requests in a row on a quarter-
// second poll, every one a dead connection rather than a status. The
// first budget here summed to 4.1s of waiting and sat right on that
// boundary, so it rode out most applies and gave up on the rest. This
// one covers nine seconds across five tries, which clears a four
// second gap with room for a slower node.
const RETRY_AFTER_MS = [300, 800, 1500, 2500, 4000];

function looksTransient(status: number, contentType: string): boolean {
  if (status === 502 || status === 503 || status === 504) return true;
  // A 403 the API wrote is JSON and means it. One from the proxy is not.
  if (status === 403 && !contentType.includes("json")) return true;
  return false;
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const mutating = !!init?.method && init.method !== "GET";
  let lastErr: unknown = null;

  for (let attempt = 0; ; attempt++) {
    const canRetry = !mutating && attempt < RETRY_AFTER_MS.length;
    try {
      return await once<T>(path, init, mutating);
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      const transient = e instanceof Transient;
      if (!transient || !canRetry) {
        if (transient && !mutating) {
          throw new Error("the proxy did not answer — protection may be reloading");
        }
        throw e;
      }
      lastErr = e;
      await new Promise((r) => setTimeout(r, RETRY_AFTER_MS[attempt]));
    }
  }
  throw lastErr;
}

class Transient extends Error {}

/** The organisation a platform owner is currently looking at.
 *
 *  Sent on every request as X-RPM-Organisation. The server refuses the
 *  header from anyone who is not a platform owner, so this is a
 *  convenience for the interface and never the thing that enforces the
 *  boundary: the signed-in account's own organisation is what the
 *  server falls back to.
 *
 *  Kept in sessionStorage rather than memory, so a reload cannot drop
 *  you back into your own organisation while the screen still shows
 *  another one's name.
 */
const ORG_KEY = "rpm.organisation";

export function actingOrg(): string {
  try { return sessionStorage.getItem(ORG_KEY) || ""; } catch { return ""; }
}

export function actOrg(slug: string) {
  try {
    if (slug) sessionStorage.setItem(ORG_KEY, slug);
    else sessionStorage.removeItem(ORG_KEY);
  } catch { /* private mode: the header simply is not sent */ }
}

async function once<T>(path: string, init: RequestInit | undefined, mutating: boolean): Promise<T> {
  let r: Response;
  try {
    r = await fetch("/api/v1" + path, {
    // Never the HTTP cache, in either direction.
    //
    // The server sends no-store now, which stops NEW answers being
    // kept -- but an entry cached before that header existed can still
    // be served, and a panel that shows protection settings from before
    // your last save is worse than a slow one. This asks the browser
    // not to consult the cache at all, so it cannot matter what is
    // already in it or what any proxy in between decides to do.
    cache: "no-store",
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(mutating ? { "X-RPM-CSRF": "1" } : {}),
      ...(actingOrg() ? { "X-RPM-Organisation": actingOrg() } : {}),
      ...(init?.headers || {}),
    },
    });
  } catch (e) {
    // fetch only throws for the connection itself: refused, reset, cut.
    throw new Transient(String(e));
  }
  if (r.status === 401) {
    // Once per expiry, not once per request: a screen that refreshes
    // six things at a time would otherwise fire six redirects.
    // Whoever signs in next is not the person who chose that
    // organisation. The header is refused to anybody who is not a
    // platform owner, so leaving it behind would meet the next user with
    // a panel where every single request is forbidden.
    actOrg("");
    if (!firing && onUnauthorized) {
      firing = true;
      try { onUnauthorized(); } finally { setTimeout(() => { firing = false; }, 2000); }
    }
    throw new Unauthorized("not signed in");
  }
  const ctype = r.headers.get("content-type") || "";
  if (!r.ok && looksTransient(r.status, ctype)) throw new Transient(String(r.status));
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error((body as any).error || statusWords(r.status));
  return body as T;
}

/** Say what went wrong, even when nothing is willing to say it.
 *
 *  This used to fall back to r.statusText, which is fine over HTTP/1.1
 *  and empty over HTTP/2 -- the protocol carries no reason phrase, so
 *  the browser has none to give. The day this panel was served over
 *  HTTP/2 every error that was not our own JSON turned into a red box
 *  with nothing written in it, and a save that failed validation
 *  looked exactly like a button that did nothing.
 */
function statusWords(status: number): string {
  switch (status) {
    case 400: return "the server rejected that as malformed (400)";
    case 403: return "refused (403) — either not allowed, or protection blocked it";
    case 404: return "not found (404)";
    case 409: return "that conflicts with something already there (409)";
    case 413: return "too large (413)";
    case 429: return "too many requests (429) — wait a moment";
    case 500: return "the server failed on that (500)";
    case 501: return "not implemented (501)";
    default:  return `the server answered ${status} with no explanation`;
  }
}

export const get = <T,>(p: string) => api<T>(p);
export const post = <T,>(p: string, b: unknown) => api<T>(p, { method: "POST", body: JSON.stringify(b) });
export const put = <T,>(p: string, b: unknown) => api<T>(p, { method: "PUT", body: JSON.stringify(b) });
export const patch = <T,>(p: string, b: unknown) => api<T>(p, { method: "PATCH", body: JSON.stringify(b) });
export const del = <T,>(p: string) => api<T>(p, { method: "DELETE" });

export type Backend = { host: string; port: number; weight: number; backup: boolean; down: boolean };

export type Host = {
  cs_appsec_enabled?: boolean;
  id: number; domains: string[]; upstream: string; backends: string[];
  listen_port: number; enabled: boolean; waf_mode: string;
  waf_profile_id?: number; waf_profile?: string; cache?: string;
  tls?: string; tls_days?: number | null; ssl_forced?: boolean;
  proxies: number; balance_method?: string; attacks_24h: number; routes: number;
};

export type RouteBackend = { host: string; port: number; weight: number; backup: boolean; down: boolean };

export type RouteLocation = {
  id?: number; path: string; match_type: "prefix" | "exact" | "regex";
  scheme: "http" | "https"; balance_method: string; websockets: boolean;
  connect_timeout_s: number; advanced_config: string; backends: RouteBackend[];
};

export type HostDetail = {
  locations?: RouteLocation[];
  id: number; domains: string[]; scheme: string; listen_port: number;
  backends: Backend[]; balance_method: string; keepalive: number;
  max_fails: number; fail_timeout_s: number;
  certificate_id: number | null; certificate_name?: string;
  // Mutual TLS: which authority a client certificate must come from,
  // and whether one is asked for at all.
  client_ca_id: number | null; client_cert_mode: string; client_cert_depth: number;
  access_list_id: number | null; access_list_name?: string;
  waf_profile_id: number | null; waf_profile_name?: string; waf_mode: string;
  ssl_forced: boolean; http2_support: boolean; hsts_enabled: boolean;
  hsts_subdomains: boolean; websockets: boolean; block_exploits: boolean;
  client_max_body_size: string; advanced_config: string; enabled: boolean;
  status_public: boolean;
  cache_profile_id?: number | null;
  sticky_cookie?: string;
  connect_timeout_s?: number;
  traffic?: Traffic | null;
  country_mode: string; countries: string[];
  maintenance: boolean; maintenance_message: string;
  /** Attacks a minute before alerting. 0 is off. */
  attack_alert_per_min: number;
  crowdsec_enabled: boolean;
  cs_appsec_enabled: boolean;
  cs_skip_paths: string[] | null;
  waf_presets: string[];
  min_confidence_override: string | null;
  effective_confidence: string;
};

export type ProfileImpact = {
  hosts: number; domains: string[];
  from_mode: string; to_mode: string; weakens_protection: boolean;
};

export type Cert = {
  id: number; nice_name: string; provider: string; domain_names: string[];
  issuer: string; expires_on: string | null; days_left: number | null;
  state: string; last_error: string; host_count: number;
};

export type PresetException = { url?: string; param_name?: string; protection?: string; why: string };
export type WAFPreset = {
  key: string; name: string; description: string; tradeoff: string;
  exceptions: PresetException[];
};

export type Exception = {
  id: number; proxy_host_id: number | null; host_domain?: string;
  name: string; action: string; url: string; source_ip: string;
  param_name: string; param_value: string; protection: string;
  comment: string; from_event: string; enabled: boolean;
  created_at: string; created_by: string; review_after: string | null; stale: boolean;
};

export type WAFEvent = {
  id: number; at: string; host: string; proxy_host_id: number | null;
  node: string | null; source_ip: string; method: string; uri: string;
  action: string; severity: string; confidence: string;
  attack_type: string; matched: string; event_id: string;
  internal: boolean; matched_sample: string; matched_location: string;
  rule_name: string; practice_name: string; threat_level: number;
  /** Two-letter code for where source_ip is, resolved when the row is
   *  served. Absent when no GeoIP database is loaded or the address is
   *  not in it — show nothing rather than a wrong flag. */
  country?: string;
};

export type CacheProfile = {
  id: number; name: string; valid_200_s: number;
  stale_while_revalidate: boolean; host_count: number;
};

export type Traffic = {
  enabled: boolean;
  max_connections: number; connections_per_ip: number;
  rate_kbps: number; burst_kb: number;
  requests_per_second: number; request_burst: number; request_nodelay: boolean;
  peak_kbps_per_node: number;
};

export type BackendHealth = {
  id: number; host: string; port: number; weight: number;
  backup: boolean; down: boolean;
  ok: boolean | null; status?: number; ms?: number;
  detail?: string; checked_at?: string;
};

export type DayCount = {
  day: string; blocked: number; detected: number;
  requests: number; per_1000: number | null;
};
export type RevisionMark = { day: string; count: number; message: string };
export type Daily = { days: DayCount[]; changes: RevisionMark[] };

export type NotifyTarget = {
  id: number; name: string; kind: string; target: string;
  has_secret: boolean; enabled: boolean; events: string[];
  last_ok_at: string | null; last_error: string; last_error_at: string | null;
};

export type Redirect = {
  id: number; domains: string[]; forward_http_code: number;
  forward_scheme: string; forward_domain_name: string;
  preserve_path: boolean; certificate_id: number | null;
  ssl_forced: boolean; enabled: boolean;
};

export type Stream = {
  id: number; incoming_port: number; forwarding_host: string;
  forwarding_port: number; tcp_forwarding: boolean; udp_forwarding: boolean;
  certificate_id: number | null; enabled: boolean;
};

export type HostHealth = {
  proxy_host_id: number; domain: string;
  backend_ok: boolean | null; backend_status: number | null;
  backend_ms: number | null; backend_detail: string; backend_at: string | null;
  dns_state: string; dns_detail: string; dns_resolved: string[]; dns_at: string | null;
  tech_server: string; tech_powered: string; tech_title: string;
  tech_detected: string[]; tech_notable: string[]; tech_at: string | null;
};

export type Decision = {
  id: number; origin: string; type: string; scope: string;
  value: string; duration: string; scenario: string; until?: string;
};

export type CrowdSecStatus = {
  configured: boolean; can_read?: boolean; can_ban?: boolean;
  decisions?: number; read_error?: string; ban_error?: string; note?: string;
};

export type Protection = {
  host_id: number; domain: string; intended: string;
  observed: Record<string, string>; agrees: boolean; unknown: boolean;
};

export type Settings = {
  global_allowlist: string[]; trusted_proxies: string[];
  geoip_database: string; geoip_updated_at: string | null; geoip_sha256: string;
  /** How long inspection may take before a request is served anyway.
   *  0 keeps whatever the attachment ships with. */
  waf_fail_open_ms: number;
  waf_fail_mode?: string;
  status_page_enabled?: boolean | null;
  status_page_title?: string | null;
  acme_enabled?: boolean | null;
  acme_email?: string | null;
  acme_directory?: string | null;
  siem_enabled?: boolean | null;
  siem_host?: string | null;
  siem_port?: number | null;
  siem_protocol?: string | null;
  siem_audit?: boolean | null;
  /** Path events are also written to, one JSON object per line, for a
   *  collector agent on this host to read. The only transport Wazuh 5.0
   *  accepts, since it removed the syslog receiver. */
  siem_file?: string | null;
};

export type GeoIPStatus = {
  present: boolean;
  database?: { filename: string; sha256: string; size_bytes: number;
               uploaded_at: string; build_date: string | null };
};

export type Attempt = {
  id: number; started_at: string; finished_at: string | null;
  ok: boolean; staging: boolean; error: string; transcript: string;
};

export type AccessRule = { directive: string; address: string };
export type AccessUser = { username: string; password?: string };
export type AccessList = {
  id: number; name: string; satisfy_any: boolean; pass_auth: boolean;
  rules: AccessRule[]; users: AccessUser[]; host_count: number;
};

export type Placement = {
  id: number; proxy_host_id: number; node_id: number; node_name: string;
  role: string; in_dns: boolean; drift: boolean; fingerprint: string;
  last_applied_rev: number | null; last_seen_at: string | null;
};

export type Capacity = {
  node_id: number; name: string; enabled: boolean;
  hosts: number; serving: number; draining: number; drifted: number;
  share_percent: number;
};

export type Node = {
  id: number; name: string; agent_url: string; reachable: boolean; error?: string;
  nginx_version?: string; current_rev: number; 
  agent_version?: string; capabilities?: string[]; drifted: number;
  metrics?: {
    load1: number; load5: number; cpu_percent: number;
    mem_used_mb: number; mem_total_mb: number;
    disk_used_mb: number; disk_free_mb: number; uptime_seconds: number; at: string;
  };
};

export type RevisionNode = {
  node: string; stage: string; ok: boolean; duration_ms: number; output?: string;
};

export type Revision = {
  id: number; sha256: string; message: string; state: string; created_at: string;
  replaces?: number; nodes: RevisionNode[];
  // Kept for older call sites: the first node's result.
  node?: string; stage?: string; ok?: boolean; duration_ms?: number;
};

export type Profile = {
  id: number; name: string; description: string; mode: string; min_confidence: string;
  customer_selectable: boolean; is_default: boolean; site_count: number;
};

export type Audit = { at: string; actor: string; action: string; object: string; detail: string };

export type Dash = {
  hosts: number; hosts_enabled: number; protected: number; detecting: number;
  unprotected: number; certs_expiring: number; certs_expired: number;
  certs_unused: number; redirections: number; dead_hosts: number; streams: number;
  access_lists: number; profiles: Profile[];
  watch: { key: string; label: string; count: number; tone: string }[];
};

export const emptyHost = (): HostDetail => ({
  status_public: false,
  traffic: null,
  id: 0, domains: [], scheme: "http", listen_port: 80,
  backends: [{ host: "", port: 80, weight: 1, backup: false, down: false }],
  balance_method: "round_robin", keepalive: 32, max_fails: 3, fail_timeout_s: 10,
  certificate_id: null, access_list_id: null, waf_profile_id: null, waf_mode: "detect",
  client_ca_id: null, client_cert_mode: "off", client_cert_depth: 1,
  ssl_forced: false, http2_support: true, hsts_enabled: false, hsts_subdomains: false,
  websockets: true, block_exploits: false, client_max_body_size: "1m",
  advanced_config: "", enabled: true,
  country_mode: "off", countries: [],
  maintenance: false, maintenance_message: "",
  attack_alert_per_min: 0,
  crowdsec_enabled: true,
  cs_appsec_enabled: false,
  cs_skip_paths: null,
  waf_presets: [], min_confidence_override: null, effective_confidence: "high",
});

export type HistoryEvent = {
  at: string; actor: string; action: string; detail: string;
  kind: "config" | "certificate" | "protection" | "lifecycle";
};

export type FlowStage = {
  id: string; label: string; detail: string;
  state: "active" | "passive" | "absent" | "warn" | "crit";
  refuses?: string;
  /** The engine is still building a model of this site's traffic. */
  learning?: boolean; note?: string;
};
export type FlowTarget = { label: string; state: string; detail: string };
export type Flow = {
  host: string; frontends: FlowTarget[]; stages: FlowStage[]; backends: FlowTarget[];
  routes: { path: string; match: string; backends: FlowTarget[] }[];
};

export type ClientCA = {
  id: number; name: string; subject: string; not_after: string;
  fingerprint: string; host_count?: number;
};

/** Who is signed in, and what they may do. */
export type Me = {
  id: number;
  name: string;
  email: string;
  roles: string[];
  platform_admin?: boolean;
  must_change_password?: boolean;
};

/** The envelope /auth/STATE returns, for a browser that may not be
 *  signed in: whether the installation needs bootstrapping, whether
 *  this session has cleared its second factor, and the person nested
 *  under `user` once it has.
 *
 *  Not to be confused with /auth/ME, which returns the person FLAT and
 *  is what the screen wants. Two endpoints, two shapes, one letter
 *  apart in the handler names -- authState and authMe.
 *
 *  Recorded because reading authState and assuming it served /auth/me
 *  produced a "fix" that made whoAmI return null for everybody, which
 *  is precisely the bug it was meant to repair. The lesson is the house
 *  one: check the route table, not the handler that looks right. */
export type AuthState = {
  needs_bootstrap: boolean;
  authenticated: boolean;
  mfa_pending: boolean;
  totp_enrolled?: boolean;
  passkey_offered?: boolean;
  passkey_secure?: boolean;
  passkey_enrolled?: boolean;
  user?: Me;
};

/** The signed-in person. One accessor, so the shape is stated once. */
export async function whoAmI(): Promise<Me | null> {
  return await get<Me>("/auth/me");
}

export type Organisation = {
  id: number;
  name: string;
  slug: string;
  users: number;
  hosts: number;
};

export type Person = {
  id: number;
  name: string;
  email: string;
  roles: string[];
  disabled?: boolean;
  platform_admin?: boolean;
  totp_enrolled?: boolean;
  passkey_count?: number;
  last_login_at?: string | null;

  /** How many tenants they belong to, as this listing counted it. */
  tenant_count?: number;
  home_here?: boolean;};

export type RoleInfo = { name: string; what: string };

/** What this installation can do, as things a tenant may be granted.
 *
 *  Not to be confused with Node.capabilities, which is what an agent's
 *  software supports -- a fact about the engine, not a decision about a
 *  customer. The two words mean different things and both are right;
 *  this one is the grant. */
export type Capability = {
  key: string;
  name: string;
  what: string;
  needs?: string;
};

/** What one tenant is allowed to use, and what it would lose. */
export type Grants = {
  granted: string[];
  /** Capability key -> the sites using it. Present only where non-empty,
   *  so a platform owner can see what a withdrawal would touch before
   *  attempting it rather than being refused afterwards. */
  in_use: Record<string, string[]>;
};

/** One person's place in one tenant. The role lives here rather than on
 *  the account, because it varies: somebody can administer their own
 *  tenant and be read-only in a customer's. */
export type Membership = {
  tenant_id: number;
  tenant_name?: string;
  tenant_slug?: string;
  roles: string[];
  /** The tenant they land in when they sign in. */
  home?: boolean;
};
