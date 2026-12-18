import { useEffect, useRef, useState } from "react";
import { CSConsole } from "./CSConsole";
import { Sec, Section, Pill, Loading, Empty, Field, Toggle } from "./ui";
import { MailRelay } from "./Alerts";
import { notify, useErrorToast } from "./Toasts";
import { useDirtyForm, SaveBar } from "./Dirty";
import { get, post, put, del, Unauthorized,
  type Settings as S, type GeoIPStatus } from "./api";

const fmtBytes = (n: number) =>
  n > 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.round(n / 1024)} KB`;

/** The tips preference lives in this browser, not in the tenant's
 *  settings: it is about what one person wants to read, and two people
 *  sharing an account should not switch each other's off. */
export function tipsOn() {
  try { return localStorage.getItem("rpm.tips") !== "off"; } catch { return true; }
}
export function setTips(on: boolean) {
  try { localStorage.setItem("rpm.tips", on ? "on" : "off"); } catch { /* private window */ }
  document.body.classList.toggle("no-tips", !on);
}

export function SettingsScreen({ onChanged }: { onChanged: () => void }) {
  const [s, setS] = useState<S | null>(null);
  const [newT, setNewT] = useState({ name: "", kind: "webhook", target: "", secret: "" });
  const [testing, setTesting] = useState<number | null>(null);
  const [geo, setGeo] = useState<GeoIPStatus | null>(null);
  const [allow, setAllow] = useState("");
  const [trusted, setTrusted] = useState("");
  // Held here, not in the card, so the page's save bar is the only
  // save on the page. A sub-section with its own button next to a
  // bar reading "Everything saved" is two answers to one question.
  const [loc, setLoc] = useState<{ lat: string; lon: string; place: string }>(
    { lat: "", lon: "", place: "" });
  // Nothing is "changed" until there is something to compare against.
  // The baseline used to be taken on first render, before load() had
  // filled anything in, so arriving at Settings and leaving again asked
  // whether to save edits nobody had made.
  const [loaded, setLoaded] = useState(false);
  // The location card fetches its own value and reports it upwards, so
  // it lands AFTER the rest of the page. Taking the baseline before it
  // arrived made the arrival itself look like an edit: opening Settings
  // and leaving again asked whether to save changes nobody had made.
  const [locLoaded, setLocLoaded] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);
  useErrorToast(err, () => setErr(null));
  // Success says the same thing from the same place as everything else.
  useEffect(() => { if (ok) { notify("ok", ok); setOk(null); } });
  const [busy, setBusy] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [failOpen, setFailOpen] = useState("500");
  const [failMode, setFailMode] = useState("closed");
  const [statusOn, setStatusOn] = useState(false);
  const [statusTitle, setStatusTitle] = useState("");
  const [acmeOn, setAcmeOn] = useState(false);
  const [acmeEmail, setAcmeEmail] = useState("");
  const [acmeDir, setAcmeDir] = useState("");
  const [siemOn, setSiemOn] = useState(false);
  const [siemHost, setSiemHost] = useState("");
  const [siemPort, setSiemPort] = useState("514");
  const [siemProto, setSiemProto] = useState("udp");
  const [siemAudit, setSiemAudit] = useState(true);
  const [siemFile, setSiemFile] = useState("");
  const [siemTesting, setSiemTesting] = useState(false);
  const file = useRef<HTMLInputElement>(null);

  const load = async () => {
    try {
      const [a, g] = await Promise.all([
        get<S>("/settings"), get<GeoIPStatus>("/geoip")]);
      setS(a); setGeo(g);
      setAllow(a.global_allowlist.join("\n"));
      setTrusted(a.trusted_proxies.join("\n"));
      setFailOpen(String(a.waf_fail_open_ms ?? 500));
      setFailMode(a.waf_fail_mode ?? "closed");
      setStatusOn(a.status_page_enabled ?? false);
      setStatusTitle(a.status_page_title ?? "");
      setAcmeOn(a.acme_enabled ?? false);
      setAcmeEmail(a.acme_email ?? "");
      setAcmeDir(a.acme_directory ?? "");
      setSiemOn(a.siem_enabled ?? false);
      setSiemHost(a.siem_host ?? "");
      setSiemPort(String(a.siem_port ?? 514));
      setSiemProto(a.siem_protocol ?? "udp");
      setSiemAudit(a.siem_audit ?? true);
      setSiemFile(a.siem_file ?? "");
      setLoaded(true);
    } catch (e) {
      if (e instanceof Unauthorized) return;
      setErr(e instanceof Error ? e.message : String(e));
    }
  };
  useEffect(() => { load(); }, []);

  const lines = (t: string) => t.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

  const save = async () => {
    setBusy(true); setErr(null); setOk(null);
    try {
      await put("/settings", {
        global_allowlist: lines(allow), trusted_proxies: lines(trusted),
        geoip_database: s?.geoip_database ?? "", geoip_updated_at: null,
        geoip_sha256: s?.geoip_sha256 ?? "",
        waf_fail_open_ms: Number(failOpen) || 0,
        waf_fail_mode: failMode,
        status_page_enabled: statusOn,
        status_page_title: statusTitle.trim(),
        acme_enabled: acmeOn,
        acme_email: acmeEmail.trim(),
        acme_directory: acmeDir.trim(),
        siem_enabled: siemOn,
        siem_host: siemHost.trim(),
        siem_port: Number(siemPort) || 514,
        siem_protocol: siemProto,
        siem_audit: siemAudit,
        siem_file: siemFile.trim(),
      });
      // Only when it has something to say: an empty pair means the card
      // never loaded or was cleared, and writing nulls here would undo
      // "Clear and guess" having just been pressed.
      if (loc.lat.trim() !== "" && loc.lon.trim() !== "") {
        await put("/fleet/location", { lat: Number(loc.lat), lon: Number(loc.lon) });
      }
      setOk("Saved. Apply to push this to the proxies.");
      await load(); onChanged();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  const upload = async (f: File) => {
    setUploading(true); setErr(null); setOk(null);
    try {
      const r = await fetch(`/api/v1/geoip?filename=${encodeURIComponent(f.name)}`, {
        method: "POST", headers: { "X-RPM-CSRF": "1" }, body: f,
      });
      const b = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error((b as any).error || r.statusText);
      setOk(`Loaded ${(b as any).database}. Apply to distribute it.`);
      await load(); onChanged();
    } catch (e: any) { setErr(e.message); } finally { setUploading(false); }
  };

  if (!s) return <Loading rows={3} />;

  return (<>
    <p className="hint" style={{ margin: "0 0 14px" }}>
      Eight topics, each closed. Open the one you came for.
    </p>

    <Section t="Global allowlist" n="addresses that bypass country rules">

    <div className="card">
      <p className="note" style={{ marginTop: 0 }}>
        These addresses bypass three things on every host: <b>country rules</b>,
        <b>maintenance mode</b>, and <b>reputation bans</b> — an allowlisted address is
        never refused by a CrowdSec decision it had no part in, which is what makes a
        shared blocklist safe to trust.
        </p>
        <p className="note">
        They bypass nothing else. Inspection still runs, an access list still asks for
        credentials, and rate limits still apply. So this is not a skeleton key: it is
        the way back in when a rule you just wrote locked you out, and it belongs to
        the few addresses you administer from.
      </p>
      <textarea className="inp" rows={4} value={allow} onChange={(e) => setAllow(e.target.value)}
        style={{ fontFamily: "var(--mono)", fontSize: 12.5, marginTop: 10 }}
        placeholder={"203.0.113.4\n10.0.0.0/8"} />
      <p className="hint">
        One per line. A bare address is stored as an explicit /32 — read as a /24 it would quietly admit
        a neighbourhood. <b>Put your own address here before you turn anything on:</b> the first thing a
        new rule blocks is usually the person who wrote it, and this is the way back without shell access.
      </p>
    </div>
    </Section>

    <Section t="WAF failsafe mode and inspection window" n="how long a verdict may take, and what happens when it does not arrive">

    <div className="card">
      <p className="note" style={{ marginTop: 0 }}>
        <span className="wsign" aria-hidden="true">&#9888;</span>
        <b>Raising availability lowers inspection coverage, and the reverse.</b> The
        attachment allows this long for a verdict and then serves the request without
        one, so this number is a direct trade: every millisecond is time a visitor
        waits, and every millisecond removed is a request that may go unexamined when
        the proxy is busy.
      </p>
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 10 }}>
        <input className="inp" type="number" min={50} max={10000} step={50}
          value={failOpen} onChange={(e) => setFailOpen(e.target.value)}
          style={{ width: 120, fontFamily: "var(--mono)" }} />
        <span className="hint" style={{ margin: 0 }}>milliseconds, or 0 to keep the
          attachment&rsquo;s own default</span>
      </div>
      <p className="hint">
        <b>500 is the default here, and it was measured.</b> The attachment itself
        ships with 50, and at 50 on a two-core proxy back-to-back attacks had 9 of 30
        served before inspection finished, while the same attacks paced one per
        300&nbsp;ms were all 40 inspected. 500 inspects reliably with headroom for a
        busy proxy.
      </p>
      <p className="hint">
        Below 100 suits only a proxy with spare cores and traffic to match. Above
        about 2000 a slow inspector stops being invisible to visitors. Pair any
        lowering with the reputation layer, which acts on behaviour over time rather
        than on one request. Takes effect on the next <b>Apply</b>.
      </p>

        <div style={{ marginTop: 18 }}>
          <b>When that time runs out</b>
          <p className="hint" style={{ marginTop: 4 }}>
            This is the larger half of the decision, and until now it could only be
            changed by editing a file on the host.
          </p>
          <label style={{ display: "flex", gap: 8, alignItems: "flex-start", marginTop: 10 }}>
            <input type="radio" name="failmode" checked={failMode === "closed"}
              onChange={() => setFailMode("closed")} style={{ marginTop: 3 }} />
            <span>
              <b>Refuse the request.</b> The default. Nothing reaches a site unexamined.
              <span className="hint" style={{ display: "block", margin: "3px 0 0" }}>
                If the inspection agent stops, this node stops serving &mdash; every
                site on it, until you restart the proxy. A host set to detect is
                refused too: the refusal happens before any policy is read, so its
                mode does not apply.
              </span>
            </span>
          </label>
          <label style={{ display: "flex", gap: 8, alignItems: "flex-start", marginTop: 10 }}>
            <input type="radio" name="failmode" checked={failMode === "open"}
              onChange={() => setFailMode("open")} style={{ marginTop: 3 }} />
            <span>
              <b>Serve it anyway.</b> What open-appsec does, and Nginx Proxy Manager.
              <span className="hint" style={{ display: "block", margin: "3px 0 0" }}>
                A busy or failed inspector costs you examination rather than uptime.
                Requests that could not be inspected are served without being seen.
              </span>
            </span>
          </label>
          <p className="hint" style={{ marginTop: 10 }}>
            Neither setting covers the two the engine decides for itself: five failed
            inspections in twenty seconds, or agent CPU above 85%, put it into
            fail-open until it recovers. Takes effect on the next <b>Apply</b>.
          </p>
        </div>
    </div>
    </Section>

    <Section t="Trusted proxies" n="who may state a visitor's address">

    <div className="card">
      <p className="note" style={{ marginTop: 0 }}>
        Networks permitted to state a visitor's address on their behalf, through
        <span className="mono"> X-Forwarded-For</span>. Leave empty when nothing sits in front of these
        proxies.
      </p>
      <textarea className="inp" rows={3} value={trusted} onChange={(e) => setTrusted(e.target.value)}
        style={{ fontFamily: "var(--mono)", fontSize: 12.5, marginTop: 10 }}
        placeholder="10.0.0.0/8" />
      <p className="hint">
        Only list load balancers and CDNs you run. <b>Never the whole internet</b> — any visitor could then
        claim any address, and every address rule, country rule and ban becomes a suggestion. That value
        is refused on save.
      </p>
    </div>
    </Section>

    <Section t="Applying changes" n="trial windows and rollback">
      <TrialSettings />
    </Section>

    <Section t="Certificates" n="who issues them, and the address they are registered to">
      <Toggle label="Issue and renew certificates"
        hint="Off, nothing is requested or renewed and existing certificates still serve until they expire."
        on={acmeOn} set={setAcmeOn} />
      {acmeOn && (<>
        <Field label="Contact address"
          hint="Optional. The authority registers the account against it and sends expiry warnings there. Left empty you get none from them, and this panel raises its own.">
          <input className="inp" type="email" value={acmeEmail} placeholder="you@example.com"
            onChange={(e) => setAcmeEmail(e.target.value)} />
        </Field>
        <Field label="Authority"
          hint="Which ACME service to ask. Empty means Let's Encrypt. Their staging endpoint issues untrusted certificates without counting against the rate limit, which is what you want while testing.">
          <input className="inp mono" value={acmeDir}
            placeholder="https://acme-v02.api.letsencrypt.org/directory"
            onChange={(e) => setAcmeDir(e.target.value)} />
        </Field>
      </>)}
    </Section>

    <Section t="SIEM and XDR forwarding" n="a copy of every attack, and every change, to your collector">
      <Toggle label="Forward events to a collector"
        hint="To a file an agent reads, to a syslog listener, or both. A copy — the record stays here either way."
        on={siemOn} set={setSiemOn} />
      {siemOn && (<>
        {/* The file comes FIRST because it is the transport that works.

            This section used to open with a collector address, a port
            pre-filled with 514 and a UDP selector, with the file last
            under "Also write events to a file" -- so the layout taught
            an operator that the network is the path and the file is an
            extra. On Wazuh 5.0 it is the other way round: 5.0 removed
            the syslog receiver outright, so 514 reaches nothing, and an
            agent reading this file is the only way in. A form that
            steers towards a dead transport is the same silent failure
            as the rest of this feed, arriving through the layout. */}
        <Field label="Write events to a file"
          hint="For a collector agent running on this host to read and ship. One JSON object per line, no syslog header, rolled at 64 MB keeping one previous generation.">
          <input className="inp mono" value={siemFile}
            placeholder="/var/log/rpm/events.json"
            onChange={(e) => setSiemFile(e.target.value)} />
        </Field>
        {/* Why there is no Wazuh address on this screen.

            An operator looking at this section reasonably asks where
            the Wazuh server goes, and the honest answer is nowhere:
            RPM never speaks to a Wazuh manager. It writes a file; an
            agent on this host reads it and does the talking. Leaving
            that unsaid made the empty address box above look like a
            setting somebody had forgotten to fill in. */}
        <p className="hint">
          <b>How this reaches Wazuh 5.0.</b> Three steps, and RPM is only the first:
        </p>
        <ol className="hint" style={{ marginTop: 0, paddingLeft: 22 }}>
          <li>RPM appends every event to this file.</li>
          <li>
            A Wazuh agent tails it, named in a{" "}
            <span className="mono">&lt;localfile&gt;</span> block in{" "}
            <span className="mono">/var/ossec/etc/ossec.conf</span> with{" "}
            <span className="mono">&lt;log_format&gt;json&lt;/log_format&gt;</span>.
            Normally installed <b>on the host</b> rather than beside these
            containers: a Wazuh agent is a host agent, and its other modules —
            file integrity, SCA, rootcheck, the system&rsquo;s own logs — watch the
            machine. In a sidecar they watch a container instead, and the agent
            re-registers each time it is recreated. A sidecar sharing the volume
            still works if you cannot install on the host, and for shipping this
            file alone it costs you only those modules.
          </li>
          <li>That agent ships to your manager over mutual TLS on port 1517.</li>
        </ol>
        <p className="hint">
          <b>One agent, here — not one per frontend.</b> Every proxy sends what
          open-appsec saw to this control plane, and this is the only component
          that writes the file. Nine frontends still need one Wazuh agent, on the
          host serving this page. An agent enrolled on a frontend instead finds
          no file there and reports nothing, while the frontend itself looks
          perfectly healthy.
        </p>
        <p className="hint">
          <b>So there is no Wazuh address, and no enrolment, in this panel.</b> Nothing
          here would use them. The manager&rsquo;s address lives in the agent&rsquo;s own
          config, and the agent registers itself with a single-use token your Wazuh
          administrator issues — <span className="mono">agent-auth</span> on this host,
          outside RPM entirely. If forwarding is on and this file is filling, our side
          is done; whether anything arrives is then a question about the agent, not
          about this screen.
        </p>
        <p className="hint">
          <b>A file is the only transport Wazuh 5.0 accepts.</b> 5.0 removed the syslog
          receiver — removed, not deprecated — so a 5.0 manager pointed at port 514
          below is listening to nothing. The file must sit directly under{" "}
          <span className="mono">/var/log/rpm</span>; on the host it is the{" "}
          <span className="mono">rpm_events</span> volume, which is{" "}
          <span className="mono">/var/lib/docker/volumes/rpm_events/_data/</span> unless
          you replaced it with a bind mount. It is written mode{" "}
          <span className="mono">0640</span> by a container user with no account on the
          host, so the agent reads it as root. Decide between the volume and a bind
          mount <b>before</b> enrolling an agent: moving it afterwards leaves the agent
          tailing a file nobody writes, and nothing on either side says so.
        </p>
        <p className="hint">
          Decoders and rules are in <span className="mono">integrations/wazuh5/</span> for
          Wazuh 5.0, and <span className="mono">integrations/wazuh/</span> for 4.x. They turn
          each line into fields you can alert on, and rank an attack that was
          <b> not</b> blocked above one that was.
        </p>

        <Field label="Or send it over the network"
          hint="Syslog to a Graylog input, a Wazuh 4.x manager, or anything else that listens. Leave the address empty to use the file only.">
          <div className="fr">
            <input className="inp mono" value={siemHost} placeholder="wazuh.example.net"
              onChange={(e) => setSiemHost(e.target.value)} />
            <input className="inp mono" type="number" min={1} max={65535} value={siemPort}
              style={{ maxWidth: 120 }}
              onChange={(e) => setSiemPort(e.target.value)} />
            <select className="inp" style={{ maxWidth: 120 }} value={siemProto}
              onChange={(e) => setSiemProto(e.target.value)}>
              <option value="udp">UDP</option>
              <option value="tcp">TCP</option>
            </select>
          </div>
        </Field>
        <p className="hint">
          Port 514 is the syslog default. A Wazuh manager&rsquo;s 1514 is for its own
          agents and will not take this. UDP loses events silently under load and cannot
          tell you the port is closed; TCP tells you.
        </p>
        {/* Named for what it costs to switch off, not for what it is.
            The detection operators are told to care about most -- an
            administrator weakening protection, which is the first thing
            somebody does after reaching this panel -- is an AUDIT event.
            Calling this "configuration changes" invited people to turn it
            off as noise and silently lose exactly that. */}
        <Toggle label="Send administrator actions too"
          hint="Who changed what, alongside the attacks. Leave this on: an administrator weakening protection — a profile set to detect-only, an exception added — arrives on THIS feed, not the attack feed. It is the first thing an intruder does after reaching this panel, so turning it off removes the detection you most want."
          on={siemAudit} set={setSiemAudit} />
        <div style={{ marginTop: 10 }}>
          <button type="button" className="btn" disabled={siemTesting || (!siemHost.trim() && !siemFile.trim())}
            onClick={async () => {
              setSiemTesting(true);
              try {
                const r = await post<{ note?: string }>("/siem/test", {
                  siem_host: siemHost.trim(),
                  siem_file: siemFile.trim(),
                  siem_port: Number(siemPort) || 514,
                  siem_protocol: siemProto,
                });
                notify("ok", r.note || "Sent.");
              } catch (e) {
                notify("err", e instanceof Error ? e.message : String(e));
              } finally { setSiemTesting(false); }
            }}>
            {siemTesting ? "Sending…" : "Send a test line"}
          </button>
          <span className="hint" style={{ marginLeft: 10 }}>
            Uses what is in this form, saved or not — the file, the address, or both.
          </span>
        </div>
      </>)}
    </Section>

    <Section t="Public status page" n="what visitors can see about uptime">
      <Toggle label="Publish a status page at /status"
        hint="Unauthenticated, and empty until you also switch a site's own listing on — turning this on publishes nothing by itself."
        on={statusOn} set={setStatusOn} />
      {statusOn && (
        <Field label="Heading" hint="Shown at the top of the page. Empty means “Service status”.">
          <input className="inp" value={statusTitle} placeholder="Service status"
            onChange={(e) => setStatusTitle(e.target.value)} />
        </Field>
      )}
      <p className="hint">
        It shows a host name, up or down, and a 30-day percentage. Never backends, node
        names, addresses, or why a check failed: “down”, not “connection refused to
        10.0.0.4:8080”, which would be an inventory for anyone mapping the estate.
      </p>
    </Section>

    <Section t="Mail relay" n="where alerts are sent from">
      <MailRelay />
    </Section>

    <Section t="GeoIP licence key" n="the country database">
      <MaxMindKey onSaved={() => onChanged()} />
    </Section>

    <Section t="CrowdSec console" n="enrollment and collections">
      <CSConsole />
    </Section>

    <Section t="Where the proxies are" n="the centre of the attack map">
      <FleetLocation value={loc} onChange={setLoc}
        onSettled={() => setLocLoaded(true)} />
    </Section>

    <SaveBar formKey="settings-page" ownSave={save} busy={busy}
      values={loaded && locLoaded ? { allow, trusted, loc, failOpen, failMode,
        statusOn, statusTitle, acmeOn, acmeEmail, acmeDir,
        siemOn, siemHost, siemPort, siemProto, siemAudit } : null} />

  </>);
}


type Providers = {
  current: string;
  crowdsec: {
    available: boolean; name?: string; bytes?: number;
    modified?: string; built_on?: string; age_days?: number;
    stale: boolean; detail: string;
  };
  attribution: string;
  note: string;
};

/** Where the country database comes from.
 *
 *  Until now the only answer was a MaxMind account, which means
 *  creating a credential and storing it here to fetch a file that
 *  CrowdSec, on this same host, already downloads. Both are read at
 *  run time on your own machine, so neither redistributes anything —
 *  this project ships no MaxMind data.
 */


/** How a trial apply behaves here.
 *
 *  The right length is a property of the installation, not of the
 *  code: somebody sitting in front of the screen wants a minute, and
 *  somebody checking from another network wants twenty.
 */
function TrialSettings() {
  // Registers what it can save; the page owns the button.
  const [t, setT] = useState<{ trial_enabled: boolean; trial_seconds: number } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    get<{ trial: { trial_enabled: boolean; trial_seconds: number } }>("/apply/state")
      .then((d) => setT(d.trial)).catch(() => setT(null));
  }, []);
  if (!t) return null;
  return (
    <div className="card" style={{ padding: 15, marginBottom: 14 }}>
      <div className="tog">
        <div>
          <div className="tl">Offer a trial when applying</div>
          <div className="th">{t.trial_enabled
            ? "Applying offers a trial as well as a permanent apply."
            : "Every apply is permanent."}</div>
        </div>
        <input className="sw" type="checkbox" checked={t.trial_enabled}
          aria-label="Offer a trial when applying"
          onChange={(e) => setT({ ...t, trial_enabled: e.target.checked })} />
      </div>
      <Field label="Trial length (seconds)"
        hint="How long the change stays before the previous configuration comes back on its own. Long enough to check the thing you changed, short enough that a lockout is an inconvenience rather than an outage.">
        <input type="number" min={15} max={3600} value={t.trial_seconds}
          onChange={(e) => setT({ ...t, trial_seconds: Number(e.target.value) })} />
      </Field>
      <p className="hint" style={{ marginBottom: 0 }}>
        A trial rolls back by re-activating the bundle already on each proxy, so it
        works even when the change that needs undoing is the one that cut this panel
        off. Your edits stay; only what the proxies run goes back.
      </p>
    </div>
  );
}


/** Where to draw the fleet on the attack map.
 *
 *  Arcs converging on an arbitrary point are a picture; converging on
 *  where the proxies actually sit is a map. Guessed from their own
 *  public address when the GeoIP database can place it, and
 *  overridable because a guess from a hosting provider's address is
 *  often wrong by a continent.
 */
function FleetLocation({ value, onChange, onSettled }: {
  value: { lat: string; lon: string; place: string };
  onChange: (v: { lat: string; lon: string; place: string }) => void;
  // Called once this card's own request has finished, whether it
  // answered or failed. The page cannot take a baseline for
  // "unchanged" until the value it will compare against has arrived.
  onSettled: () => void;
}) {
  const [d, setD] = useState<{ lat: number | null; lon: number | null; source: string; note?: string } | null>(null);
  const lat = value.lat, lon = value.lon;
  // Typing coordinates by hand means the stored name no longer
  // describes them, so it is dropped rather than left to mislead.
  const setLat = (v: string) => onChange({ lat: v, lon, place: "" });
  const setLon = (v: string) => onChange({ lat, lon: v, place: "" });
  const [place, setPlace] = useState(value.place || "");
  const [hits, setHits] = useState<{ lat: string; lon: string; name: string }[]>([]);
  const [finding, setFinding] = useState(false);
  const [findNote, setFindNote] = useState("");

  const find = async (q: string) => {
    setFinding(true); setFindNote(""); setHits([]);
    try {
      const r = await get<any>(`/fleet/geocode?q=${encodeURIComponent(q.trim())}`);
      if (r.ok) setHits(r.results);
      else setFindNote(r.note || "Nothing matched that place.");
    } catch (e: any) {
      setFindNote(e.message);
    } finally { setFinding(false); }
  };
  // Look while you type, not when you ask. Waiting for a button is a
  // step nobody needs: you know you have finished typing "Cremona"
  // without telling anyone. Debounced, because the service behind this
  // is free and rate-limited to about a request a second, and a lookup
  // per keystroke would earn the timeouts it already needed a retry for.
  useEffect(() => {
    const q = place.trim();
    if (q.length < 3) { setHits([]); setFindNote(""); return; }
    const t = setTimeout(() => void find(q), 450);
    return () => clearTimeout(t);
  }, [place]);

  const [busy, setBusy] = useState(false);
  const load = () => get<any>("/fleet/location").then((x) => {
    setD(x);
    onChange({
      lat: x.lat == null ? "" : String(x.lat),
      lon: x.lon == null ? "" : String(x.lon),
      place: x.place || "",
    });
    // The box says back what was chosen, not just where it was.
    if (x.place) setPlace(x.place);
    onSettled();
  }).catch(() => { setD(null); onSettled(); });
  useEffect(() => { load(); }, []);
  if (!d) return null;
  return (
    <div className="card" style={{ padding: 15, marginBottom: 14 }}>
      <p className="hint" style={{ marginTop: 0 }}>
        {d.lat != null
          ? <>Currently <b>{d.lat.toFixed(2)}, {d.lon!.toFixed(2)}</b> — {d.source}.</>
          : d.note}
      </p>
      <Field label="Find it by name"
        hint="A city, an address, a data centre — whatever names the place.">
        <div className="row" style={{ gap: 8 }}>
          <input value={place} style={{ flex: 1 }}
            placeholder="Frankfurt, or 10 Downing Street"
            onChange={(e) => setPlace(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") void find(place); }} />
          {finding && <span className="state" style={{ alignSelf: "center" }}>Looking…</span>}
        </div>
      </Field>
      {hits.length > 0 && (
        <div className="card geocard" style={{ margin: "8px 0 12px" }}>
          {hits.map((h, i) => (
            <div className="mixrow" key={i} style={{ cursor: "pointer" }}
              onClick={() => {
                // Both at once, and the name with them. Calling setLat
                // then setLon sent two whole objects built from the
                // values captured when this row was drawn, so the
                // second overwrote the first with the previous
                // latitude -- which is why choosing a city appeared to
                // do nothing.
                onChange({ lat: h.lat, lon: h.lon, place: h.name });
                setPlace(h.name);
                setHits([]);
              }}>
              <span className="nm">{h.name}</span>
              <span className="sub mono">{Number(h.lat).toFixed(3)}, {Number(h.lon).toFixed(3)}</span>
            </div>))}
          <p className="hint" style={{ margin: "6px 10px 8px" }}>
            Choose one and it fills the coordinates below. Looked up through
            OpenStreetMap as you type, a moment after you stop, sending only what
            you typed. Saving the page keeps it.
          </p>
        </div>)}
      {findNote && <p className="state">{findNote}</p>}

      <div className="grid2">
        <Field label="Latitude" hint="−90 to 90. Positive is north.">
          <input value={lat} inputMode="decimal" placeholder="43.77"
            onChange={(e) => setLat(e.target.value)} /></Field>
        <Field label="Longitude" hint="−180 to 180. Positive is east.">
          <input value={lon} inputMode="decimal" placeholder="11.26"
            onChange={(e) => setLon(e.target.value)} /></Field>
      </div>
      <div className="row" style={{ gap: 10, marginTop: 11 }}>
        {/* No save here. The page has one, at the bottom, and a card with
            its own button beside a bar reading "Everything saved" is two
            answers to one question. Editing these boxes makes the page
            dirty and that bar saves them. */}
        <button className="btn" disabled={busy} onClick={async () => {
          setBusy(true);
          try {
            await put("/fleet/location", { lat: null, lon: null });
            notify("ok", "Cleared — it will be guessed again."); load();
          } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
        }}>Clear and guess</button>
      </div>
    </div>
  );
}


/** The country database, on its own screen.
 *
 *  It was a heading inside Settings, between unrelated controls,
 *  while being the thing two other screens quietly depend on: country
 *  rules refuse to apply without it, and the attack map cannot place
 *  anything. That is not a setting, it is a piece of infrastructure.
 */
function MaxMindKey({ onSaved }: { onSaved: () => void }) {
  const [p, setP] = useState<any | null>(null);
  const [edition, setEdition] = useState("GeoLite2-Country");
  const [account, setAccount] = useState("");
  const [key, setKey] = useState("");
  const [auto, setAuto] = useState(true);
  const [hours, setHours] = useState(168);
  const [step, setStep] = useState<string | null>(null);
  const [result, setResult] = useState<any | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    get<any>("/geoip/source").then((d) => {
      setP(d);
      setEdition(d.edition || "GeoLite2-Country");
      setAccount(d.account_id || "");
      setAuto(d.auto_refresh ?? true);
      setHours(d.every_hours || 168);
    }).catch(() => setP({}));
  }, []);
  if (!p) return null;
  return (
    <div className="card" style={{ padding: 15, margin: "0 0 14px" }}>
      <p className="hint" style={{ marginTop: 0 }}>
        Create a licence key at <span className="mono">maxmind.com</span> under
        <b> My Account → Manage License Keys</b>. A free GeoLite2 account is
        enough. The key is stored encrypted and never shown again.
        {p.has_key && <> A key is already stored — leave this blank to keep it.</>}
      </p>
      <div className="grid2">
        <Field label="Edition" hint="Country is small and is all the country rules need.">
          <select className="sel" value={edition} onChange={(e) => setEdition(e.target.value)}>
            <option value="GeoLite2-Country">GeoLite2-Country</option>
            <option value="GeoLite2-City">GeoLite2-City — larger; adds coordinates for the attack map</option>
          </select>
        </Field>
        <Field label="Account ID" hint="Optional. MaxMind shows it beside the key; the download does not need it.">
          <input value={account} onChange={(e) => setAccount(e.target.value)} placeholder="optional" />
        </Field>
      </div>
      <Field label="Licence key"
        hint={p.has_key ? "Blank keeps the stored one." : "Required before a refresh can fetch anything."}>
        <input type="password" autoComplete="off" value={key}
          onChange={(e) => setKey(e.target.value)}
          placeholder={p.has_key ? "•••••••• stored" : "paste the key"} />
      </Field>
      <div className="tog" style={{ paddingLeft: 0, paddingRight: 0 }}>
        <div>
          <div className="tl">Fetch it again on a schedule</div>
          <div className="th">
            Country assignments drift as addresses are reallocated, so a database
            left alone puts real visitors in the wrong country.
          </div>
        </div>
        <input className="sw" type="checkbox" checked={auto}
          onChange={(e) => setAuto(e.target.checked)} />
      </div>
      {auto && (
        <Field label="Every" hint="MaxMind publishes GeoLite2 twice a week; weekly is plenty.">
          <select className="sel" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            <option value={24}>day</option>
            <option value={72}>three days</option>
            <option value={168}>week</option>
            <option value={720}>month</option>
          </select>
        </Field>
      )}
      <div className="row" style={{ gap: 10, marginTop: 12 }}>
        <button className="btn primary" disabled={busy || !!step} onClick={async () => {
          setBusy(true); setResult(null);
          try {
            await put("/geoip/source", {
              edition, account_id: account, licence_key: key,
              auto_refresh: auto, every_hours: hours,
            });
          } catch (e: any) {
            notify("err", e.message); setBusy(false); return;
          }
          setBusy(false);
          // Fetch straight away rather than telling somebody to press
          // another button: saving a key is only ever a prelude to
          // using it, and "Saved, now refresh" left them wondering
          // whether the key was any good.
          setStep("Asking MaxMind for " + edition + "…");
          try {
            await post("/geoip/refresh", {});
            const g = await get<any>("/geoip");
            setResult({ ok: true, info: g });
            setStep(null);
            notify("ok", "Database fetched.");
            onSaved();
          } catch (e: any) {
            setResult({ ok: false, error: e.message }); setStep(null);
          }
        }}>{busy ? "Saving…" : step ? "Fetching…" : "Fetch the database now"}</button>

      </div>

      {step && (
        <div className="card" style={{ padding: 13, marginTop: 12 }}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <b>{step}</b><span className="sub">this can take a minute</span>
          </div>
          <div className="prog"><span /></div>
          <p className="hint" style={{ marginBottom: 0 }}>
            The bar does not show how far along it is, because MaxMind does
            not say how large the file is until it has sent it. It stops when
            the download finishes or fails.
          </p>
        </div>)}

      {result && (
        <div className={`card ${result.ok ? "" : "bad"}`} style={{ padding: 13, marginTop: 12 }}>
          {result.ok ? (<>
            <b>Fetched.</b>{" "}
            {result.info?.database ? (
              <span className="mono">{result.info.database.filename}</span>
            ) : "The database is stored."}
            <p className="hint" style={{ marginBottom: 0 }}>
              Stored here. It reaches the proxies with the next apply — country
              rules do not change until it does.
            </p>
          </>) : (<>
            <b>MaxMind refused it.</b>
            <p className="hint" style={{ marginBottom: 0 }}>{result.error}</p>
            <p className="hint" style={{ marginBottom: 0 }}>
              The key is saved either way, so correct it above and try again.
              A key that works for one edition can be refused for another.
            </p>
          </>)}
        </div>)}
    </div>
  );
}

/** The one save on the page.
 *
 *  Five buttons meant five chances to save one section and walk away
 *  from the other four, with nothing on screen saying which were
 *  still outstanding. Sections register what they can save; this
 *  presses all of them, and says plainly when there is nothing to do.
 */
