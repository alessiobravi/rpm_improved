import { useState } from "react";
import { post } from "./api";
import { Drawer, Field, Pill } from "./ui";
import { notify } from "./Toasts";

/** Exempting one rule, on one host, under one path.
 *
 *  The incident this exists for took a shell session: read the rule id
 *  out of `cscli alerts inspect`, hand-write an AppSec config, validate
 *  it in a throwaway engine, repoint the acquisition, restart. Every
 *  step mechanical except the decision.
 *
 *  So the decision is what this asks for, and it shows what stays
 *  protected — because the operator's real question is not "how do I
 *  write this" but "what am I giving up".
 */
export function ExemptRule({ ruleID, ruleName, host, uri, alertID, onClose, onDone }: {
  ruleID: string;
  ruleName?: string;
  host?: string;
  uri?: string;
  alertID?: number;
  onClose: () => void;
  onDone?: () => void;
}) {
  // A path prefix, not the exact URI: /api/page/CALC-014 was one of a
  // family, and exempting only that one leaves the next identifier to
  // trip the same rule tomorrow.
  const suggested = (() => {
    const p = (uri || "").split("?")[0];
    const parts = p.split("/").filter(Boolean);
    return parts.length > 1 ? "/" + parts.slice(0, -1).join("/") + "/" : p || "";
  })();

  const [h, setH] = useState(host || "");
  const [path, setPath] = useState(suggested);
  const [band, setBand] = useState("outofband");
  const [reason, setReason] = useState(
    ruleName ? `${ruleName} false positive on legitimate traffic` : "");
  const [busy, setBusy] = useState(false);

  const fleetWide = h.trim() === "";

  return (
    <Drawer title={`Exempt rule ${ruleID}`} onClose={onClose} fit
      footer={<>
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={busy} onClick={async () => {
          setBusy(true);
          try {
            await post("/crowdsec/exemptions", {
              rule_id: ruleID, band, host: h.trim(),
              path_prefix: path.trim(), reason, from_alert: alertID,
              fleet_wide: fleetWide,
            });
            notify("ok", "Saved. CrowdSec validates it before it takes effect.");
            onDone?.(); onClose();
          } catch (e: any) {
            notify("err", e.message);
          } finally { setBusy(false); }
        }}>Exempt it</button>
      </>}>

      <p className="hint" style={{ marginTop: 0 }}>
        {ruleName ? <><b>{ruleID}</b> — {ruleName}.{" "}</> : <><b>{ruleID}</b>.{" "}</>}
        This stops that one rule firing where you say, and nothing else.
      </p>

      <Field label="On this host"
        hint="Leave empty only if you mean every host — it will ask you to confirm.">
        <input value={h} onChange={(e) => setH(e.target.value)}
          placeholder="devops.example.com" />
      </Field>

      <Field label="Under this path"
        hint="A prefix, not one URL. The address that tripped it is usually one of a family.">
        <input value={path} onChange={(e) => setPath(e.target.value)}
          placeholder="/api/page/" />
      </Field>

      <Field label="Why"
        hint="Read by whoever reviews this in ninety days, which may be you.">
        <input value={reason} onChange={(e) => setReason(e.target.value)} />
      </Field>

      <Field label="How the rule runs"
        hint="CRS scores out of band and a scenario bans later; vpatch and generic rules refuse inline. Getting this wrong exempts nothing, silently.">
        <select className="sel" value={band} onChange={(e) => setBand(e.target.value)}>
          <option value="outofband">out of band — scores, then a scenario bans (CRS)</option>
          <option value="inband">inline — refuses the request itself (vpatch, generic)</option>
        </select>
      </Field>

      {/* The operator's real question. */}
      <div className="updhow" style={{ marginTop: 14 }}>
        <p style={{ marginTop: 0 }}><b>What stays protected</b></p>
        <ul style={{ margin: "0 0 0 18px", padding: 0 }}>
          <li>Rule {ruleID} on <b>{fleetWide ? "— nothing, you are exempting every host" : "every other host"}</b></li>
          <li>Rule {ruleID} on <b>every other path</b>{path.trim() ? "" : " — nothing, you have named no path"}</li>
          <li><b>Every other rule</b> here, including other SQL injection rules</li>
          <li><b>IP banning</b> on this path, for addresses that earn it elsewhere</li>
        </ul>
      </div>

      {fleetWide && (
        <p className="state" style={{ marginBottom: 0 }}>
          <Pill k="crit" nb>every host</Pill>{" "}
          With no host named, this turns rule {ruleID} off across the fleet. That
          is occasionally right and usually not.
        </p>)}

      <p className="hint" style={{ marginBottom: 0 }}>
        Written as a local config, never as an edit to the shipped rules — a hub
        upgrade cannot revert it. CrowdSec validates it against a copy of its
        own configuration before it is applied; if it does not load, nothing
        changes and the panel says so.
      </p>
    </Drawer>
  );
}
