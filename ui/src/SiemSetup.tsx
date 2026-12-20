import { useState } from "react";

// The commands for onboarding a Wazuh agent, filled in with this
// installation's own values.
//
// Not a wizard, and it does not pretend to be one. Steps 1 and 4 install
// a system service on the host and redeem a credential issued by someone
// else's manager; a web panel that could do either would be a worse
// security property than the one it is protecting. What a panel CAN do
// is stop the operator transcribing a path by hand, because the path is
// the thing that goes wrong.
//
// It goes wrong in a specific way worth naming. The box above this one
// asks for the path RPM writes to, which is inside the container --
// /var/log/rpm/events.json. The agent runs on the host and cannot see
// that path at all; it must be told the Docker volume underneath. The
// two look interchangeable, the agent reports success either way, and
// the feed stays empty. Four days of this integration went to exactly
// that mistake. The snippet below does the translation.

const CONTAINER_PREFIX = "/var/log/rpm/";
const VOLUME_ROOT = "/var/lib/docker/volumes/rpm_events/_data/";

export function hostPathFor(feed: string): { path: string; derived: boolean } {
  const f = (feed || "").trim();
  if (f.startsWith(CONTAINER_PREFIX)) {
    return { path: VOLUME_ROOT + f.slice(CONTAINER_PREFIX.length), derived: true };
  }
  // A bind mount, or a path we do not recognise. Saying so is better
  // than generating a confident wrong answer, which is the failure this
  // whole screen exists to prevent.
  return { path: f || CONTAINER_PREFIX + "events.json", derived: false };
}

// Defined at module scope on purpose. Inside the component these would
// be a new function identity on every render, so React would unmount and
// remount the whole subtree -- and the textareas would lose focus and
// selection every time the feed path above was edited with the block
// open.
function Step({ n, title, children }:
  { n: number; title: string; children: React.ReactNode }) {
  return (
    <div style={{ marginTop: 14 }}>
      <div style={{ fontWeight: 600, marginBottom: 4 }}>{n}. {title}</div>
      {children}
    </div>
  );
}

function Snippet({ id, text, rows, copied, onCopy }:
  { id: string; text: string; rows: number; copied: string;
    onCopy: (id: string, text: string) => void }) {
  return (
    <div style={{ marginTop: 6 }}>
      <textarea className="cmdbox" readOnly spellCheck={false} rows={rows}
        aria-label={id} value={text}
        onFocus={(e) => e.currentTarget.select()} />
      <button type="button" className="btn" style={{ marginTop: 6 }}
        onClick={() => onCopy(id, text)}>
        {copied === id ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

export function SiemSetup({ feed }: { feed: string }) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState("");

  const copy = (what: string, text: string) => {
    navigator.clipboard?.writeText(text).then(
      () => { setCopied(what); setTimeout(() => setCopied(""), 1600); },
      () => undefined);
  };

  const { path: hostPath, derived } = hostPathFor(feed);

  const localfile =
    `  <localfile>\n` +
    `    <log_format>json</log_format>\n` +
    `    <location>${hostPath}</location>\n` +
    `  </localfile>`;

  const composeFragment =
    `services:\n` +
    `  rpm-core:\n` +
    `    volumes:\n` +
    `      - /var/ossec/var/run:/host/wazuh:ro\n` +
    `    group_add:\n` +
    `      - "988"`;

  return (
    <div style={{ marginTop: 12 }}>
      <button type="button" className="btn" onClick={() => setOpen(!open)}>
        {open ? "Hide the agent setup steps" : "Show the agent setup steps"}
      </button>

      {open && (<div style={{ marginTop: 8 }}>
        <p className="hint">
          Four steps, on <b>this host</b>, as root. Two of them are filled in with
          your values below; the other two need a package manager and a token from
          your Wazuh manager, neither of which this panel can reach. The live panel
          above tells you when it has worked — you do not have to infer it.
        </p>

        <Step n={1} title="Install the agent">
          <p className="hint">
            Distribution-specific, and the one step with nothing to generate.{" "}
            <a href="https://github.com/alessiobravi/rpm_improved/blob/main/docs/WAZUH-ONBOARDING.md"
               target="_blank" rel="noreferrer">The runbook</a> has the repository
            and the package name for 5.x.
          </p>
        </Step>

        <Step n={2} title="Point the agent at this feed">
          <p className="hint">
            Inside <span className="mono">&lt;ossec_config&gt;</span> in{" "}
            <span className="mono">/var/ossec/etc/ossec.conf</span>.{" "}
            {derived ? (<>
              <b>Note the path is not the one in the box above.</b> RPM writes{" "}
              <span className="mono">{feed.trim()}</span> from inside its container;
              the agent runs on the host and has to be given the Docker volume
              underneath, which is what this says.
            </>) : (<>
              <b>Check this path.</b> It is not on the stock{" "}
              <span className="mono">rpm_events</span> volume, so this panel cannot
              translate it — if you bind-mounted a host directory, use the host side
              of that mount, not the container side.
            </>)}
          </p>
          <Snippet id="localfile" text={localfile} rows={4}
            copied={copied} onCopy={copy} />
        </Step>

        <Step n={3} title="Let this panel read the agent's state">
          <p className="hint">
            What makes the live panel above work. Already present in{" "}
            <span className="mono">deploy/compose.yaml</span> from 0.9.1 — add it
            only if your compose predates that. <b>Add to the existing service,
            do not replace it:</b> a volumes list that is pasted over loses every
            other mount.{" "}
            <b>Check the group id first</b> with{" "}
            <span className="mono">getent group wazuh</span> — 988 is common and not
            universal, and a wrong one costs nothing but the panel staying blank.
          </p>
          <Snippet id="compose" text={composeFragment} rows={6}
            copied={copied} onCopy={copy} />
        </Step>

        <Step n={4} title="Enrol, then start it">
          <p className="hint">
            The token comes from your Wazuh manager and carries its address and
            trust anchor, which is why neither appears on this screen.{" "}
            <span className="mono">WAZUH_MANAGER</span> does nothing on 5.0.
          </p>
          <Snippet id="enrol" rows={2} copied={copied} onCopy={copy}
            text={"wazuh-agent-auth --token-file /root/token\nsystemctl enable --now wazuh-agent"} />
          <p className="hint">
            <b>Both lines.</b> Enrolling does not start the agent, and starting it
            does not survive a reboot unless it is enabled — this lab lost its feed
            to exactly that, silently, with every container healthy.
          </p>
        </Step>
      </div>)}
    </div>
  );
}
