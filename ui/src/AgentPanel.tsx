import { useEffect, useState } from "react";
import { get } from "./api";

/** What the collector agent on this host is doing with the feed.
 *
 *  The SIEM screen could say what RPM does and nothing about whether it
 *  arrives, so "is this working?" was answered by someone with a shell
 *  reading two state files the agent writes anyway. This reads the same
 *  two and says so on the screen.
 *
 *  It distinguishes three states, and the third is the one that matters:
 *  working, broken, and **cannot see**. A panel that renders "cannot
 *  see" as "broken" sends somebody to fix an agent that is fine.
 */
type Agent = {
  visible: boolean;
  why?: string;
  connected: boolean;
  status?: string;
  last_keepalive_at?: string;
  sent: number;
  failed: number;
  reading: boolean;
  location?: string;
  events: number;
  bytes: number;
  drops: number;
  window_end?: string;
};

type Reply = { agent: Agent; stale: boolean; feed: string };

export function AgentPanel({ feed }: { feed: string }) {
  const [d, setD] = useState<Reply | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    let live = true;
    const load = () => {
      get<Reply>("/siem/agent")
        .then((r) => { if (live) { setD(r); setErr(""); } })
        .catch((e: any) => { if (live) setErr(e.message); });
    };
    load();
    // Slow on purpose. The numbers come from a file the agent rewrites
    // every few seconds; polling faster shows the same values and makes
    // the screen look busier than the thing it is watching.
    const t = setInterval(load, 10000);
    return () => { live = false; clearInterval(t); };
  }, []);

  if (err) return <p className="hint">Could not read the agent's state: {err}</p>;
  if (!d) return <div className="agentbox"><span className="sub">Checking…</span></div>;

  const a = d.agent;

  if (!a.visible) {
    return (
      <div className="agentbox">
        <div className="agenthead">
          <span className="dot unknown" />
          <b>Cannot see the agent from in here</b>
        </div>
        <p className="sub" style={{ margin: "6px 0 10px" }}>
          RPM runs in a container and the agent runs on the host, so this
          panel can only report on the agent if you let it look. This is not
          an error and the agent may be perfectly healthy — we simply cannot
          say. Add a read-only mount and this fills in:
        </p>
        <pre className="mono sub" style={{ margin: 0 }}>
  rpm-core:{"\n"}    volumes:{"\n"}      - /var/ossec/var/run:/host/wazuh:ro
        </pre>
      </div>
    );
  }

  const good = a.connected && a.reading && a.drops === 0 && a.failed === 0 && !d.stale;
  const bad = !a.connected || d.stale;

  return (
    <div className={`agentbox${good ? " ok" : bad ? " bad" : " warn"}`}>
      <div className="agenthead">
        <span className={`dot ${good ? "ok" : bad ? "bad" : "warn"}`} />
        <b>
          {d.stale ? "The agent has stopped checking in"
            : a.connected ? (a.reading ? "Connected, and reading this feed"
              : "Connected, but not reading this feed")
            : "Not connected to a manager"}
        </b>
      </div>

      <div className="agentgrid">
        <div>
          <span className="sub">Agent</span>
          <b>{a.status || "unknown"}</b>
        </div>
        <div>
          <span className="sub">Last check-in</span>
          <b>{a.last_keepalive_at || "—"}</b>
        </div>
        <div>
          <span className="sub">Messages sent</span>
          <b>{a.sent.toLocaleString()}</b>
        </div>
        <div>
          <span className={a.failed ? "sub warn" : "sub"}>Failed</span>
          <b className={a.failed ? "bad" : ""}>{a.failed.toLocaleString()}</b>
        </div>
      </div>

      {a.reading ? (
        <>
          <div className="agentgrid">
            <div>
              <span className="sub">Lines read from this file</span>
              <b>{a.events.toLocaleString()}</b>
            </div>
            <div>
              <span className={a.drops ? "sub warn" : "sub"}>Dropped</span>
              <b className={a.drops ? "bad" : ""}>{a.drops.toLocaleString()}</b>
            </div>
          </div>
          <p className="sub" style={{ margin: "8px 0 0" }}>
            The agent sees it at <span className="mono">{a.location}</span>
            {a.window_end && <> · counted to {a.window_end}</>}
          </p>
        </>
      ) : (
        <p className="sub" style={{ margin: "8px 0 0" }}>
          The agent is running but has no <span className="mono">&lt;localfile&gt;</span>{" "}
          entry for <span className="mono">{feed || "this file"}</span>. It is
          shipping its own logs and none of ours. Add the block, then restart it:
          <br />
          <span className="mono">
            &lt;localfile&gt;&lt;log_format&gt;json&lt;/log_format&gt;&lt;location&gt;…/events.json&lt;/location&gt;&lt;/localfile&gt;
          </span>
        </p>
      )}

      {/* Counting lines read is not the same as proving they arrived. */}
      <p className="sub" style={{ margin: "10px 0 0" }}>
        These numbers are the agent&rsquo;s, and they stop at the manager&rsquo;s
        door. An event that reaches a 5.0 manager and matches no decoder is
        discarded <b>silently</b>, so a green panel here still needs one named
        event retrieved from the indexer before the path is proven.
      </p>
    </div>
  );
}
