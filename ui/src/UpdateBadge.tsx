import { useEffect, useState } from "react";
import { get } from "./api";
import { Drawer } from "./ui";

/** Tells the operator a newer release exists, and how to take it.
 *
 *  Deliberately not an automatic upgrade. Pulling a new image under a
 *  running reverse proxy is the operator's decision and their
 *  maintenance window, so this reports and explains, and the commands
 *  are theirs to run.
 */
type Release = {
  version: string;
  name: string;
  published_at: string;
  notes: string;
  url: string;
};

type State = {
  installed: string;
  latest: string;
  available: boolean;
  releases: Release[];
  checked_at: string;
  note?: string;
};

export function UpdateBadge() {
  const [st, setSt] = useState<State | null>(null);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    let live = true;
    const read = () =>
      get<State>("/update")
        .then((r) => { if (live) setSt(r); })
        .catch(() => { /* the panel works without this */ });
    read();
    // The server checks every six hours; this only re-reads what it
    // already holds, so it is cheap and never hits GitHub itself.
    const t = setInterval(read, 15 * 60 * 1000);
    return () => { live = false; clearInterval(t); };
  }, []);

  // Nothing to say: no badge at all, rather than a grey one. An icon
  // that is always there teaches people not to look at it.
  if (!st?.available) return null;

  return (
    <>
      <button className="iconbtn updbtn" onClick={() => setOpen(true)}
        title={`Version ${st.latest} is available — you are on ${st.installed}`}
        aria-label={`Update available: version ${st.latest}`}>
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8"
          strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M8 2.6V10.4" /><path d="M4.6 7 8 10.4 11.4 7" />
          <path d="M2.6 11v1.8a1 1 0 0 0 1 1h8.8a1 1 0 0 0 1-1V11" />
        </svg>
      </button>
      {open && <UpdateSheet st={st} onClose={() => setOpen(false)} />}
    </>
  );
}

function UpdateSheet({ st, onClose }: { st: State; onClose: () => void }) {
  const many = st.releases.length > 1;
  return (
    <Drawer title="An update is available" onClose={onClose} fit>
      <div className="updvers">
        <div>
          <span className="updlbl">Installed</span>
          <strong className="updnum">{st.installed}</strong>
        </div>
        <span className="updarrow" aria-hidden="true">→</span>
        <div>
          <span className="updlbl">Available</span>
          <strong className="updnum updnew">{st.latest}</strong>
        </div>
      </div>

      {/* Every release between the two, not only the newest: someone
          several versions behind is taking all of them at once and
          should see what that includes. */}
      <h4 className="updh">
        {many ? `What changed across these ${st.releases.length} releases` : "What changed"}
      </h4>
      {st.releases.map((r) => (
        <section className="updrel" key={r.version}>
          <header>
            <strong>{r.name || r.version}</strong>
            {r.published_at && (
              <span className="updwhen">{r.published_at.slice(0, 10)}</span>
            )}
          </header>
          <pre className="updnotes">{(r.notes || "No notes were published with this release.").trim()}</pre>
          {r.url && (
            <a className="updlink" href={r.url} target="_blank" rel="noreferrer noopener">
              Read it on GitHub
            </a>
          )}
        </section>
      ))}

      {/* Kept apart from the notes on purpose: this is the part
          somebody acts on, and it should not be hunted for at the
          bottom of a changelog. */}
      <h4 className="updh">How to take it</h4>
      <div className="updhow">
        <p>
          From the directory holding your <code>compose.yaml</code>. The images
          are published for each release, so nothing is built on your machine.
        </p>
        <pre className="updcmd">{[
          "docker compose pull",
          "docker compose up -d",
        ].join("\n")}</pre>
        <p className="updnote">
          The database migrates itself on first start of the new core. Your
          configuration, certificates and backups are untouched. Nodes pick up
          the new bundle on their next apply.
        </p>
      </div>

      {st.checked_at && (
        <p className="updchecked">Last checked {st.checked_at.replace("T", " ").slice(0, 16)} UTC</p>
      )}
    </Drawer>
  );
}
