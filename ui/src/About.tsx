import { useEffect, useState } from "react";
import { Lockup } from "./brand";
import { Loading } from "./ui";
import { get } from "./api";

type AboutInfo = {
  name: string; long_name: string; author: string;
  version: string; licence: string; licences: string;
  brand_name?: string; brand_tagline?: string;
  brand_logo_url?: string; brand_hide_author?: boolean;
};

type UpdState = {
  installed: string; latest: string; available: boolean;
  releases: { version: string }[]; note?: string;
};

export function About() {
  const [info, setInfo] = useState<AboutInfo | null>(null);
  const [upd, setUpd] = useState<UpdState | null>(null);

  useEffect(() => {
    get<UpdState>("/update").then(setUpd).catch(() => setUpd(null));
  }, []);

  useEffect(() => {
    fetch("/api/v1/about", { credentials: "include" })
      .then((r) => r.json()).then(setInfo).catch(() => setInfo(null));
  }, []);

  if (!info) return <Loading />;

  return (
    <div className="aboutwrap">
      <div className="card aboutcard">
        <div style={{ display: "flex", justifyContent: "center", marginBottom: 14 }}>
          {info.brand_logo_url
            ? <img src={info.brand_logo_url} alt="" style={{ maxHeight: 92, maxWidth: 420 }} />
            : <Lockup size={78} />}
        </div>
        {info.brand_name ? (<>
          <div style={{ fontSize: 16, fontWeight: 600 }}>{info.brand_name}</div>
          {info.brand_tagline && <div className="sec" style={{ marginTop: 3 }}>{info.brand_tagline}</div>}
          {/* Attribution stays whatever the branding says. The licences
              require it, and a notice that can be switched off is a notice
              that will be. brand_hide_author only makes it quieter. */}
          <div className="sec" style={{ marginTop: 9, fontSize: 12 }}>
            {info.brand_hide_author
              ? <>Built on RPM Improved</>
              : <>Built on <b>RPM</b> (Reverse Proxy Manager Improved) by {info.author}</>}
          </div>
        </>) : (
          <div style={{ fontSize: 15 }}>
            <b>RPM</b> (Reverse Proxy Manager Improved) by {info.author}
          </div>
        )}
        {/* The version, said in words rather than left as a bare
            string nobody is sure the meaning of, and the update state
            beside it so this page answers "am I current?" too. */}
        <div className="aboutver">
          <span className="aboutverlbl">Installed version</span>
          <strong className="aboutvernum">{info.version}</strong>
          {upd?.available
            ? <a className="aboutupd" href="#dashboard" title="Open the panel's update notice">
                Version {upd.latest} is available
                {upd.releases.length > 1 ? ` — ${upd.releases.length} releases ahead` : ""}
              </a>
            : upd && !upd.note
              ? <span className="aboutcur">This is the current release</span>
              : upd?.note
                ? <span className="aboutunk">{upd.note}</span>
                : null}
        </div>
      </div>

      <div className="card" style={{ padding: "20px 22px", marginTop: 14 }}>
        <h3 style={{ margin: "0 0 9px", fontSize: 14 }}>What this is</h3>
        <p style={{ margin: "0 0 10px", lineHeight: 1.65 }}>
          A reverse proxy manager built on <b>stock nginx</b>, with a web
          application firewall, geography rules, access lists and community-sourced IP blocking
          in one interface, across as many proxies as you run.
        </p>
        <p style={{ margin: "0 0 10px", lineHeight: 1.65 }}>
          Every image is built from distribution packages rather than from someone else's
          prepared application image, so the whole thing can be rebuilt and redistributed from
          your own registry. Configuration is rendered centrally, validated by the nginx that
          will run it, and rolled back automatically if a proxy refuses it.
        </p>
        <p className="sec" style={{ margin: 0, lineHeight: 1.65 }}>
          The control plane can be switched off entirely: the proxies keep serving from the last
          bundle they accepted, and the API is documented so you can drive it from your own
          front end.
        </p>
      </div>

      <div className="card" style={{ padding: "20px 22px", marginTop: 14 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
          <h3 style={{ margin: "0 0 9px", fontSize: 14 }}>Licence and attribution</h3>
          <span className="mono sec">{info.licence}</span>
        </div>
        {/* Scrollable rather than collapsed: the attribution notices are
            the part people need to read before redistributing, and a
            disclosure nobody opens is a disclosure nobody made. */}
        <pre style={{
          margin: 0, maxHeight: 280, overflow: "auto",
          background: "var(--sink)", border: "1px solid var(--rule)",
          borderRadius: 8, padding: "13px 15px",
          fontFamily: "var(--mono)", fontSize: 11.5, lineHeight: 1.6,
          whiteSpace: "pre-wrap", color: "var(--ink)",
        }}>{info.licences}</pre>
      </div>
    </div>
  );
}
