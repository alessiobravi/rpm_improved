import { useEffect, useState } from "react";
import {
  get, post, put, actingOrg, actOrg,
  type Organisation, type Me, type Capability, type Grants, type Node,
} from "./api";
import { Drawer, Field, Empty, Loading, DataTable, Pill, type Col } from "./ui";
import { notify } from "./Toasts";
import { useNewAction } from "./NewAction";

/** The tenants on this installation.
 *
 *  Only a platform owner sees this. A tenant's own administrator
 *  has no view of the others and no way to ask for one: the server
 *  refuses the tenant header from anybody else, so this screen
 *  cannot be reached by pointing a browser at it.
 *
 *  Looking at another tenant is deliberately a mode you enter and
 *  leave, shown in the bar at all times. A platform owner editing
 *  somebody else's hosts while the screen looks exactly like their own
 *  is how the wrong site gets taken offline.
 */
/** The registry, in the server's order. Kept as a function so the
 *  component does not re-sort a list that is already deliberate. */
const auth_caps = (c: Capability[]) => c;

export function Tenants({ me, onSwitch }: { me: Me | null; onSwitch: () => void }) {
  const [rows, setRows] = useState<Organisation[] | null>(null);
  const [edit, setEdit] = useState<{ name: string; slug: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const here = actingOrg();

  // Granting, which is a different screen's worth of decision from
  // creating one, so it opens over the row it belongs to.
  const [grant, setGrant] = useState<Organisation | null>(null);
  const [caps, setCaps] = useState<Capability[]>([]);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [has, setHas] = useState<Grants | null>(null);
  const [engines, setEngines] = useState<number[] | null>(null);

  const load = () => get<Organisation[]>("/organisations").then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, []);
  // The registry and the fleet are the same whichever tenant is being
  // looked at, so they are fetched once rather than per drawer.
  useEffect(() => {
    get<Capability[]>("/capabilities").then(setCaps).catch(() => setCaps([]));
    get<Node[]>("/nodes").then(setNodes).catch(() => setNodes([]));
  }, []);

  const openGrants = async (o: Organisation) => {
    setGrant(o); setHas(null); setEngines(null);
    try {
      const [g, e] = await Promise.all([
        get<Grants>(`/tenants/${o.id}/capabilities`),
        get<{ engines: number[] }>(`/tenants/${o.id}/engines`),
      ]);
      setHas(g); setEngines(e.engines);
    } catch (err: any) { notify("err", err.message); setGrant(null); }
  };

  const saveGrants = async () => {
    if (!grant || !has || !engines) return;
    setBusy(true);
    try {
      await put(`/tenants/${grant.id}/capabilities`, { capabilities: has.granted });
      await put(`/tenants/${grant.id}/engines`, { engines });
      notify("ok", `Saved what ${grant.name} may use.`);
      setGrant(null); load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };
  useNewAction(me?.platform_admin ? "Add a tenant" : "", () => setEdit({ name: "", slug: "" }));

  const save = async () => {
    if (!edit) return;
    if (!edit.name.trim()) { notify("err", "A tenant needs a name."); return; }
    setBusy(true);
    try {
      await post("/organisations", { name: edit.name.trim(), slug: edit.slug.trim() });
      // The next question anyone has, answered before they ask it.
      notify("ok", `${edit.name} created. Switch to it to add its first user.`);
      setEdit(null); load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };

  const switchTo = (slug: string) => {
    actOrg(slug);
    onSwitch();
    notify("ok", slug
      ? `Now acting in ${slug}. Everything you change belongs to that tenant.`
      : "Back in your own tenant.");
  };

  if (!me?.platform_admin) {
    return (
      <Empty title="Not yours to see">
        Only a platform owner can look across tenants.
      </Empty>
    );
  }
  if (rows === null) return <Loading rows={3} />;

  const cols: Col<Organisation>[] = [
    {
      key: "name", head: "Tenant", sort: (a, b) => a.name.localeCompare(b.name),
      cell: (o) => (
        <div>
          <div className="th">{o.name}</div>
          <div className="sub">{o.slug}</div>
        </div>
      ),
    },
    { key: "users", head: "People", width: "90px", align: "num", cell: (o) => o.users },
    { key: "hosts", head: "Sites", width: "90px", align: "num", cell: (o) => o.hosts },
    {
      key: "state", head: "", width: "120px",
      cell: (o) => (o.slug === here ? <Pill k="ok">acting here</Pill> : null),
    },
    {
      key: "uses", head: "Allowed to use", width: "210px",
      cell: (o) => (
        <button className="btn sm" onClick={() => openGrants(o)}>
          Capabilities and engines
        </button>
      ),
    },
    {
      key: "act", head: "", align: "act",
      cell: (o) => (o.slug === here
        ? <button className="btn sm" onClick={() => switchTo("")}>Leave</button>
        : <button className="btn sm" onClick={() => switchTo(o.slug)}>Act in this one</button>),
    },
  ];

  return (
    <>
      <p className="hint">
        <b>Each tenant is a separate configuration.</b> Its sites, certificates,
        protection, alerts and users are its own, and nobody in it can see another.
        What is shared is the machinery underneath — the GeoIP database, the blocklists
        every proxy fetches, the CrowdSec enrolment, backups and updates — and only a
        platform owner changes those.
      </p>
      {here && (
        <p className="hint warn">
          You are acting in <b>{here}</b>, not your own tenant. Everything you
          create or change belongs to it until you leave.
        </p>
      )}
      <DataTable rows={rows} cols={cols} defaultSort="name" empty={
        <Empty title="Only this one so far">
          <p>Every installation starts as a single tenant. Add another to serve a
          second customer from the same proxies, with its own sites, people and
          protection.</p>
          <button className="btn primary" onClick={() => setEdit({ name: "", slug: "" })}>
            Add a tenant
          </button>
        </Empty>
      } />

      {grant && (
        <Drawer title={`What ${grant.name} may use`} onClose={() => setGrant(null)} footer={
          <>
            <button className="btn" onClick={() => setGrant(null)}>Cancel</button>
            <button className="btn primary" disabled={busy || !has || !engines}
              onClick={saveGrants}>
              {busy ? "Saving…" : "Save"}
            </button>
          </>
        }>
          {!has || !engines ? <Loading rows={4} /> : (
            <>
              <p className="hint">
                A capability is what this tenant is <b>allowed</b> to switch on. It is
                not a permission: an owner here with every permission still cannot use
                something the tenant was never granted.
              </p>
              {auth_caps(caps).map((c) => {
                const on = has.granted.includes(c.key);
                const using = has.in_use[c.key] ?? [];
                return (
                  <div key={c.key} className="grantrow">
                    <label>
                      <input type="checkbox" checked={on} onChange={(e) => setHas({
                        ...has,
                        granted: e.target.checked
                          ? [...has.granted, c.key]
                          : has.granted.filter((k) => k !== c.key),
                      })} />
                      <span className="th">{c.name}</span>
                    </label>
                    <div className="sub">{c.what}</div>
                    {c.needs && <div className="sub">Needs: {c.needs}</div>}
                    {/* Said before the attempt, not after the refusal: the
                        server will reject a withdrawal that would change a
                        live site, and being told which sites only once the
                        save has failed is a worse way to learn it. */}
                    {!on && using.length > 0 && (
                      <div className="sub warn">
                        Still in use by {using.join(", ")} — turn it off there first,
                        or saving will be refused.
                      </div>
                    )}
                  </div>
                );
              })}
              <Field label="Engines"
                hint="Which proxies this tenant may place its sites on. Taking one away is refused while a site of theirs still runs on it.">
                <div>
                  {nodes.length === 0 && <div className="sub">No engines registered yet.</div>}
                  {nodes.map((n) => (
                    <label key={n.id} className="grantrow">
                      <input type="checkbox" checked={engines.includes(n.id)}
                        onChange={(e) => setEngines(e.target.checked
                          ? [...engines, n.id]
                          : engines.filter((x) => x !== n.id))} />
                      <span className="th">{n.name}</span>
                      <span className="sub"> {n.agent_url}</span>
                    </label>
                  ))}
                </div>
              </Field>
            </>
          )}
        </Drawer>
      )}

      {edit && (
        <Drawer title="Add a tenant" onClose={() => setEdit(null)} footer={
          <>
            <button className="btn" onClick={() => setEdit(null)}>Cancel</button>
            <button className="btn primary" disabled={busy} onClick={save}>
              {busy ? "Creating…" : "Create"}
            </button>
          </>
        }>
          <Field label="Name" hint="What this customer is called.">
            <input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} />
          </Field>
          <Field label="Handle"
            hint="Used in the API and in the tenant switcher. Left empty, it is made from the name.">
            <input value={edit.slug} placeholder="made from the name"
              onChange={(e) => setEdit({ ...edit, slug: e.target.value })} />
          </Field>
          <p className="hint">
            It starts empty: no sites, no users. Switch to it to add its first
            account, which is how somebody there signs in.
          </p>
        </Drawer>
      )}
    </>
  );
}
