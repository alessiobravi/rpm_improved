import { useEffect, useState } from "react";
import {
  get, post, put, del,
  type Person, type RoleInfo, type Me, type Membership, type Organisation,
} from "./api";
import { Drawer, Field, Empty, Loading, DataTable, Pill, type Col } from "./ui";
import { notify } from "./Toasts";
import { RowBtn, RowActions, Icons } from "./RowIcons";
import { useAsk } from "./Ask";
import { useNewAction } from "./NewAction";

/** The users of one tenant.
 *
 *  There was no screen for this at all: accounts could only be made with
 *  `rpm-core user add` on the host. That is fine for the first account
 *  and useless for a tenant whose administrator is a customer,
 *  which is the whole point of having tenants.
 *
 *  What an administrator may do here stops at their own tenant.
 *  The server decides that, from the signed-in account, not from
 *  anything this screen sends -- so hiding a button here is a courtesy,
 *  never the boundary.
 */
/** Two letters for the avatar: a name's initials, or the first two of
 *  an address. Never one letter -- a column of single letters reads as
 *  a list of grades. */
function initials(s: string): string {
  const parts = s.replace(/@.*/, "").split(/[.\s_-]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return (parts[0] || "?").slice(0, 2).toUpperCase();
}

/** The role's own words, not its key. "owner" tells somebody nothing
 *  about whether it can add people. */
function roleLabel(roles: RoleInfo[], name: string): string {
  const r = roles.find((x) => x.name === name);
  return r ? r.name : name;
}

export function Users({ me }: { me: Me | null }) {
  const ask = useAsk();
  const [rows, setRows] = useState<Person[] | null>(null);
  const [roles, setRoles] = useState<RoleInfo[]>([]);
  const [edit, setEdit] = useState<{ name: string; email: string; roles: string[]; password: string } | null>(null);
  // Which tenants one person belongs to, opened over their row.
  const [who, setWho] = useState<Person | null>(null);
  const [mine, setMine] = useState<Membership[] | null>(null);
  const [all, setAll] = useState<Organisation[]>([]);
  const [busy, setBusy] = useState(false);

  const canManage = !!me && (me.platform_admin || me.roles?.includes("owner"));

  const load = () => get<Person[]>("/users").then(setRows).catch(() => setRows([]));
  useEffect(() => {
    load();
    get<RoleInfo[]>("/roles").then(setRoles).catch(() => setRoles([]));
    // Only a platform owner can put somebody in another tenant, so only
    // they need the list of them. For everybody else it stays empty and
    // the drawer offers their own tenant alone.
    if (me?.platform_admin) {
      get<Organisation[]>("/tenants").then(setAll).catch(() => setAll([]));
    }
  }, []);
  useNewAction(canManage ? "Add a user" : "", () =>
    setEdit({ name: "", email: "", roles: ["viewer"], password: "" }));

  const save = async () => {
    if (!edit) return;
    if (!edit.email.includes("@")) { notify("err", "That is not an email address."); return; }
    if (edit.password.length < 12) {
      notify("err", "A password needs at least 12 characters. They will be asked to change it anyway.");
      return;
    }
    setBusy(true);
    try {
      await post("/users", {
        name: edit.name || edit.email, email: edit.email,
        roles: edit.roles, password: edit.password,
      });
      // Said plainly, because it is the next thing that happens to them.
      notify("ok", `${edit.email} added. They must set a new password when they first sign in.`);
      setEdit(null); load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };

  const openTenants = async (p: Person) => {
    setWho(p); setMine(null);
    try { setMine(await get<Membership[]>(`/users/${p.id}/tenants`)); }
    catch (e: any) { notify("err", e.message); setWho(null); }
  };

  const saveTenants = async () => {
    if (!who || !mine) return;
    setBusy(true);
    try {
      await put(`/users/${who.id}/tenants`, { tenants: mine });
      notify("ok", `Saved which tenants ${who.email} belongs to.`);
      setWho(null); load();
    } catch (e: any) { notify("err", e.message); } finally { setBusy(false); }
  };

  const setRole = async (p: Person, role: string) => {
    try {
      await put(`/users/${p.id}/roles`, { roles: [role] });
      notify("ok", `${p.email} is now ${role}.`);
      load();
    } catch (e: any) { notify("err", e.message); }
  };

  const remove = async (p: Person) => {
    if (!(await ask({
      title: `Remove ${p.email}?`,
      body: "Their sessions end at once. Anything they configured stays.",
      confirm: "Remove",
    }))) return;
    try {
      await del(`/users/${p.id}`);
      notify("ok", `${p.email} removed.`); load();
    } catch (e: any) { notify("err", e.message); }
  };

  // Locking out rather than removing: it keeps the audit trail and the
  // address, which matters when somebody leaves and their account has
  // to be provably shut rather than gone.
  const toggleActive = async (p: Person) => {
    const shut = !p.disabled;
    if (shut && !(await ask({
      title: `Lock ${p.email} out?`,
      body: "Their sessions end at once and they cannot sign in. The account stays, "
        + "with everything it has done.",
      confirm: "Lock out",
    }))) return;
    try {
      await post(`/users/${p.id}/${shut ? "disable" : "enable"}`, {});
      notify("ok", shut ? `${p.email} can no longer sign in.` : `${p.email} can sign in again.`);
      load();
    } catch (e: any) { notify("err", e.message); }
  };

  const togglePlatform = async (p: Person) => {
    const on = !p.platform_admin;
    if (!(await ask({
      title: on ? `Make ${p.email} a platform owner?` : `Stand ${p.email} down?`,
      body: on
        ? "A platform owner administers every tenant on this installation, and can create more."
        : "They keep their role in this tenant and lose access to the others. "
          + "The last platform owner cannot be stood down.",
      confirm: on ? "Appoint" : "Stand down",
    }))) return;
    try {
      await put(`/users/${p.id}/platform-owner`, { platform_owner: on });
      notify("ok", on ? `${p.email} is a platform owner.` : `${p.email} is no longer a platform owner.`);
      load();
    } catch (e: any) { notify("err", e.message); }
  };

  if (rows === null) return <Loading rows={3} />;

  const cols: Col<Person>[] = [
    {
      key: "who", head: "User", sort: (a, b) => a.email.localeCompare(b.email),
      cell: (p) => (
        <div className="who">
          <span className={`avatar${p.id === me?.id ? " me" : ""}`} aria-hidden="true">
            {initials(p.name || p.email)}
          </span>
          <span className="whotext">
            <span className="th">
              {p.name || p.email}
              {/* Said once, next to the name, rather than as one more
                  pill in a row of pills. Knowing which row is yours is
                  how you avoid locking yourself out, so it belongs where
                  the eye already is. */}
              {p.id === me?.id && <span className="youtag">you</span>}
            </span>
            <span className="sub">{p.email}</span>
          </span>
        </div>
      ),
    },
    {
      key: "role", head: "Role here", width: "170px",
      sort: (a, b) => (a.roles?.[0] || "").localeCompare(b.roles?.[0] || ""),
      cell: (p) => {
        const r = p.roles?.[0] || "viewer";
        if (!canManage || p.id === me?.id) {
          return <span className={`roletag r-${r}`}>{roleLabel(roles, r)}</span>;
        }
        return (
          <select className="sel rolesel" value={r} aria-label={`Role for ${p.email}`}
            onChange={(e) => setRole(p, e.target.value)}>
            {roles.map((x) => (
              <option key={x.name} value={x.name}>{roleLabel(roles, x.name)}</option>
            ))}
          </select>
        );
      },
    },
    {
      key: "tenants", head: "Tenants", width: "200px",
      cell: (p) => (
        <button className="chiprow" title="Which tenants this person belongs to"
          onClick={() => canManage && openTenants(p)} disabled={!canManage}>
          <span className="chip">{p.tenant_count || 1}</span>
          <span className="sub">
            {(p.tenant_count || 1) === 1 ? "this one only" : "tenants"}
          </span>
          {canManage && Icons.pencil}
        </button>
      ),
    },
    {
      key: "state", head: "", width: "150px",
      cell: (p) => (
        <>
          {p.platform_admin && <Pill k="ok">platform owner</Pill>}
          {p.disabled && <Pill k="warn">locked out</Pill>}
        </>
      ),
    },
    {
      key: "act", head: "", align: "act",
      cell: (p) => (canManage && p.id !== me?.id ? (
        <RowActions>
          <RowBtn icon={p.disabled ? "unlock" : "lock"}
            label={p.disabled ? "Let them sign in" : "Lock out of every tenant"}
            on={p.disabled} onClick={() => toggleActive(p)} />
          <RowBtn icon="tenants" label="Which tenants they belong to"
            onClick={() => openTenants(p)} />
          {me?.platform_admin && (
            <RowBtn icon={p.platform_admin ? "shieldOff" : "shield"}
              label={p.platform_admin
                ? "Stand down as platform owner"
                : "Make a platform owner of the whole installation"}
              on={p.platform_admin} onClick={() => togglePlatform(p)} />
          )}
          <RowBtn icon="trash" label="Remove this account" danger
            onClick={() => remove(p)} />
        </RowActions>
      ) : null),
    },
  ];

  return (
    <>
      {!canManage && (
        <p className="hint">
          You can see who is in this tenant. Adding users and changing
          their roles is done by an owner.
        </p>
      )}
      <DataTable rows={rows} cols={cols} defaultSort="who" empty={
        <Empty title="No users yet">
          This tenant has no accounts. Add one to let somebody sign in.
        </Empty>
      } />

      {who && (
        <Drawer title={`Which tenants ${who.name || who.email} belongs to`}
          onClose={() => setWho(null)} footer={
            <>
              <button className="btn" onClick={() => setWho(null)}>Cancel</button>
              <button className="btn primary" disabled={busy || !mine} onClick={saveTenants}>
                {busy ? "Saving…" : "Save"}
              </button>
            </>
          }>
          {!mine ? <Loading rows={3} /> : (
            <>
              <p className="hint">
                One person, one account, one audit trail — in as many tenants as
                they need. <b>The role is set per tenant</b>, so somebody can
                administer their own and be read-only in a customer's.
              </p>

              {mine.map((m) => (
                <div key={m.tenant_id} className="grantrow">
                  <div className="row" style={{ gap: 10, alignItems: "center" }}>
                    <span className="th" style={{ flex: 1 }}>
                      {m.tenant_name}
                      {m.home && <span className="youtag">signs in here</span>}
                    </span>
                    <select className="sel" value={m.roles?.[0] || "viewer"}
                      aria-label={`Role in ${m.tenant_name}`}
                      onChange={(e) => setMine(mine.map((x) => x.tenant_id === m.tenant_id
                        ? { ...x, roles: [e.target.value] } : x))}>
                      {roles.map((r) => (
                        <option key={r.name} value={r.name}>{r.name}</option>
                      ))}
                    </select>
                    <RowBtn icon="trash" label={`Remove from ${m.tenant_name}`} danger
                      disabled={mine.length < 2}
                      onClick={() => setMine(mine.filter((x) => x.tenant_id !== m.tenant_id))} />
                  </div>
                  <div className="sub">
                    {roles.find((r) => r.name === (m.roles?.[0] || "viewer"))?.what}
                  </div>
                </div>
              ))}

              {mine.length < 2 && (
                <p className="sub">
                  This is their only tenant. To take their access away, lock the
                  account or remove it — an account in no tenant can sign in and
                  see nothing, with no screen saying why.
                </p>
              )}

              {me?.platform_admin && (
                <Field label="Add another tenant"
                  hint="Only a platform owner can give somebody a tenant they are not already in.">
                  <select className="sel" value=""
                    onChange={(e) => {
                      const id = Number(e.target.value);
                      if (!id) return;
                      const o = all.find((x) => x.id === id);
                      if (!o) return;
                      setMine([...mine, {
                        tenant_id: o.id, tenant_name: o.name,
                        tenant_slug: o.slug, roles: ["viewer"],
                      }]);
                    }}>
                    <option value="">Choose a tenant…</option>
                    {all.filter((o) => !mine.some((m) => m.tenant_id === o.id))
                      .map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
                  </select>
                </Field>
              )}
            </>
          )}
        </Drawer>
      )}

      {edit && (
        <Drawer title="Add a user" onClose={() => setEdit(null)} footer={
          <>
            <button className="btn" onClick={() => setEdit(null)}>Cancel</button>
            <button className="btn primary" disabled={busy} onClick={save}>
              {busy ? "Adding…" : "Add"}
            </button>
          </>
        }>
          <Field label="Email" hint="How they sign in. One address, one user, across the whole installation.">
            <input value={edit.email} autoComplete="off"
              onChange={(e) => setEdit({ ...edit, email: e.target.value })} />
          </Field>
          <Field label="Name">
            <input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} />
          </Field>
          <Field label="Role">
            <select className="sel" value={edit.roles[0]}
              onChange={(e) => setEdit({ ...edit, roles: [e.target.value] })}>
              {roles.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
            </select>
            <p className="hint">
              {roles.find((r) => r.name === edit.roles[0])?.what || ""}
            </p>
          </Field>
          <Field label="First password"
            hint="They are made to change it the first time they sign in, so this only has to reach them once.">
            <input type="text" value={edit.password} autoComplete="off"
              onChange={(e) => setEdit({ ...edit, password: e.target.value })} />
          </Field>
        </Drawer>
      )}
    </>
  );
}
