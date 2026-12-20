package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
	"github.com/alessiobravi/rpm_improved/core/internal/siem"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func (a *API) resourceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/hosts", a.createHost)
	mux.HandleFunc("GET /api/v1/hosts/{id}", a.getHost)
	mux.HandleFunc("GET /api/v1/nodes/{id}/history", a.nodeHistory)
	mux.HandleFunc("POST /api/v1/nodes", a.createNode)
	mux.HandleFunc("POST /api/v1/nodes/test", a.testNode)
	mux.HandleFunc("POST /api/v1/nodes/enrol", a.enrolNode)
	mux.HandleFunc("POST /api/v1/nodes/enrol-token", a.mintEnrolment)
	mux.HandleFunc("PUT /api/v1/nodes/{id}", a.updateNode)
	mux.HandleFunc("DELETE /api/v1/nodes/{id}", a.deleteNode)
	mux.HandleFunc("GET /api/v1/hosts/{id}/history", a.hostHistory)
	mux.HandleFunc("GET /api/v1/hosts/{id}/flow", a.hostFlow)
	mux.HandleFunc("GET /api/v1/hosts/{id}/flow/layout", a.flowLayout)
	mux.HandleFunc("PUT /api/v1/hosts/{id}/flow/layout", a.saveFlowLayout)
	mux.HandleFunc("GET /api/v1/stats", a.stats)
	mux.HandleFunc("POST /api/v1/preflight", a.preflight)
	mux.HandleFunc("GET /api/v1/health/system", a.systemHealth)
	mux.HandleFunc("POST /api/v1/apply/keep", a.applyKeep)
	mux.HandleFunc("GET /api/v1/apply/trial", a.applyTrialState)
	mux.HandleFunc("POST /api/v1/apply/rollback", a.applyRollback)
	mux.HandleFunc("POST /api/v1/apply/cancel", a.applyCancel)
	mux.HandleFunc("GET /api/v1/apply/state", a.applySnapshot)
	mux.HandleFunc("GET /api/v1/search", a.search)
	mux.HandleFunc("GET /api/v1/attacks/geo", a.attackGeo)
	mux.HandleFunc("GET /api/v1/attacks/by-country", a.attacksByCountry)
	mux.HandleFunc("GET /api/v1/dashboard/trend", a.dashTrend)
	mux.HandleFunc("GET /api/v1/dashboard/fleet", a.dashFleet)
	mux.HandleFunc("GET /api/v1/fleet/location", a.fleetLocation)
	mux.HandleFunc("PUT /api/v1/fleet/location", a.fleetLocationSave)
	a.registerGeocode(mux)
	mux.HandleFunc("GET /api/v1/attacks/hosts", a.attackFeedHosts)
	mux.HandleFunc("PUT /api/v1/apply/trial-settings", a.trialSettingsSave)
	mux.HandleFunc("GET /api/v1/stats/site/{id}/trend", a.siteTrend)
	mux.HandleFunc("GET /api/v1/perf", a.hostPerf)
	mux.HandleFunc("PUT /api/v1/hosts/{id}", a.updateHost)
	mux.HandleFunc("DELETE /api/v1/hosts/{id}", a.deleteHost)

	mux.HandleFunc("GET /api/v1/access-lists", a.listAccessLists)
	mux.HandleFunc("POST /api/v1/access-lists", a.createAccessList)
	mux.HandleFunc("PUT /api/v1/access-lists/{id}", a.updateAccessList)
	mux.HandleFunc("DELETE /api/v1/access-lists/{id}", a.deleteAccessList)

	mux.HandleFunc("GET /api/v1/certificates", a.listCerts)
	mux.HandleFunc("POST /api/v1/certificates/upload", a.uploadCert)
	mux.HandleFunc("DELETE /api/v1/certificates/{id}", a.deleteCert)

	mux.HandleFunc("GET /api/v1/redirects", a.listRedirects)
	mux.HandleFunc("POST /api/v1/redirects", a.saveRedirect)
	mux.HandleFunc("PUT /api/v1/redirects/{id}", a.saveRedirect)
	mux.HandleFunc("DELETE /api/v1/redirects/{id}", a.deleteRedirect)

	mux.HandleFunc("GET /api/v1/streams", a.listStreams)
	mux.HandleFunc("POST /api/v1/streams", a.saveStream)
	mux.HandleFunc("PUT /api/v1/streams/{id}", a.saveStream)
	mux.HandleFunc("DELETE /api/v1/streams/{id}", a.deleteStream)

	mux.HandleFunc("GET /api/v1/audit", a.listAudit)
	mux.HandleFunc("GET /api/v1/protection", a.listProtection)
	mux.HandleFunc("GET /api/v1/health-checks", a.listHealth)
	mux.HandleFunc("GET /api/v1/events", a.listEvents)
	mux.HandleFunc("GET /api/v1/address", a.addressReport)
	mux.HandleFunc("POST /api/v1/siem/test", a.siemTest)
	mux.HandleFunc("GET /api/v1/events/daily", a.listDaily)
}

// pathID keeps every handler's parsing identical, so a bad id always reads the
// same way rather than differing per endpoint.
func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

// tenant prefers the tenant a bearer token is bound to. A token issued for one
// tenant must never read or write another, whatever the server default is.
func (a *API) tenant(r *http.Request) (int64, error) {
	if t, ok := r.Context().Value(tenantKey).(int64); ok && t != 0 {
		return t, nil
	}
	return a.Svc.TenantID(r.Context())
}

// decode rejects unknown fields. Silently ignoring a misspelled key means the
// setting someone thought they changed never changed, which they discover in
// production rather than in the response.
func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	return nil
}

// decodeOptional is decode for an endpoint whose body may be absent
// altogether. No body at all is fine; a body naming something the
// endpoint does not know is not.
//
// These sites discarded the decode error entirely, which made "nothing
// was sent" and "something was sent that we ignored" the same event.
// The first is ordinary. The second is a caller believing it asked for
// something, and it should hear that it did not.
func decodeOptional(r *http.Request, v any) error {
	if err := decode(r, v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func status(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	default:
		return http.StatusBadRequest
	}
}

// --------------------------------------------------------------- hosts

func (a *API) createHost(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.HostIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !a.mayAttachProfile(w, r, tid, 0, in.WAFProfileID) {
		return
	}
	if !a.mayConfigure(w, r, tid, in) {
		return
	}
	id, err := a.Svc.Store.CreateHost(r.Context(), tid, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	// Place it. Named nodes if given, otherwise every enabled node, which is
	// what happened before placements existed and so surprises nobody.
	if len(in.NodeIDs) > 0 {
		if err := a.Svc.Store.SetPlacements(r.Context(), tid, id, in.NodeIDs); err != nil {
			fail(w, status(err), err)
			return
		}
	} else if err := a.Svc.Store.PlaceOnAllNodes(r.Context(), tid, id); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.audit(r, tid, "host.create", "proxy_host", id, in.Domains[0])
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (a *API) getHost(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	hosts, err := a.Svc.Hosts(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	for _, h := range hosts {
		if h.ID == id {
			writeJSON(w, http.StatusOK, hostDetail(h))
			return
		}
	}
	fail(w, http.StatusNotFound, store.ErrNotFound)
}

func (a *API) updateHost(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.HostIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !a.mayAttachProfile(w, r, tid, id, in.WAFProfileID) {
		return
	}
	if !a.mayConfigure(w, r, tid, in) {
		return
	}
	// Refuse to drop protection by omission.
	//
	// PUT replaces the whole host, so a body that simply does not mention
	// waf_profile_id detaches the profile -- silently, with 200, and the
	// site answers attacks with 200 from the next apply onward. It is the
	// worst possible failure mode: the panel still lists the host, health
	// is green, and nothing says it stopped being protected. Taking
	// protection off is a decision, so it has to be stated.
	if in.WAFProfileID == nil && !in.AllowUnprotected {
		if hosts, cerr := a.Svc.Hosts(r.Context(), tid); cerr == nil {
			for _, h := range hosts {
				if h.ID == id && h.WAFProfileID != 0 {
					fail(w, http.StatusBadRequest, fmt.Errorf(
						"this would detach WAF profile %q and leave %s unprotected; "+
							"send waf_profile_id to keep it, or allow_unprotected: true to confirm",
						h.WAFProfileName, h.Domains[0]))
					return
				}
			}
		}
	}
	if err := a.Svc.Store.UpdateHost(r.Context(), tid, id, in); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "host.update", "proxy_host", id, in.Domains[0])
	a.Hub.Publish("hosts", map[string]any{"id": id, "action": "updated"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) deleteHost(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := a.Svc.Store.DeleteHost(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "host.delete", "proxy_host", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------------------------------------------------------- access lists

func (a *API) listAccessLists(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	v, err := a.Svc.Store.AccessLists(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) createAccessList(w http.ResponseWriter, r *http.Request) { a.saveAccessList(w, r, 0) }

func (a *API) updateAccessList(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.saveAccessList(w, r, id)
}

func (a *API) saveAccessList(w http.ResponseWriter, r *http.Request, id int64) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.AccessListIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Hash here, never in the browser: a password hashed client-side is just a
	// password with extra steps, and the plaintext still crossed the wire.
	for i := range in.Users {
		if in.Users[i].Password != "" {
			h, err := hashBasicAuth(in.Users[i].Password)
			if err != nil {
				fail(w, http.StatusInternalServerError, err)
				return
			}
			in.Users[i].Password = h
		}
	}
	newID, err := a.Svc.Store.SaveAccessList(r.Context(), tid, id, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "access_list.save", "access_list", newID, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteAccessList(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteAccessList(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "access_list.delete", "access_list", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------------------------------------------------------- certificates

func (a *API) listCerts(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	v, err := a.Svc.Store.Certificates(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) uploadCert(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCertWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.CertUpload
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	id, err := a.Svc.Store.UploadCertificate(r.Context(), tid, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "certificate.upload", "certificate", id, in.NiceName)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (a *API) deleteCert(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCertWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteCertificate(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "certificate.delete", "certificate", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ------------------------------------------------- redirects and streams

func (a *API) listRedirects(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	v, err := a.Svc.Store.Redirects(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) saveRedirect(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	var id int64
	if r.PathValue("id") != "" {
		var err error
		if id, err = pathID(r); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}
	tid, _ := a.tenant(r)
	var in store.RedirectIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	newID, err := a.Svc.Store.SaveRedirect(r.Context(), tid, id, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "redirect.save", "redirection_host", newID, in.Target)
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteRedirect(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteRedirect(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "redirect.delete", "redirection_host", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) listStreams(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	v, err := a.Svc.Store.Streams(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) saveStream(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	var id int64
	if r.PathValue("id") != "" {
		var err error
		if id, err = pathID(r); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}
	tid, _ := a.tenant(r)
	var in store.StreamIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	newID, err := a.Svc.Store.SaveStream(r.Context(), tid, id, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "stream.save", "stream_host", newID, in.ForwardHost)
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteStream(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteStream(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "stream.delete", "stream_host", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) listAudit(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	limit := 100
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 500 {
		limit = n
	}
	// 0 means "from the newest". Anything else is the id of the last
	// row the panel already has, so a page is never repeated or
	// skipped when rows arrive while somebody is scrolling.
	var before int64
	if n, cerr := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); cerr == nil && n > 0 {
		before = n
	}
	v, err := a.Svc.Store.Audit(r.Context(), tid, limit, before)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// audit records who did what. A change nobody can attribute is a change nobody
// can review, and this is the one record that survives a rollback.
func (a *API) audit(r *http.Request, tenant int64, action, objType string, id int64, detail string) {
	actor, kind := "system", "system"
	if u := userOf(r); u != nil {
		actor, kind = u.Email, "user"
	} else if t := tokenOf(r); t != nil {
		// Named, not just "api_key": with several integrations, "which one
		// deleted that host?" has to be answerable.
		actor, kind = "token:"+t.Name, "api_key"
	}
	a.Svc.Store.RecordAudit(r.Context(), tenant, actor, kind, action, objType, id, detail)
	// A SIEM wants this feed more than it wants the attacks: attacks say
	// what the internet tried, this says what somebody here changed.
	if a.SIEM != nil {
		ev := map[string]any{
			"at": time.Now().UTC().Format(time.RFC3339), "actor": actor,
			"actor_kind": kind, "action": action, "object_type": objType,
			"object_id": id, "detail": detail,
			// An id of its own, so a configuration change can be cited
			// the way an attack can.
			//
			// The attack path carries the engine's event id and the
			// audit path carried nothing, so the only handle on a
			// change was the collector's own document id -- which is
			// the collector's, not ours, and says nothing if the same
			// event has to be found in two places. Generated here
			// rather than taken from the audit_log row, because that
			// is a per-installation sequence and would collide across
			// a fleet reporting to one collector.
			"event_id": uuid.NewString(),
		}
		// WHICH frontend the administrator was working through.
		//
		// The panel is reached through a proxy node like any other
		// site, so the request arriving here came from one of them and
		// names it. An attack says which frontend saw it; without this
		// a configuration change says only that somebody changed
		// something somewhere.
		//
		// There is one control plane, so this is not the control plane
		// identifying itself -- it is the edge the administrator's own
		// session passed through, which is the question actually worth
		// answering when a fleet has several.
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			if nid := a.Svc.Store.NodeByAddress(r.Context(), tenant, host); nid != nil {
				if obs := a.Svc.Store.Observer(r.Context(), tenant, *nid); obs != nil {
					ev["node"] = obs.Name
					ev["node_id"] = obs.ID
				}
			}
		}
		a.SIEM.Audit(ev)
	}
}

// listProtection answers "is each host actually doing what it is set to?" --
// intent beside fact, per node.
func (a *API) listProtection(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	p, err := a.Svc.Protection(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *API) listEvents(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	q := r.URL.Query()
	f := store.EventFilter{SourceIP: q.Get("source_ip"), EventID: q.Get("event_id"),
		Action:      q.Get("action"),
		MinSeverity: q.Get("min_severity"), IncludeInternal: q.Get("internal") == "true"}
	if v := q.Get("host_id"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			f.HostID = &id
		}
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil {
		f.Limit = n
	}
	ev, err := a.Svc.Store.WAFEvents(r.Context(), tid, f)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Where each address is, answered on the way out.
	//
	// The list showed an address and nothing else, so telling a
	// customer's office in Milan from a host in a country the site
	// never serves meant copying the address somewhere else. The map
	// had this and the list did not, for the same events.
	//
	// Empty when no database is loaded, or when the address is not in
	// it, and the screen simply shows no flag rather than a wrong one.
	if a.ensureGeoIP(r.Context(), tid) {
		for i := range ev {
			ev[i].Country = geoip.Country(ev[i].SourceIP)
		}
	}
	writeJSON(w, http.StatusOK, ev)
}

// listDaily answers "did the change help?". Counts per day, with the
// revisions that landed on each day, so a drop or a spike can be read against
// what was actually changed instead of guessed at.
func (a *API) listDaily(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	days := 30
	if n, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil && n > 0 {
		days = n
	}
	var hostID *int64
	if v := r.URL.Query().Get("host_id"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			hostID = &id
		}
	}
	daily, err := a.Svc.Store.WAFDailyRates(r.Context(), tid, hostID, days)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	marks, err := a.Svc.Store.RevisionDays(r.Context(), tid, days)
	if err != nil {
		marks = nil
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": daily, "changes": marks})
}

func (a *API) listHealth(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	h, err := a.Svc.Store.Health(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

// hostBackends is the pool with each member's own health.
//
// The host-level health answer cannot express "two of three are down",
// and that is exactly the state someone needs to see before they decide
// whether a slow site is a capacity problem or a failure nobody noticed.
func (a *API) hostBackends(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	b, err := a.Svc.Store.HostBackends(r.Context(), tid, id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// nodeHistory and hostPerf expose the stored series.
func (a *API) nodeHistory(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	pts, err := a.Svc.Store.NodeMetricHistory(r.Context(), id, hours)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, pts)
}

func (a *API) hostPerf(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	var hostID *int64
	if h := r.URL.Query().Get("host"); h != "" {
		if id, cerr := strconv.ParseInt(h, 10, 64); cerr == nil {
			hostID = &id
		}
	}
	pts, err := a.Svc.Store.HostPerf(r.Context(), tid, hostID, hours)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, pts)
}

// hostHistory answers "what changed about this site, and who changed it".
func (a *API) hostHistory(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	ev, err := a.Svc.Store.HostHistory(r.Context(), tid, id, n)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

// hostFlow describes how a request reaches this site, in the order the
// rendered configuration actually applies.
// How the diagram for this site has been arranged. Presentation,
// shared by everyone who can see the site: it changes nothing about
// how a request is served, so it needs no apply and leaves no
// revision behind.
func (a *API) flowLayout(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	nodes, err := a.Svc.Store.FlowLayout(r.Context(), tid, id)
	if err != nil {
		fail(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (a *API) saveFlowLayout(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		Nodes json.RawMessage `json:"nodes"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// A layout is a small map of ids to pairs. Anything larger is not
	// one, and there is no reason to store it.
	if len(in.Nodes) > 16384 {
		fail(w, http.StatusBadRequest, errors.New("that layout is too large"))
		return
	}
	who := "system"
	if u := userOf(r); u != nil {
		who = u.Email
	}
	if err := a.Svc.Store.SaveFlowLayout(r.Context(), tid, id, in.Nodes, who); err != nil {
		fail(w, http.StatusNotFound, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) hostFlow(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	f, err := a.Svc.HostFlow(r.Context(), tid, id)
	if err != nil {
		fail(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// stats is every number the statistics page shows, in one call.
//
// The page covers sites, certificates, backends, cache profiles and the
// proxies themselves; fetching those separately would be five or six
// round trips for one screen.
func (a *API) stats(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	sites, err := a.Svc.Store.SiteStats(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	certs, cerr := a.Svc.Store.CertStats(r.Context(), tid)
	backs, berr := a.Svc.Store.BackendStats(r.Context(), tid)
	caches, kerr := a.Svc.Store.CacheStats(r.Context(), tid)
	for _, e := range []error{cerr, berr, kerr} {
		if e != nil {
			fail(w, http.StatusInternalServerError, e)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sites": sites, "certificates": certs, "backends": backs, "caches": caches,
	})
}

// applyTrial, applyKeep and applyTrialState are the safety net around
// an apply that might cut you off from the panel.
func (a *API) applyKeep(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostApply) {
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.KeepTrial(r.Context(), tid); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.audit(r, tid, "apply.keep", "revision", 0, "trial confirmed")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) applyTrialState(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	t, _ := a.Svc.Store.TrialGet(r.Context(), tid)
	if t == nil {
		writeJSON(w, http.StatusOK, map[string]any{"armed": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"armed": true, "trial": t})
}

// applyRollback puts the previous revision back at once, without
// waiting for a trial to run out.
func (a *API) applyRollback(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostApply) {
		return
	}
	tid, _ := a.tenant(r)
	t, _ := a.Svc.Store.TrialGet(r.Context(), tid)
	if t == nil || t.PreviousID == nil {
		fail(w, http.StatusBadRequest, errors.New("no trial is running"))
		return
	}
	if err := a.Svc.RollBackTo(r.Context(), tid, *t.PreviousID, t.RevisionID); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	_ = a.Svc.Store.TrialClear(r.Context(), tid)
	a.audit(r, tid, "apply.rollback", "revision", *t.PreviousID, "trial abandoned")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revision": *t.PreviousID})
}

// applyCancel discards the pending changes.
//
// It puts the configuration back to the snapshot taken at the last
// apply, in one transaction. What it will NOT touch is listed beside
// the table list in the store: accounts, tokens, history and the fleet
// itself. An undo that quietly removed a colleague's account would be
// a security problem wearing a convenience label.
func (a *API) applyCancel(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostApply) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in struct {
		Confirm bool `json:"confirm"`
	}
	if derr := decodeOptional(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if !in.Confirm {
		fail(w, http.StatusBadRequest, errors.New(
			"this discards every change made since the last apply and cannot be "+
				"undone; send confirm to go ahead"))
		return
	}
	plan, perr := a.Svc.Plan(r.Context(), tid)
	if perr == nil && !plan.Pending {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "skipped": true,
			"message": "there is nothing pending; the configuration already matches the fleet",
		})
		return
	}
	n, rerr := a.Svc.Store.RestoreConfig(r.Context(), tid)
	if rerr != nil {
		fail(w, http.StatusBadRequest, rerr)
		return
	}
	a.audit(r, tid, "apply.cancel", "settings", 0,
		fmt.Sprintf("%d rows restored from the last applied state", n))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rows": n,
		"note": "the configuration is back to what the proxies are already running"})
}

// applySnapshot says whether a cancel is possible and how far back it
// would go — a button that might do nothing should say so first.
func (a *API) applySnapshot(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	info := a.Svc.Store.SnapshotInfo(r.Context(), tid)
	ts := a.Svc.Store.TrialSettingsGet(r.Context(), tid)
	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot": info, "trial": ts,
	})
}

func (a *API) trialSettingsSave(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.TrialSettings
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.TrialSettingsSave(r.Context(), tid, in); serr != nil {
		fail(w, http.StatusBadRequest, serr)
		return
	}
	a.audit(r, tid, "apply.trial_settings", "settings", 0,
		fmt.Sprintf("%ds, enabled=%v", in.Seconds, in.Enabled))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// siemTest sends one line to the address in the form, so the panel can
// say whether it works instead of leaving somebody watching a
// collector to find out.
func (a *API) siemTest(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	if a.SIEM == nil {
		fail(w, http.StatusNotImplemented, errors.New("forwarding is not available in this build"))
		return
	}
	var in struct {
		Host     string `json:"siem_host"`
		Port     int    `json:"siem_port"`
		Protocol string `json:"siem_protocol"`
		File     string `json:"siem_file"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Said here rather than discovered later: a path outside the
	// permitted root is refused at the point the operator typed it.
	if _, perr := siem.CleanEventFile(in.File); perr != nil {
		fail(w, http.StatusBadRequest, perr)
		return
	}
	cfg := siem.Settings{Enabled: true, Host: in.Host, Port: in.Port,
		Protocol: in.Protocol, File: in.File}
	if err := a.SIEM.Check(cfg); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	note := "sent. Look for it in the collector."
	if in.Host == "" && in.File != "" {
		note = "written to " + in.File + ". A collector agent reading that file will ship it."
	} else if in.Protocol != "tcp" {
		// Said plainly: UDP accepts a write to a closed port without
		// complaint, so this proves the packet left, not that anything
		// received it.
		note = "sent over UDP, which cannot tell you whether anything " +
			"received it. Look for it in the collector; if it is not " +
			"there, try TCP, which does report a refused connection."
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note": note})
}
