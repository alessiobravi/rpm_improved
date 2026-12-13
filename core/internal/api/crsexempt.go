package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func (a *API) registerCRSExempt(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/crowdsec/exemptions", a.crsExemptList)
	mux.HandleFunc("POST /api/v1/crowdsec/exemptions", a.crsExemptAdd)
	mux.HandleFunc("DELETE /api/v1/crowdsec/exemptions/{id}", a.crsExemptDelete)
}

func (a *API) crsExemptList(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	rows, err := a.Svc.Store.CRSExemptions(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (a *API) crsExemptAdd(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	var in struct {
		RuleID     string `json:"rule_id"`
		Band       string `json:"band"`
		Host       string `json:"host"`
		PathPrefix string `json:"path_prefix"`
		Reason     string `json:"reason"`
		FromAlert  *int64 `json:"from_alert"`
		// Naming no host exempts the rule across the whole fleet, so
		// it has to be said out loud rather than achieved by leaving
		// a field blank.
		FleetWide bool `json:"fleet_wide"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(in.Host) == "" && !in.FleetWide {
		fail(w, http.StatusBadRequest, errors.New(
			"this would exempt the rule on every host; send fleet_wide: true to mean it, or name a host"))
		return
	}
	tid, _ := a.tenant(r)
	who := ""
	if u := userOf(r); u != nil {
		who = u.Email
	}
	id, err := a.Svc.Store.CRSExemptionAdd(r.Context(), tid, store.CRSExemption{
		RuleID: in.RuleID, Band: in.Band, Host: in.Host,
		PathPrefix: in.PathPrefix, Reason: in.Reason,
		FromAlert: in.FromAlert, CreatedBy: who,
	})
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Written out and validated by the container before it takes
	// effect; the panel reports what came back rather than assuming.
	if werr := a.Svc.WriteCrowdSecDesired(r.Context(), tid); werr != nil {
		fail(w, http.StatusInternalServerError, werr)
		return
	}
	a.audit(r, tid, "crowdsec.exemption.add", "crowdsec_exemption", id,
		in.RuleID+" on "+orEvery(in.Host)+in.PathPrefix)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "ok": true})
}

func (a *API) crsExemptDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermPolicyWrite) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if derr := a.Svc.Store.CRSExemptionDelete(r.Context(), tid, id); derr != nil {
		fail(w, status(derr), derr)
		return
	}
	if werr := a.Svc.WriteCrowdSecDesired(r.Context(), tid); werr != nil {
		fail(w, http.StatusInternalServerError, werr)
		return
	}
	a.audit(r, tid, "crowdsec.exemption.remove", "crowdsec_exemption", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func orEvery(h string) string {
	if strings.TrimSpace(h) == "" {
		return "every host "
	}
	return h + " "
}
