package api

import (
	"context"
	"errors"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"net/http"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/notify"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func (a *API) notifyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/notifications", a.listTargets)
	mux.HandleFunc("POST /api/v1/notifications", a.createTarget)
	mux.HandleFunc("PUT /api/v1/notifications/{id}", a.updateTarget)
	mux.HandleFunc("DELETE /api/v1/notifications/{id}", a.deleteTarget)
	mux.HandleFunc("POST /api/v1/notifications/{id}/test", a.testTarget)
	mux.HandleFunc("GET /api/v1/alerts/kinds", a.alertKinds)
	mux.HandleFunc("GET /api/v1/alerts/smtp", a.smtpGet)
	mux.HandleFunc("PUT /api/v1/alerts/smtp", a.smtpSave)
	mux.HandleFunc("POST /api/v1/alerts/smtp/test", a.smtpTest)
}

func (a *API) listTargets(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	t, err := a.Svc.Store.ListTargets(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (a *API) createTarget(w http.ResponseWriter, r *http.Request) { a.saveTarget(w, r, 0) }

func (a *API) updateTarget(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.saveTarget(w, r, id)
}

func (a *API) saveTarget(w http.ResponseWriter, r *http.Request, id int64) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, _ := a.tenant(r)
	var in store.TargetIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	newID, err := a.Svc.Store.SaveTarget(r.Context(), tid, id, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "notification.save", "notification_target", newID, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteTarget(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteTarget(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "notification.delete", "notification_target", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// testTarget sends one event now. The only way to know an alert path works
// is to use it: a target that has never delivered anything looks identical
// to one that is broken.
func (a *API) testTarget(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	t, err := a.Svc.Store.TargetByID(r.Context(), tid, id)
	if err != nil {
		fail(w, http.StatusNotFound, err)
		return
	}
	e := notify.Event{
		Kind: "test", Severity: "info",
		Title:  "Test from RPM Improved",
		Detail: "If you are reading this, alerts from this panel will reach you.",
		At:     time.Now().UTC().Format(time.RFC3339),
	}
	// This organisation's relay, so a test exercises what an alert will
	// actually use rather than whatever was configured last.
	relay, _ := a.Svc.RelayFor(r.Context(), tid)
	sendErr := notify.Send(r.Context(), relay, *t, e)
	_ = a.Svc.Store.RecordNotifyResult(r.Context(), t.ID, sendErr)
	if sendErr != nil {
		fail(w, http.StatusBadGateway, sendErr)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent_to": notify.Redact(t.Target)})
}

// smtpGet and smtpSave are the mail relay as a setting rather than a
// deployment. The password is never returned — only whether one is
// set, which is all a form needs.
func (a *API) smtpGet(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	s, err := a.Svc.Store.SMTPGet(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, s)
}

func (a *API) smtpSave(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in struct {
		store.SMTPSettings
		Password      string `json:"password"`
		ClearPassword bool   `json:"clear_password"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.SMTPSave(r.Context(), tid, in.SMTPSettings,
		in.Password, in.ClearPassword); serr != nil {
		fail(w, http.StatusBadRequest, serr)
		return
	}
	// Nothing to preload: the relay is read from this organisation's row
	// at send time, so a saved change takes effect on the next alert.
	a.audit(r, tid, "smtp.save", "settings", 0, in.Host)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// smtpTest sends one message to a given address.
//
// A relay that is wrong fails at the first real alert, which is the
// worst moment to find out, so this proves it now.
func (a *API) smtpTest(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, _ := a.tenant(r)
	var in struct {
		To string `json:"to"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(in.To) == "" {
		fail(w, http.StatusBadRequest, errors.New("give an address to send the test to"))
		return
	}
	relay, rerr := a.Svc.RelayFor(r.Context(), tid)
	if rerr != nil {
		fail(w, http.StatusInternalServerError, rerr)
		return
	}
	ev := notify.Event{
		Kind: "test", Severity: "info",
		Title:  "Test message from RPM Improved",
		Detail: "If you are reading this, alerts can reach you.",
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := notify.Send(ctx, relay, notify.Target{Kind: "email", Target: in.To}, ev); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	a.audit(r, tid, "smtp.test", "settings", 0, in.To)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note": "sent to " + in.To})
}

// alertKinds is what can be subscribed to, so the screen does not have
// to keep its own copy of a list the server decides.
func (a *API) alertKinds(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, []map[string]string{
		{"kind": "certificate.expiring", "label": "A certificate is near expiry",
			"detail": "Raised once a certificate is inside its renewal window and has not renewed."},
		{"kind": "node.unreachable", "label": "A proxy stopped answering",
			"detail": "The panel could not reach a proxy's agent. Sites it serves may still be up."},
		{"kind": "node.drifted", "label": "A proxy is running something else",
			"detail": "What is on the proxy no longer matches what was applied from here."},
		{"kind": "host.attack_rate", "label": "A site is being attacked hard",
			"detail": "Raised when a site passes the per-minute threshold set on its own " +
				"Alerts tab. At most one per site every fifteen minutes."},
		{"kind": "unblock.requested", "label": "Someone asked to be unblocked",
			"detail": "A visitor who was refused filed a request. One alert a day however " +
				"many arrive, so the form cannot be used to flood an inbox."},
		{"kind": "backend.down", "label": "A backend stopped answering",
			"detail": "A health check failed. Visitors see 502 unless another backend is serving."},
	})
}
