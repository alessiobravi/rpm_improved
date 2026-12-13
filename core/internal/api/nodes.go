package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/nodeclient"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// Enrolling a proxy frontend.
//
// A frontend used to reach the fleet only through an INSERT written by
// hand against the database. That is not an interface, and it meant the
// one thing the README leads with had no route anybody could follow.

// reach asks the agent who it is before the node is trusted with
// traffic. Enrolling an address nobody can answer looks perfectly
// correct on the screen and fails at the next apply, which is the worst
// moment to discover a typo.
func reach(ctx context.Context, agentURL string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	st, err := nodeclient.New(agentURL).Status(ctx)
	if err != nil {
		return "", fmt.Errorf(
			"nothing answered at %s: %w\n"+
				"Check the address, that the proxy is running, and that this control "+
				"plane can reach port 9443 on it", agentURL, err)
	}
	return st.NginxVersion, nil
}

// enrolNode hands the operator everything the new machine needs:
// the certificates, where to put them, and the commands to run. The
// wizard asks for this before the frontend exists, because a frontend
// cannot answer until it has been given these.
func (a *API) enrolNode(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.NodeIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := in.ValidateAddress(); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "frontend"
	}
	creds, err := a.Svc.Store.IssueAgentCredentials(r.Context(), tid, name, in.AgentURL)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	ver := os.Getenv("RPM_VERSION")
	if ver == "" {
		ver = "latest"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ca_pem":   creds.CAPEM,
		"cert_pem": creds.CertPEM,
		"key_pem":  creds.KeyPEM,
		"version":  ver,
	})
}

// testNode answers "would this address work?" without writing anything,
// so the wizard can tell somebody their agent is unreachable while they
// still have the field in front of them.
func (a *API) testNode(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	var in store.NodeIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := in.ValidateAddress(); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	st, err := nodeclient.New(in.AgentURL).Status(ctx)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("nothing answered at %s: %v", in.AgentURL, err),
			"hint": "Check the address, that the proxy is running, and that this " +
				"control plane can reach that port on it.",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "nginx_version": st.NginxVersion, "agent_version": st.AgentVersion,
		"node_id": st.NodeID, "current_rev": st.CurrentRev,
	})
}

func (a *API) createNode(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.NodeIn
	in.Enabled = true
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Reached before it is stored, not after. A row that exists but
	// cannot be talked to is worse than a refusal with a reason.
	ver, rerr := reach(r.Context(), in.AgentURL)
	if rerr != nil {
		fail(w, http.StatusBadRequest, rerr)
		return
	}
	id, err := a.Svc.Store.CreateNode(r.Context(), tid, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "node.create", "node", id, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "id": id, "nginx_version": ver,
		"message": fmt.Sprintf(
			"%s answered, running nginx %s. Apply to give it its configuration.", in.Name, ver),
	})
}

func (a *API) updateNode(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in store.NodeIn
	in.Enabled = true
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Only when it is meant to serve traffic. Pointing a disabled node
	// at an address that is down is legitimate -- that may be exactly
	// why it is disabled.
	if in.Enabled {
		if _, rerr := reach(r.Context(), in.AgentURL); rerr != nil {
			fail(w, http.StatusBadRequest, rerr)
			return
		}
	}
	if err := a.Svc.Store.UpdateNode(r.Context(), tid, id, in); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "node.update", "node", id, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) deleteNode(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := a.Svc.Store.DeleteNode(r.Context(), tid, id); err != nil {
		code := status(err)
		if errors.Is(err, store.ErrNotFound) {
			code = http.StatusNotFound
		}
		fail(w, code, err)
		return
	}
	a.audit(r, tid, "node.delete", "node", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
