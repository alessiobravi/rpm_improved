package api

import (
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func (a *API) cacheRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/cache-profiles", a.listCacheProfiles)
	mux.HandleFunc("POST /api/v1/cache-profiles", a.createCacheProfile)
	mux.HandleFunc("PUT /api/v1/cache-profiles/{id}", a.updateCacheProfile)
	mux.HandleFunc("DELETE /api/v1/cache-profiles/{id}", a.deleteCacheProfile)
}

func (a *API) listCacheProfiles(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	c, err := a.Svc.Store.CacheProfiles(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) createCacheProfile(w http.ResponseWriter, r *http.Request) { a.saveCacheProfile(w, r, 0) }

func (a *API) updateCacheProfile(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.saveCacheProfile(w, r, id)
}

func (a *API) saveCacheProfile(w http.ResponseWriter, r *http.Request, id int64) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	tid, _ := a.tenant(r)
	var in store.CacheProfileIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	newID, err := a.Svc.Store.SaveCacheProfile(r.Context(), tid, id, in)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "cache.save", "cache_profile", newID, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteCacheProfile(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteCacheProfile(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "cache.delete", "cache_profile", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
