package api

import (
	"encoding/json"
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

func (a *API) backupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/backup/schedule", a.backupGet)
	mux.HandleFunc("PUT /api/v1/backup/schedule", a.backupSave)
	mux.HandleFunc("POST /api/v1/backup/run", a.backupRun)
	mux.HandleFunc("GET /api/v1/backup/archives", a.backupArchives)
	mux.HandleFunc("GET /api/v1/backup/archives/{name}", a.backupDownload)
	mux.HandleFunc("POST /api/v1/backup/archives", a.backupUpload)
}

func (a *API) backupGet(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	b, err := a.Svc.Store.BackupScheduleGet(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Whether a backup could run at all, which is the first thing to
	// know and is not stored anywhere.
	writeJSON(w, http.StatusOK, map[string]any{
		"schedule":       b,
		"has_passphrase": a.Svc.BackupPassphraseSet(),
		"note": "The passphrase is read from RPM_BACKUP_PASSPHRASE and is never " +
			"stored here. A backup holds every certificate key in one file, so " +
			"keeping the key that opens it in the database it came from would " +
			"mean anyone with either has both.",
	})
}

func (a *API) backupSave(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.BackupSchedule
	if derr := json.NewDecoder(r.Body).Decode(&in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.BackupScheduleSave(r.Context(), tid, in); serr != nil {
		fail(w, http.StatusBadRequest, serr)
		return
	}
	a.audit(r, tid, "backup.schedule", "settings", 0, in.Directory)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) backupRun(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	path, size, err := a.Svc.RunScheduledBackup(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.audit(r, tid, "backup.run", "settings", 0, path)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path, "bytes": size})
}

func (a *API) backupArchives(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	out, err := a.Svc.BackupList(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
