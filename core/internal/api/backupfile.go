package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// backupDownload streams one archive to the browser.
//
// The name is matched against the listing rather than joined onto
// the directory: a path from a query string that reaches the
// filesystem is how a backup directory becomes a file browser, and
// filepath.Clean alone does not stop an absolute path or a symlink.
func (a *API) backupDownload(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	want := r.PathValue("name")
	list, lerr := a.Svc.BackupList(r.Context(), tid)
	if lerr != nil {
		fail(w, http.StatusInternalServerError, lerr)
		return
	}
	cfg, cerr := a.Svc.Store.BackupScheduleGet(r.Context(), tid)
	if cerr != nil {
		fail(w, http.StatusInternalServerError, cerr)
		return
	}
	found := ""
	for _, b := range list {
		if b.Name == want {
			found = b.Name
			break
		}
	}
	if found == "" {
		http.Error(w, "no such archive", http.StatusNotFound)
		return
	}
	full := filepath.Join(cfg.Directory, found)
	f, oerr := os.Open(full)
	if oerr != nil {
		fail(w, http.StatusInternalServerError, oerr)
		return
	}
	defer f.Close()

	a.audit(r, tid, "backup.download", "backup", 0, found)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+
		strings.ReplaceAll(found, `"`, "")+`"`)
	if st, serr := f.Stat(); serr == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	}
	_, _ = io.Copy(w, f)
}

// backupUpload accepts an archive taken from somewhere else and
// stores it beside the scheduled ones, so it can be restored with
// the same command.
//
// Restoring is deliberately NOT done from here. It replaces every
// row in the database including the accounts of whoever is signed
// in, so it belongs to someone with shell access who can see it
// fail, not to a browser session that would lose its own login
// halfway through.
func (a *API) backupUpload(w http.ResponseWriter, r *http.Request) {
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	name := filepath.Base(strings.TrimSpace(r.URL.Query().Get("filename")))
	if name == "" || name == "." || name == "/" {
		name = "rpm-uploaded.backup"
	}
	if !strings.HasPrefix(name, "rpm-") {
		name = "rpm-" + name
	}
	if !strings.HasSuffix(name, ".backup") {
		name += ".backup"
	}
	cfg, cerr := a.Svc.Store.BackupScheduleGet(r.Context(), tid)
	if cerr != nil {
		fail(w, http.StatusInternalServerError, cerr)
		return
	}
	if mkerr := os.MkdirAll(cfg.Directory, 0o700); mkerr != nil {
		fail(w, http.StatusInternalServerError, mkerr)
		return
	}
	dst := filepath.Join(cfg.Directory, name)
	f, oerr := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if oerr != nil {
		http.Error(w, "an archive of that name is already here", http.StatusConflict)
		return
	}
	defer f.Close()
	// Bounded: an unauthenticated size would let one upload fill the
	// disk the backups live on, which breaks the next scheduled one.
	n, cperr := io.Copy(f, http.MaxBytesReader(w, r.Body, 4<<30))
	if cperr != nil {
		_ = os.Remove(dst)
		fail(w, http.StatusBadRequest, cperr)
		return
	}
	a.audit(r, tid, "backup.upload", "backup", 0, name)
	writeJSON(w, http.StatusOK, map[string]any{
		"name": name, "bytes": n,
		"note": "Stored. Restore it with: rpm-core backup restore " + name,
	})
}
