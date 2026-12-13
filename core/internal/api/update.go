package api

import (
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/update"
)

// Updates is the last answer from the release check. Nil when the
// core was built or configured without one, in which case the panel
// is told so rather than left guessing.
var Updates *update.Checker

func (a *API) updateState(w http.ResponseWriter, r *http.Request) {
	if Updates == nil {
		writeJSON(w, http.StatusOK, update.State{
			Installed: Version,
			Note:      "Update checking is not configured on this instance.",
		})
		return
	}
	writeJSON(w, http.StatusOK, Updates.Get())
}
