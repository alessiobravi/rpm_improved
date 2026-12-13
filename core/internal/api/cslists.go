package api

import (
	"bufio"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// csInstalled is what CrowdSec has on disk here, with counts.
//
// Collections are installed with cscli inside CrowdSec's own
// container and the LAPI exposes no catalogue, so this cannot offer a
// switch. What it can do is read the data files those collections
// bring with them — the address lists, the user-agent patterns, the
// CVE path lists — and say how many entries each one holds, which is
// the question "which lists are active and how big are they" in the
// form the files can actually answer.
func (a *API) csInstalled(w http.ResponseWriter, r *http.Request) {
	dir := os.Getenv("RPM_CROWDSEC_DATA_DIR")
	if dir == "" {
		dir = "/crowdsec-data"
	}
	type list struct {
		Name    string `json:"name"`
		Entries int    `json:"entries"`
		Bytes   int64  `json:"bytes"`
		Kind    string `json:"kind"`
	}
	out := []list{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"lists": out, "available": false,
			"note": "CrowdSec's data directory is not mounted here, so its lists " +
				"cannot be read. Mount it read-only to see them.",
		})
		return
	}
	for _, e := range ents {
		n := e.Name()
		ext := strings.ToLower(filepath.Ext(n))
		if e.IsDir() || (ext != ".txt" && ext != ".json" && ext != ".regex") {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil || info.Size() > 8<<20 {
			continue
		}
		cnt, cerr := countEntries(filepath.Join(dir, n))
		if cerr != nil {
			continue
		}
		kind := "patterns"
		switch {
		case strings.Contains(n, "ip") || strings.Contains(n, "_ips"):
			kind = "addresses"
		case ext == ".regex" || strings.Contains(n, "regex"):
			kind = "expressions"
		case ext == ".json":
			kind = "rules"
		}
		out = append(out, list{Name: n, Entries: cnt, Bytes: info.Size(), Kind: kind})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entries > out[j].Entries })
	writeJSON(w, http.StatusOK, map[string]any{
		"lists": out, "available": len(out) > 0,
		"note": "Read from the files CrowdSec keeps. Which collections are " +
			"installed is decided with cscli inside the CrowdSec container — " +
			"the LAPI offers no way to change it from here, so this is a " +
			"reading, not a switch.",
	})
}

// countEntries counts what a list actually holds: comments and blank
// lines are not entries, and counting them would overstate every list.
func countEntries(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		n++
	}
	return n, sc.Err()
}
