package webui

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/scan"
)

// Baseline management for the web GUI: read-only status/diff plus operator
// expiry/prune/clear endpoints on .agentsec/baseline-report.json (operator only,
// refused in --read-only, audited as baseline_expire / baseline_prune).

func handleBaselineGet(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator, jobs *jobStore) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := authorize(w, r, auth); !ok {
		return
	}
	path := scan.BaselineReportPath(srv.Workspace(), "")
	st := scan.InspectBaseline(path, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{
		"schema": "agentsec.web.baseline/v1",
		"file":   strings.TrimPrefix(path, srv.Workspace()+string(os.PathSeparator)),
		"status": st,
		"diff":   nil,
	})
}

func handleBaselineExpire(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	principal, ok := authorize(w, r, auth)
	if !ok {
		return
	}
	if srv.ReadOnly() {
		drainRequestBody(w, r)
		writeError(w, http.StatusForbidden, "read-only mode: baseline changes are disabled")
		return
	}
	if principal.Role == mcpserver.RoleViewer {
		drainRequestBody(w, r)
		writeError(w, http.StatusForbidden, "viewer role: baseline changes are disabled")
		return
	}
	if !allowRate(w, r, srv) {
		return
	}
	body, ok := readJSONBody(w, r)
	if !ok {
		return
	}
	var req struct {
		TTL   string `json:"ttl"`
		Clear bool   `json:"clear"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be {\"ttl\":\"168h\"} or {\"clear\":true}")
		return
	}
	path := scan.BaselineReportPath(srv.Workspace(), "")
	if req.Clear {
		if err := scan.SetBaselineExpiry(path, time.Time{}, time.Time{}, false); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		d, err := time.ParseDuration(strings.TrimSpace(req.TTL))
		if err != nil || d <= 0 {
			writeError(w, http.StatusBadRequest, "ttl must be a positive Go duration such as 168h")
			return
		}
		now := time.Now().UTC()
		if err := scan.SetBaselineExpiry(path, now, now.Add(d), true); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	auditTriage(r, srv, principal, "baseline_expire", map[string]any{"ttl": req.TTL, "clear": req.Clear}, "")
	st := scan.InspectBaseline(path, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{"schema": "agentsec.web.baseline/v1", "file": scan.BaselineFileName, "status": st})
}

func handleBaselinePrune(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	principal, ok := authorize(w, r, auth)
	if !ok {
		return
	}
	if srv.ReadOnly() {
		drainRequestBody(w, r)
		writeError(w, http.StatusForbidden, "read-only mode: baseline changes are disabled")
		return
	}
	if principal.Role == mcpserver.RoleViewer {
		drainRequestBody(w, r)
		writeError(w, http.StatusForbidden, "viewer role: baseline changes are disabled")
		return
	}
	if !allowRate(w, r, srv) {
		return
	}
	body, ok := readJSONBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Keep  []string `json:"keep"`
		Drop  []string `json:"drop"`
		Clear bool     `json:"clear"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be {\"keep\":[ids],\"drop\":[ids]} or {\"clear\":true}")
		return
	}
	path := scan.BaselineReportPath(srv.Workspace(), "")
	keep := map[string]bool{}
	for _, id := range req.Keep {
		if strings.TrimSpace(id) != "" {
			keep[strings.TrimSpace(id)] = true
		}
	}
	if len(req.Drop) > 0 {
		rep, err := scan.LoadBaselineReport(path)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		for _, f := range rep.Findings {
			keep[f.Fingerprint] = true
		}
		for _, id := range req.Drop {
			delete(keep, strings.TrimSpace(id))
		}
	}
	if err := scan.PruneBaseline(path, keep); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	auditTriage(r, srv, principal, "baseline_prune", map[string]any{"keep": len(req.Keep), "drop": len(req.Drop), "clear": req.Clear}, "")
	st := scan.InspectBaseline(path, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{"schema": "agentsec.web.baseline/v1", "file": scan.BaselineFileName, "status": st})
}

func handleBaselineDiff(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator, jobs *jobStore) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := authorize(w, r, auth); !ok {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("against"))
	if !validJobID(id) {
		writeError(w, http.StatusNotFound, "unknown job: "+id)
		return
	}
	snap, ok := jobs.snapshot(id)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown job: "+id)
		return
	}
	current, ok := jobReport(snap)
	if !ok {
		writeError(w, http.StatusBadRequest, "job is not a finished agentsec_scan job with a JSON report")
		return
	}
	path := scan.BaselineReportPath(srv.Workspace(), "")
	diff, err := scan.CompareBaseline(path, current)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":     diff.Schema,
		"from":       map[string]any{"file": scan.BaselineFileName},
		"to":         map[string]any{"id": id, "job": snap.Tool, "started_at": snap.StartedAt},
		"new":        diff.New,
		"fixed":      diff.Fixed,
		"unverified": diff.Unverified,
		"changed":    diff.Changed,
		"unchanged":  diff.Unchanged,
		"summary":    diff.Summary,
	})
}
