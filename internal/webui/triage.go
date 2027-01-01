package webui

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/policy"
	"github.com/Amirhosseing/agentsec/internal/scan"
)

// The triage API lets operators manage .agentsec/policy.yml waivers from the
// web GUI and compare two scan jobs. Writes are refused in --read-only mode and
// for viewer-role tokens, and are recorded in the audit log when --audit-log is
// set (action names policy_waiver_add / policy_waiver_remove).

const policyRelFile = ".agentsec/policy.yml"

func policyFilePath(workspace string) string {
	return filepath.Join(workspace, filepath.FromSlash(policyRelFile))
}

// writePolicyFile atomically replaces .agentsec/policy.yml with the canonical
// rendering of p (creating .agentsec if needed).
func writePolicyFile(workspace string, p policy.Policy) error {
	dir := filepath.Join(workspace, ".agentsec")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".policy-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(policy.Render(p)); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, policyFilePath(workspace)); err != nil {
		cleanup()
		return err
	}
	return nil
}

func randomWaiverID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "waiver-" + hex.EncodeToString(b), nil
}

func auditTriage(r *http.Request, srv *mcpserver.Server, principal mcpserver.Principal, action string, args any, errMsg string) {
	raw, _ := json.Marshal(args)
	res := mcpserver.CallResult{StructuredContent: map[string]any{"exit_code": 0}}
	if errMsg != "" {
		res.IsError = true
		res.StructuredContent = map[string]any{"exit_code": 1}
	}
	r = withRequestContext(r, principal)
	srv.RecordAudit(r.Context(), action, json.RawMessage(raw), res)
}

// auditFile records a file preview or upload. File contents are never logged.
func auditFile(r *http.Request, srv *mcpserver.Server, principal mcpserver.Principal, action string, args any, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	auditTriage(r, srv, principal, action, args, msg)
}

func handlePolicyGet(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	principal, ok := authorize(w, r, auth)
	if !ok {
		return
	}
	ws := srv.Workspace()
	path := policyFilePath(ws)
	now := time.Now()
	resp := map[string]any{
		"schema":   "agentsec.web.policy/v1",
		"file":     policyRelFile,
		"exists":   false,
		"writable": !srv.ReadOnly() && principal.Role != mcpserver.RoleViewer,
		"expired":  []string{},
		"rules":    []any{},
		"paths":    []any{},
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, resp)
			return
		}
		writeError(w, http.StatusInternalServerError, "cannot read policy file")
		return
	}
	pol, err := policy.Load(path)
	if err != nil {
		resp["exists"] = true
		resp["valid"] = false
		resp["error"] = err.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	rules := make([]map[string]any, 0, len(pol.Rules))
	for _, rule := range pol.Rules {
		rules = append(rules, map[string]any{"rule": rule, "active": policy.RuleActive(rule, now)})
	}
	expired := pol.ExpiredRuleIDs(now)
	if expired == nil {
		expired = []string{}
	}
	resp["exists"] = true
	resp["valid"] = true
	resp["policy"] = pol
	resp["rules"] = rules
	resp["paths"] = pol.Paths
	resp["expired"] = expired
	writeJSON(w, http.StatusOK, resp)
}

func handlePolicyWaiverCreate(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator) {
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
		writeError(w, http.StatusForbidden, "read-only mode: policy changes are disabled")
		return
	}
	if principal.Role == mcpserver.RoleViewer {
		drainRequestBody(w, r)
		writeError(w, http.StatusForbidden, "viewer role: policy changes are disabled")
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
		ID       string `json:"id"`
		Tool     string `json:"tool"`
		RuleID   string `json:"rule_id"`
		Path     string `json:"path"`
		Owner    string `json:"owner"`
		Reason   string `json:"reason"`
		Expires  string `json:"expires"`
		Severity string `json:"severity"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be a waiver JSON object with owner, expires and at least one of tool, rule_id or path")
		return
	}
	rule := policy.Rule{
		ID:       strings.TrimSpace(req.ID),
		Tool:     strings.TrimSpace(req.Tool),
		RuleID:   strings.TrimSpace(req.RuleID),
		Path:     strings.TrimSpace(req.Path),
		Owner:    strings.TrimSpace(req.Owner),
		Reason:   strings.TrimSpace(req.Reason),
		Expires:  strings.TrimSpace(req.Expires),
		Severity: strings.TrimSpace(req.Severity),
	}
	if rule.ID == "" {
		id, err := randomWaiverID()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot generate waiver id")
			return
		}
		rule.ID = id
	}
	if rule.Owner == "" {
		writeError(w, http.StatusBadRequest, "owner is required")
		return
	}
	if rule.Expires == "" {
		writeError(w, http.StatusBadRequest, "expires is required (YYYY-MM-DD)")
		return
	}
	ws := srv.Workspace()
	pol := policy.New("high")
	if _, err := os.Stat(policyFilePath(ws)); err == nil {
		loaded, lerr := policy.Load(policyFilePath(ws))
		if lerr != nil {
			writeError(w, http.StatusConflict, "existing policy is invalid: "+lerr.Error())
			return
		}
		pol = loaded
	}
	if err := pol.AddRule(rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := writePolicyFile(ws, pol); err != nil {
		writeError(w, http.StatusInternalServerError, "cannot write policy file")
		return
	}
	auditTriage(r, srv, principal, "policy_waiver_add", map[string]any{"id": rule.ID, "tool": rule.Tool, "rule_id": rule.RuleID, "path": rule.Path, "owner": rule.Owner, "expires": rule.Expires, "severity": rule.Severity}, "")
	writeJSON(w, http.StatusCreated, map[string]any{
		"schema": "agentsec.web.policy/v1",
		"file":   policyRelFile,
		"rule":   rule,
		"policy": pol,
		"active": policy.RuleActive(rule, time.Now()),
	})
}

func handlePolicyWaiverDelete(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator, id string) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	principal, ok := authorize(w, r, auth)
	if !ok {
		return
	}
	if srv.ReadOnly() {
		writeError(w, http.StatusForbidden, "read-only mode: policy changes are disabled")
		return
	}
	if principal.Role == mcpserver.RoleViewer {
		writeError(w, http.StatusForbidden, "viewer role: policy changes are disabled")
		return
	}
	if !allowRate(w, r, srv) {
		return
	}
	if strings.ContainsAny(id, "/\\\x00\r\n") || id == "" {
		writeError(w, http.StatusNotFound, "unknown waiver")
		return
	}
	ws := srv.Workspace()
	path := policyFilePath(ws)
	if _, err := os.Stat(path); err != nil {
		writeError(w, http.StatusNotFound, "unknown waiver")
		return
	}
	pol, err := policy.Load(path)
	if err != nil {
		writeError(w, http.StatusConflict, "existing policy is invalid: "+err.Error())
		return
	}
	if !pol.RemoveRule(id) {
		writeError(w, http.StatusNotFound, "unknown waiver")
		return
	}
	if err := writePolicyFile(ws, pol); err != nil {
		writeError(w, http.StatusInternalServerError, "cannot write policy file")
		return
	}
	auditTriage(r, srv, principal, "policy_waiver_remove", map[string]any{"id": id}, "")
	writeJSON(w, http.StatusOK, map[string]any{"schema": "agentsec.web.policy/v1", "file": policyRelFile, "deleted": id, "policy": pol})
}

// jobReport extracts the agentsec.report/v1 JSON stored in a finished scan job.
func jobReport(snap jobSnapshot) (scan.Report, bool) {
	if snap.Result == nil {
		return scan.Report{}, false
	}
	sc, ok := snap.Result.StructuredContent.(map[string]any)
	if !ok {
		return scan.Report{}, false
	}
	raw, ok := sc["report"]
	if !ok || raw == nil {
		return scan.Report{}, false
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return scan.Report{}, false
	}
	var rep scan.Report
	if err := json.Unmarshal(data, &rep); err != nil || rep.Schema != scan.Schema {
		return scan.Report{}, false
	}
	return rep, true
}

func handleJobDiff(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator, jobs *jobStore, id string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := authorize(w, r, auth); !ok {
		return
	}
	other := strings.TrimSpace(r.URL.Query().Get("against"))
	if other == "" {
		writeError(w, http.StatusBadRequest, "query parameter against=<job-id> is required")
		return
	}
	if !validJobID(other) {
		writeError(w, http.StatusNotFound, "unknown job: "+other)
		return
	}
	toSnap, ok := jobs.snapshot(id)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown job: "+id)
		return
	}
	fromSnap, ok := jobs.snapshot(other)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown job: "+other)
		return
	}
	toRep, okTo := jobReport(toSnap)
	fromRep, okFrom := jobReport(fromSnap)
	if !okTo || !okFrom {
		writeError(w, http.StatusBadRequest, "both jobs must be finished agentsec_scan jobs with a JSON report")
		return
	}
	diff := scan.DiffReports(fromRep, toRep)
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":     diff.Schema,
		"from":       map[string]any{"id": other, "job": fromSnap.Tool, "started_at": fromSnap.StartedAt},
		"to":         map[string]any{"id": id, "job": toSnap.Tool, "started_at": toSnap.StartedAt},
		"new":        diff.New,
		"fixed":      diff.Fixed,
		"unverified": diff.Unverified,
		"changed":    diff.Changed,
		"unchanged":  diff.Unchanged,
		"summary":    diff.Summary,
	})
}
