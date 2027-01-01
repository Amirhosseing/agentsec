// Package webui serves the AgentSec web GUI and its JSON API. The GUI is a
// dependency-free, offline single-page app embedded with go:embed; every API
// call goes through the same allowlisted MCP tool layer used by
// `agentsec mcp serve`, so workspace confinement, read-only mode, timeouts,
// roles and locking are identical across both surfaces.
package webui

import (
	"bytes"
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/version"
)

//go:embed static
var embeddedStatic embed.FS

// maxBodyBytes caps one JSON request body; maxUploadBytes caps raw uploads.
const (
	maxBodyBytes   = 1 << 20
	maxUploadBytes = 2 << 20
)

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; " +
	"img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; " +
	"frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

func staticSub() fs.FS {
	sub, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		// The embed directive guarantees the directory exists.
		panic(err)
	}
	return sub
}

// Handler returns the web GUI and JSON API handler for a single bearer token
// (empty disables authentication; loopback-only mode). Static assets and
// /healthz are public; /api/* and /metrics require the bearer token when one
// is configured.
func Handler(srv *mcpserver.Server, token string) http.Handler {
	return HandlerAuth(srv, mcpserver.NewSingleToken(token))
}

// HandlerAuth returns the handler for the given authentication policy (a
// single token, a named-role tokens file, or nil for loopback-only mode).
// Without auth, cross-origin browser requests are rejected so a random website
// cannot drive the local API.
func HandlerAuth(srv *mcpserver.Server, auth *mcpserver.Authenticator) http.Handler {
	static := staticSub()
	jobs := newJobStore()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		p := r.URL.Path
		switch {
		case p == "/healthz":
			handleHealthz(w, r)
		case p == "/metrics":
			handleMetrics(w, r, srv, auth, jobs)
		case p == "/" || p == "/index.html":
			serveStatic(w, r, static, "index.html")
		case strings.HasPrefix(p, "/static/"):
			serveStatic(w, r, static, strings.TrimPrefix(p, "/static/"))
		case strings.HasPrefix(p, "/api/"):
			handleAPI(w, r, srv, auth, jobs)
		default:
			http.NotFound(w, r)
		}
	})
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"ok":true,"service":"agentsec","version":` + quoteJSON(version.Version) + `}` + "\n"))
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func serveStatic(w http.ResponseWriter, r *http.Request, static fs.FS, name string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clean := path.Clean("/" + name)
	if clean == "/" {
		clean = "/index.html"
	}
	clean = strings.TrimPrefix(clean, "/")
	if strings.Contains(clean, "..") {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(static, clean)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctype := "application/octet-stream"
	switch path.Ext(clean) {
	case ".html":
		ctype = "text/html; charset=utf-8"
	case ".js":
		ctype = "text/javascript; charset=utf-8"
	case ".css":
		ctype = "text/css; charset=utf-8"
	case ".svg":
		ctype = "image/svg+xml"
	case ".json":
		ctype = "application/json; charset=utf-8"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}

type apiError struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiError{Error: msg})
}

// handleMetrics serves Prometheus text metrics. It requires the same
// authentication as /api/* but is never rate-limited.
func handleMetrics(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator, jobs *jobStore) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := authorize(w, r, auth); !ok {
		return
	}
	body := srv.MetricsText() + jobs.metricsText()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, body)
}

func withRequestContext(r *http.Request, p mcpserver.Principal) *http.Request {
	ctx := mcpserver.WithPrincipal(r.Context(), p)
	if host := mcpserver.RemoteHost(r.RemoteAddr); host != "" {
		ctx = mcpserver.WithRemoteAddr(ctx, host)
	}
	return r.WithContext(ctx)
}

func handleAPI(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, auth *mcpserver.Authenticator, jobs *jobStore) {
	w.Header().Set("Cache-Control", "no-store")
	p := r.URL.Path
	switch {
	case p == "/api/tools":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		principal, ok := authorize(w, r, auth)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema":    "agentsec.web.tools/v1",
			"version":   version.Version,
			"workspace": srv.Workspace(),
			"read_only": srv.ReadOnly(),
			"enabled":   srv.ToolsFor(principal),
			"tools":     srv.ToolDefsFor(principal),
			"actor":     principal.Name,
			"role":      string(principal.Role),
		})
	case p == "/api/workspace":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if _, ok := authorize(w, r, auth); !ok {
			return
		}
		clean, entries, truncated, err := srv.ListWorkspace(r.URL.Query().Get("path"))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if entries == nil {
			entries = []mcpserver.WorkspaceEntry{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": clean, "entries": entries, "truncated": truncated})
	case p == "/api/preview":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		principal, ok := authorize(w, r, auth)
		if !ok {
			return
		}
		target := r.URL.Query().Get("path")
		preview, err := srv.PreviewFile(target)
		auditFile(r, srv, principal, "web_file_preview", map[string]any{"path": target}, err)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, preview)
	case p == "/api/upload":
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
			writeError(w, http.StatusForbidden, "read-only mode: uploads are disabled")
			return
		}
		if principal.Role == mcpserver.RoleViewer {
			drainRequestBody(w, r)
			writeError(w, http.StatusForbidden, "viewer role: uploads are disabled")
			return
		}
		if !allowRate(w, r, srv) {
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/octet-stream" {
			drainRequestBody(w, r)
			writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/octet-stream")
			return
		}
		overwrite := r.URL.Query().Get("overwrite") == "1"
		abs, clean, err := srv.PrepareUpload(r.URL.Query().Get("path"), overwrite)
		if err != nil {
			drainRequestBody(w, r)
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUploadBytes))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, http.StatusRequestEntityTooLarge, "upload too large (limit 2 MiB)")
			} else {
				writeError(w, http.StatusBadRequest, "cannot read upload body")
			}
			return
		}
		flags := os.O_WRONLY | os.O_CREATE
		if overwrite {
			flags |= os.O_TRUNC
		} else {
			flags |= os.O_EXCL
		}
		details := map[string]any{"path": clean, "size": len(data), "overwrite": overwrite}
		f, err := os.OpenFile(abs, flags, 0o644)
		if err != nil {
			auditFile(r, srv, principal, "web_file_upload", details, err)
			writeError(w, http.StatusBadRequest, "cannot write file: "+err.Error())
			return
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(abs)
			auditFile(r, srv, principal, "web_file_upload", details, err)
			writeError(w, http.StatusInternalServerError, "cannot write file")
			return
		}
		err = f.Close()
		auditFile(r, srv, principal, "web_file_upload", details, err)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot write file")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"path": clean, "size": len(data)})
	case p == "/api/policy":
		handlePolicyGet(w, r, srv, auth)
	case p == "/api/policy/waivers":
		handlePolicyWaiverCreate(w, r, srv, auth)
	case strings.HasPrefix(p, "/api/policy/waivers/"):
		handlePolicyWaiverDelete(w, r, srv, auth, strings.TrimPrefix(p, "/api/policy/waivers/"))
	case p == "/api/baseline":
		handleBaselineGet(w, r, srv, auth, jobs)
	case p == "/api/baseline/expire":
		handleBaselineExpire(w, r, srv, auth)
	case p == "/api/baseline/prune":
		handleBaselinePrune(w, r, srv, auth)
	case p == "/api/baseline/diff":
		handleBaselineDiff(w, r, srv, auth, jobs)
	case p == "/api/jobs":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		principal, ok := authorize(w, r, auth)
		if !ok {
			return
		}
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs.list()})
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
			Tool      string          `json:"tool"`
			Arguments json.RawMessage `json:"arguments"`
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || strings.TrimSpace(req.Tool) == "" {
			writeError(w, http.StatusBadRequest, "body must be {\"tool\": \"<name>\", \"arguments\": {...}}")
			return
		}
		args := bytes.TrimSpace(req.Arguments)
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		if args[0] != '{' {
			writeError(w, http.StatusBadRequest, "arguments must be a JSON object")
			return
		}
		known := false
		for _, n := range mcpserver.ToolNames() {
			if n == req.Tool {
				known = true
				break
			}
		}
		if !known {
			writeError(w, http.StatusNotFound, "unknown tool: "+req.Tool)
			return
		}
		if principal.Role == mcpserver.RoleViewer && !mcpserver.IsReadOnlyTool(req.Tool) {
			writeError(w, http.StatusForbidden, "tool not enabled for role viewer: "+req.Tool)
			return
		}
		enabled := false
		for _, n := range srv.ToolsFor(principal) {
			if n == req.Tool {
				enabled = true
				break
			}
		}
		if !enabled {
			writeError(w, http.StatusForbidden, "tool not enabled: "+req.Tool)
			return
		}
		j, err := jobs.start(srv, req.Tool, json.RawMessage(args), principal)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot start job")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"id": j.id, "tool": req.Tool})
	case strings.HasPrefix(p, "/api/jobs/"):
		rest := strings.TrimPrefix(p, "/api/jobs/")
		if strings.HasSuffix(rest, "/diff") {
			id := strings.TrimSuffix(rest, "/diff")
			if !validJobID(id) {
				writeError(w, http.StatusNotFound, "unknown job")
				return
			}
			handleJobDiff(w, r, srv, auth, jobs, id)
			return
		}
		if strings.HasSuffix(rest, "/events") {
			id := strings.TrimSuffix(rest, "/events")
			if !validJobID(id) {
				writeError(w, http.StatusNotFound, "unknown job")
				return
			}
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				writeError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			if _, ok := authorize(w, r, auth); !ok {
				return
			}
			j := jobs.get(id)
			if j == nil {
				writeError(w, http.StatusNotFound, "unknown job")
				return
			}
			serveJobEvents(w, r, j)
			return
		}
		if !validJobID(rest) {
			writeError(w, http.StatusNotFound, "unknown job")
			return
		}
		switch r.Method {
		case http.MethodGet:
			if _, ok := authorize(w, r, auth); !ok {
				return
			}
			snap, ok := jobs.snapshot(rest)
			if !ok {
				writeError(w, http.StatusNotFound, "unknown job")
				return
			}
			writeJSON(w, http.StatusOK, snap)
		case http.MethodDelete:
			principal, ok := authorize(w, r, auth)
			if !ok {
				return
			}
			if principal.Role == mcpserver.RoleViewer {
				writeError(w, http.StatusForbidden, "viewer role: canceling jobs is disabled")
				return
			}
			if !jobs.cancel(rest) {
				writeError(w, http.StatusNotFound, "unknown job")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"id": rest, "canceled": true})
		default:
			w.Header().Set("Allow", "GET, DELETE")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	case strings.HasPrefix(p, "/api/tool/"):
		name := strings.TrimPrefix(p, "/api/tool/")
		if name == "" || strings.Contains(name, "/") {
			writeError(w, http.StatusNotFound, "unknown tool")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		principal, ok := authorize(w, r, auth)
		if !ok {
			return
		}
		if !allowRate(w, r, srv) {
			return
		}
		body, ok := readJSONBody(w, r)
		if !ok {
			return
		}
		if body[0] != '{' {
			writeError(w, http.StatusBadRequest, "arguments must be a JSON object")
			return
		}
		r = withRequestContext(r, principal)
		result, err := srv.CallTool(r.Context(), name, json.RawMessage(body))
		if err != nil {
			msg := err.Error()
			if strings.HasPrefix(msg, "unknown tool") {
				writeError(w, http.StatusNotFound, msg)
			} else {
				writeError(w, http.StatusForbidden, msg)
			}
			return
		}
		writeJSON(w, http.StatusOK, result)
	default:
		writeError(w, http.StatusNotFound, "unknown API endpoint")
	}
}

func allowRate(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server) bool {
	if srv.AllowRequest() {
		return true
	}
	drainRequestBody(w, r)
	w.Header().Set("Retry-After", "1")
	writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
	return false
}

func readJSONBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		drainRequestBody(w, r)
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeError(w, http.StatusBadRequest, "cannot read request body")
		}
		return nil, false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		trimmed = []byte("{}")
	}
	return trimmed, true
}

func validJobID(id string) bool {
	if len(id) == 0 || len(id) > maxJobEventID {
		return false
	}
	for _, ch := range id {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// sseResume is the parsed Last-Event-ID state for a job SSE stream.
type sseResume struct {
	done       bool
	skipResult bool
	linesFrom  int // number of progress lines already received (0 = none); -1 = skip all
}

func parseLastEventID(raw string) sseResume {
	id := strings.TrimSpace(raw)
	switch id {
	case "":
		return sseResume{}
	case "result":
		return sseResume{skipResult: true, linesFrom: -1}
	case "done":
		return sseResume{done: true}
	default:
		n, err := strconv.Atoi(id)
		if err != nil || n < 0 {
			return sseResume{}
		}
		return sseResume{linesFrom: n}
	}
}

func serveJobEvents(w http.ResponseWriter, r *http.Request, j *job) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	writeEvent := func(event, id string, v any) bool {
		b, err := json.Marshal(v)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", id, event, b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	resume := parseLastEventID(r.Header.Get("Last-Event-ID"))
	if resume.done {
		_ = writeEvent("done", "done", map[string]any{"id": j.id})
		return
	}
	sentLines := resume.linesFrom
	if sentLines < 0 {
		sentLines = maxJobLines
	}
	sentResult := resume.skipResult
	for {
		j.mu.Lock()
		from := sentLines
		var lines []string
		if from < len(j.lines) {
			lines = append([]string(nil), j.lines[from:]...)
			sentLines = len(j.lines)
		}
		var res *mcpserver.CallResult
		if j.result != nil && !sentResult {
			copyRes := *j.result
			res = &copyRes
		}
		finished := j.finished
		wait := j.notify
		j.mu.Unlock()
		for i, line := range lines {
			if !writeEvent("progress", strconv.Itoa(from+i+1), line) {
				return
			}
		}
		if res != nil {
			sentResult = true
			if !writeEvent("result", "result", res) {
				return
			}
		}
		if finished {
			_ = writeEvent("done", "done", map[string]any{"id": j.id})
			return
		}
		select {
		case <-wait:
		case <-r.Context().Done():
			return
		}
	}
}

// authorize enforces the configured token policy. With auth required, a valid
// bearer token yields its principal (viewer or operator). In loopback-only
// mode (no auth configured) cross-origin browser requests are rejected and the
// caller is treated as an anonymous operator.
func authorize(w http.ResponseWriter, r *http.Request, auth *mcpserver.Authenticator) (mcpserver.Principal, bool) {
	if auth.Required() {
		p, ok := auth.Authenticate(r.Header.Get("Authorization"))
		if !ok {
			drainRequestBody(w, r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="agentsec-web"`)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return mcpserver.Principal{}, false
		}
		return p, true
	}
	if origin := r.Header.Get("Origin"); origin != "" && !loopbackOrigin(origin) {
		drainRequestBody(w, r)
		writeError(w, http.StatusForbidden, "forbidden origin")
		return mcpserver.Principal{}, false
	}
	// Loopback-only mode is only safe if the request is actually addressed to a
	// loopback host. A browser page on an attacker-controlled domain can resolve
	// that domain to 127.0.0.1 (DNS rebinding) and send Host/Origin matching the
	// rebindable name, so accepting an arbitrary Host here would let it drive the
	// local operator API. Reject any non-loopback Host when no token is set.
	if !loopbackHost(r.Host) {
		drainRequestBody(w, r)
		writeError(w, http.StatusForbidden, "forbidden host")
		return mcpserver.Principal{}, false
	}
	return mcpserver.AnonymousPrincipal(), true
}

// loopbackHost reports whether a Host header names a loopback address (with an
// optional port). localhost and *.localhost are accepted alongside 127.0.0.0/8
// and ::1.
func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// drainRequestBody consumes a bounded POST body before an early error response
// so closing the connection cannot reset the response (RST) on clients that
// are still sending the body.
func drainRequestBody(w http.ResponseWriter, r *http.Request) {
	if r.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, maxBodyBytes))
}

func loopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Options configures the web server listener.
type Options struct {
	// Addr is the listen address (host:port).
	Addr string
	// Auth is the bearer-token policy; nil enables loopback-only mode.
	Auth *mcpserver.Authenticator
	// TLSCertFile and TLSKeyFile optionally enable TLS; both are required
	// together.
	TLSCertFile string
	TLSKeyFile  string
}

// Serve listens on addr and serves the web GUI/API until ctx is cancelled or
// the listener fails. If ready is non-nil it is called with the bound address.
func Serve(ctx context.Context, addr string, srv *mcpserver.Server, token string, ready func(net.Addr)) error {
	return ServeWithOptions(ctx, Options{Addr: addr, Auth: mcpserver.NewSingleToken(token)}, srv, ready)
}

// ServeWithOptions is Serve with role tokens and optional TLS.
func ServeWithOptions(ctx context.Context, opts Options, srv *mcpserver.Server, ready func(net.Addr)) error {
	ln, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		return err
	}
	tlsConf, err := mcpserver.LoadTLSConfig(opts.TLSCertFile, opts.TLSKeyFile)
	if err != nil {
		_ = ln.Close()
		return err
	}
	if tlsConf != nil {
		ln = tls.NewListener(ln, tlsConf)
	}
	httpSrv := &http.Server{
		Handler:           HandlerAuth(srv, opts.Auth),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      srv.Timeout() + 30*time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	if ready != nil {
		ready(ln.Addr())
	}
	err = httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
