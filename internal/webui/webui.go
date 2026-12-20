// Package webui serves the AgentSec web GUI and its JSON API. The GUI is a
// dependency-free, offline single-page app embedded with go:embed; every API
// call goes through the same allowlisted MCP tool layer used by
// `agentsec mcp serve`, so workspace confinement, read-only mode, timeouts and
// serialization are identical across both surfaces.
package webui

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/version"
)

//go:embed static
var embeddedStatic embed.FS

// maxBodyBytes caps one /api/tool request body. Arguments are short paths,
// strings and booleans, so 1 MiB is generous.
const maxBodyBytes = 1 << 20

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

// Handler returns the web GUI and JSON API handler. Static assets and
// /healthz are public; /api/* requires the bearer token when one is configured.
// Without a token (loopback-only deployments), cross-origin browser requests
// are rejected so a random website cannot drive the local API.
func Handler(srv *mcpserver.Server, token string) http.Handler {
	static := staticSub()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		p := r.URL.Path
		switch {
		case p == "/healthz":
			handleHealthz(w, r)
		case p == "/" || p == "/index.html":
			serveStatic(w, r, static, "index.html")
		case strings.HasPrefix(p, "/static/"):
			serveStatic(w, r, static, strings.TrimPrefix(p, "/static/"))
		case strings.HasPrefix(p, "/api/"):
			handleAPI(w, r, srv, token)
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

func handleAPI(w http.ResponseWriter, r *http.Request, srv *mcpserver.Server, token string) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.URL.Path == "/api/tools":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !authorize(w, r, token) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema":    "agentsec.web.tools/v1",
			"version":   version.Version,
			"workspace": srv.Workspace(),
			"read_only": srv.ReadOnly(),
			"enabled":   srv.Tools(),
			"tools":     srv.ToolDefs(),
		})
	case strings.HasPrefix(r.URL.Path, "/api/tool/"):
		name := strings.TrimPrefix(r.URL.Path, "/api/tool/")
		if name == "" || strings.Contains(name, "/") {
			writeError(w, http.StatusNotFound, "unknown tool")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !authorize(w, r, token) {
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			drainRequestBody(w, r)
			writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			} else {
				writeError(w, http.StatusBadRequest, "cannot read request body")
			}
			return
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 || string(trimmed) == "null" {
			trimmed = []byte("{}")
		}
		if trimmed[0] != '{' {
			writeError(w, http.StatusBadRequest, "arguments must be a JSON object")
			return
		}
		result, err := srv.CallTool(r.Context(), name, json.RawMessage(trimmed))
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

// authorize enforces the bearer token when one is configured. In loopback-only
// mode (no token) it rejects cross-origin browser requests; a valid token makes
// cross-origin requests harmless because browsers never attach it
// automatically, so authenticated reverse-proxy setups keep working.
func authorize(w http.ResponseWriter, r *http.Request, token string) bool {
	if token != "" {
		if !validBearer(r.Header.Get("Authorization"), token) {
			drainRequestBody(w, r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="agentsec-web"`)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return false
		}
		return true
	}
	if origin := r.Header.Get("Origin"); origin != "" && !loopbackOrigin(origin) && !sameHostOrigin(origin, r.Host) {
		drainRequestBody(w, r)
		writeError(w, http.StatusForbidden, "forbidden origin")
		return false
	}
	return true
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

func validBearer(header, token string) bool {
	const prefix = "bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	provided := strings.TrimSpace(header[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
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

func sameHostOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return strings.EqualFold(u.Host, host)
}

// Serve listens on addr and serves the web GUI/API until ctx is cancelled or
// the listener fails. If ready is non-nil it is called with the bound address.
func Serve(ctx context.Context, addr string, srv *mcpserver.Server, token string, ready func(net.Addr)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Handler:           Handler(srv, token),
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
