package mcpserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxBodyBytes caps one Streamable HTTP JSON-RPC request body. Tool arguments
// are only short paths and booleans, so 1 MiB is generous.
const maxBodyBytes = 1 << 20

// HTTPOptions configures the Streamable HTTP MCP transport.
type HTTPOptions struct {
	// Addr is the listen address (host:port).
	Addr string
	// Auth is the bearer-token policy. Nil (or not Required) means loopback
	// deployments without authentication.
	Auth *Authenticator
	// TLSCertFile and TLSKeyFile optionally enable TLS with a PEM certificate
	// chain and private key. Both must be set together.
	TLSCertFile string
	TLSKeyFile  string
}

// LoadTLSConfig loads a PEM certificate/key pair for the HTTP transports. It
// returns (nil, nil) when neither file is set and an error when only one is
// set or the pair cannot be loaded. The minimum version is TLS 1.2.
func LoadTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	certFile, keyFile = strings.TrimSpace(certFile), strings.TrimSpace(keyFile)
	if certFile == "" && keyFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, errors.New("--tls-cert and --tls-key must be provided together")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate/key: %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// IsLoopbackListen reports whether a listen address only accepts loopback
// connections. Empty hosts (all interfaces), 0.0.0.0 and hostnames other than
// localhost require authentication.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// HTTPHandler returns the Streamable HTTP MCP handler for a single bearer
// token (an empty token disables authentication).
func (s *Server) HTTPHandler(token string) http.Handler {
	return s.HTTPHandlerAuth(NewSingleToken(token))
}

// HTTPHandlerAuth returns the Streamable HTTP MCP handler with the given
// token policy. It serves exactly one endpoint, /mcp:
//
//   - POST performs JSON-RPC; notifications get 202 Accepted with no body.
//     When the request is a tools/call that supplies params._meta.progressToken
//     and accepts text/event-stream, the response is an SSE stream carrying
//     notifications/progress messages followed by the final JSON-RPC response.
//   - DELETE ends the (stateless) session and returns 204.
//   - GET returns 405 because this server opens no server-to-client SSE stream
//     independent of a request.
//
// Browser requests with a non-loopback Origin header are rejected with 403
// (DNS-rebinding protection); server-to-server clients send no Origin header.
func (s *Server) HTTPHandlerAuth(auth *Authenticator) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if origin := r.Header.Get("Origin"); origin != "" && !loopbackOrigin(origin) {
			drainRequestBody(w, r)
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		ctx := r.Context()
		if auth.Required() {
			p, ok := auth.Authenticate(r.Header.Get("Authorization"))
			if !ok {
				drainRequestBody(w, r)
				w.Header().Set("WWW-Authenticate", `Bearer realm="agentsec"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			ctx = WithPrincipal(ctx, p)
		}
		if host := RemoteHost(r.RemoteAddr); host != "" {
			ctx = WithRemoteAddr(ctx, host)
		}
		switch r.Method {
		case http.MethodPost:
			if !s.AllowRequest() {
				drainRequestBody(w, r)
				w.Header().Set("Retry-After", "1")
				http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
				return
			}
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				drainRequestBody(w, r)
				http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
			if err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				} else {
					http.Error(w, "cannot read request body", http.StatusBadRequest)
				}
				return
			}
			if wantsProgressStream(body, r.Header.Get("Accept")) {
				s.serveProgressSSE(w, ctx, body)
				return
			}
			resp, ok := s.Handle(ctx, body)
			if !ok {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(resp)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			w.Header().Set("Allow", "POST, DELETE")
			http.Error(w, "method not allowed: this stateless server does not open a GET SSE stream", http.StatusMethodNotAllowed)
		default:
			w.Header().Set("Allow", "POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	return mux
}

// wantsProgressStream reports whether a POST body is a tools/call request
// carrying params._meta.progressToken while the client accepts SSE.
func wantsProgressStream(body []byte, accept string) bool {
	if !strings.Contains(strings.ToLower(accept), "text/event-stream") {
		return false
	}
	var probe struct {
		Method string `json:"method"`
		Params *struct {
			Meta *struct {
				ProgressToken json.RawMessage `json:"progressToken"`
			} `json:"_meta"`
		} `json:"params"`
	}
	if json.Unmarshal(body, &probe) != nil || probe.Method != "tools/call" || probe.Params == nil || probe.Params.Meta == nil {
		return false
	}
	tok := bytes.TrimSpace(probe.Params.Meta.ProgressToken)
	return len(tok) > 0 && string(tok) != "null"
}

func (s *Server) serveProgressSSE(w http.ResponseWriter, ctx context.Context, body []byte) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	writeMessage := func(payload []byte) {
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
		flusher.Flush()
	}
	resp, ok := s.HandleStream(ctx, body, writeMessage)
	if !ok || len(resp) == 0 {
		return
	}
	writeMessage(resp)
}

// ServeHTTP listens on addr and serves the Streamable HTTP MCP endpoint until
// ctx is cancelled or the listener fails. If ready is non-nil it is called
// with the bound address once the listener is accepting connections.
func (s *Server) ServeHTTP(ctx context.Context, addr, token string, ready func(net.Addr)) error {
	return s.ServeHTTPWithOptions(ctx, HTTPOptions{Addr: addr, Auth: NewSingleToken(token)}, ready)
}

// ServeHTTPWithOptions is ServeHTTP with role tokens and optional TLS.
func (s *Server) ServeHTTPWithOptions(ctx context.Context, opts HTTPOptions, ready func(net.Addr)) error {
	ln, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		return err
	}
	tlsConf, err := LoadTLSConfig(opts.TLSCertFile, opts.TLSKeyFile)
	if err != nil {
		_ = ln.Close()
		return err
	}
	if tlsConf != nil {
		ln = tls.NewListener(ln, tlsConf)
	}
	srv := &http.Server{
		Handler:           s.HTTPHandlerAuth(opts.Auth),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      s.opts.Timeout + 30*time.Second,
		IdleTimeout:       120 * time.Second,
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if ready != nil {
		ready(ln.Addr())
	}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// drainRequestBody consumes a bounded request body before an early error
// response. If the handler replies and closes while a POST body is still in
// flight, the OS can send a TCP reset that discards the response for clients
// such as Python's urllib on Windows; reading the small body first avoids that
// race without letting an unauthenticated caller stream unbounded data.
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

// ListenDescription is a helper for CLI log lines.
func ListenDescription(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return fmt.Sprintf("http://%s/mcp", addr.String())
}

// ListenDescriptionTLS is ListenDescription for TLS listeners.
func ListenDescriptionTLS(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return fmt.Sprintf("https://%s/mcp", addr.String())
}
