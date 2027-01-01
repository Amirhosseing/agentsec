package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/toolset"
	"github.com/Amirhosseing/agentsec/internal/webui"
)

const webHelp = `agentsec web — browser GUI and JSON API for the Agent Security Stack

Usage:
  agentsec web [flags]                 Start the web GUI (default http://127.0.0.1:8080/)
  agentsec web healthcheck [flags]     Probe a running server's /healthz endpoint
  agentsec web help

Serve flags:
  --config FILE      JSON config file; flags given on the command line override it
  --listen ADDR      listen address (default "127.0.0.1:8080")
  --workspace DIR    directory tools may access; every action path is relative to it (default ".")
  --read-only        expose only the eleven read-only tools (hide catalog/incident writes)
  --tools NAMES      comma-separated allowlist of tool names to enable (default: all thirteen)
  --token TOKEN      require "Authorization: Bearer TOKEN" (or AGENTSEC_WEB_TOKEN).
                     Required when --listen is not a loopback address. Prefer --token-file or the
                     environment variable: --token is visible in process listings.
  --token-file FILE  read the bearer token from FILE (mutually exclusive with --token)
  --tokens-file FILE JSON file of named bearer tokens with roles (viewer|operator); mutually
                     exclusive with --token, --token-file and AGENTSEC_WEB_TOKEN
  --tls-cert FILE    PEM certificate chain enabling HTTPS (requires --tls-key)
  --tls-key FILE     PEM private key enabling HTTPS (requires --tls-cert)
  --timeout DUR      per tool-call timeout as a Go duration (default 2m)
  --bin-dir DIR      directory containing the AgentSec tools (same as AGENTSEC_BIN_DIR)
  --audit-log FILE   append one JSON line per tool call to FILE (time, tool, args, exit, error, duration, actor, role, remote_ip)
  --rate-limit N     cap tool/upload requests per second (float; default 0 = unlimited)

Healthcheck flags:
  --url URL          URL to probe (default "http://127.0.0.1:8080/healthz")
  --timeout DUR      request timeout (default 5s)
  --ca FILE          PEM root CA bundle used to verify https targets (for private/self-signed certs)

JSON API (all under the same origin as the GUI):
  GET  /healthz                 liveness probe {"ok":true,...} (public)
  GET  /metrics                 Prometheus text metrics: tool calls, durations, jobs, rate limits (auth)
  GET  /api/tools               enabled tool definitions, principal role, workspace and mode (auth)
  POST /api/tool/<name>         call one allowlisted tool with a JSON arguments object (auth)
  GET  /api/jobs                list recent jobs with status (auth)
  POST /api/jobs                start an async tool call -> {"id": ...} (auth); stream progress at
  GET  /api/jobs/<id>           fetch a job snapshot: status, progress lines and result (auth)
  GET  /api/jobs/<id>/events    Server-Sent Events: progress lines, result, done; resumable with Last-Event-ID (auth)
  DELETE /api/jobs/<id>         cancel a running job (auth, operator)
  GET  /api/workspace?path=DIR  list a workspace directory (auth)
  GET  /api/preview?path=FILE   read-only text preview of a workspace file (<= 64 KiB) (auth)
  POST /api/upload?path=FILE    upload a file (<= 2 MiB, octet-stream) into the workspace (auth, operator, not read-only)

Security model:
  * Same thirteen allowlisted tools, workspace confinement, read-only mode, timeouts and
    locking as "agentsec mcp serve".
  * --tokens-file adds named viewer/operator tokens: viewers only see and call read-only tools
    and cannot upload files or cancel jobs. --tls-cert/--tls-key serve HTTPS (TLS 1.2+).
  * HTTP defaults to loopback; a non-loopback listen without a token or tokens file is refused
    at startup. Browser API requests without a token must be same-origin or loopback.
  * One embedded offline page: no CDN, no inline script, strict Content-Security-Policy,
    1 MiB JSON / 2 MiB upload body caps, no-store API responses.
  * Jobs are in-memory and bounded (32 jobs, 2000 progress lines each); uploads stay inside --workspace.

Examples:
  agentsec web --workspace /home/me/projects
  agentsec web --listen 127.0.0.1:8080 --read-only --workspace /srv/workspace
  agentsec web --listen 0.0.0.0:8443 --tls-cert cert.pem --tls-key key.pem --tokens-file tokens.json --workspace /workspace
  export AGENTSEC_WEB_TOKEN="$(openssl rand -hex 32)"
  agentsec web --listen 0.0.0.0:8080 --workspace /workspace
`

func cmdWeb(env cliEnv, opts toolset.ResolveOptions, args []string) int {
	if len(args) > 0 {
		switch strings.ToLower(args[0]) {
		case "help", "-h", "--help":
			fmt.Fprint(env.stdout, webHelp)
			return 0
		case "healthcheck":
			return cmdWebHealthcheck(env, args[1:])
		}
	}
	rest := args
	listen := "127.0.0.1:8080"
	workspace := "."
	tokenFlag := ""
	tokenSet := false
	tokenFileFlag := ""
	tokenFileSet := false
	readOnly := false
	var allowTools []string
	timeout := 2 * time.Minute
	auditLogPath := ""
	rateLimit := 0.0
	tokensFile := ""
	tokensFileSet := false
	tlsCertPath := ""
	tlsKeyPath := ""
	rest, cfgPath, cfgErr := extractConfigFlag(rest)
	if cfgErr != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: %v\n", cfgErr)
		return 1
	}
	if cfgPath != "" {
		cfg, err := loadServerConfig(cfgPath)
		if err != nil {
			fmt.Fprintf(env.stderr, "agentsec: web: %v\n", err)
			return 1
		}
		if cfg.Workspace != "" {
			workspace = cfg.Workspace
		}
		if cfg.Listen != "" {
			listen = cfg.Listen
		}
		if cfg.ReadOnly != nil {
			readOnly = *cfg.ReadOnly
		}
		allowTools = append([]string(nil), cfg.Tools...)
		if cfg.TokenFile != "" {
			tokenFileFlag, tokenFileSet = cfg.TokenFile, true
		}
		if cfg.TokensFile != "" {
			tokensFile, tokensFileSet = cfg.TokensFile, true
		}
		tlsCertPath, tlsKeyPath = cfg.TLSCert, cfg.TLSKey
		if cfg.Timeout != "" {
			d, _ := time.ParseDuration(strings.TrimSpace(cfg.Timeout))
			timeout = d
		}
		if cfg.BinDir != "" {
			opts.BinDir = cfg.BinDir
		}
		if cfg.AuditLog != "" {
			auditLogPath = cfg.AuditLog
		}
		if cfg.RateLimit != nil {
			rateLimit = *cfg.RateLimit
		}
	}
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		name := a
		if idx := strings.IndexByte(a, '='); idx >= 0 && strings.HasPrefix(a, "--") {
			name = a[:idx]
		}
		switch name {
		case "-h", "--help":
			fmt.Fprint(env.stdout, webHelp)
			return 0
		case "--read-only":
			if strings.Contains(a, "=") {
				fmt.Fprintln(env.stderr, "agentsec: web: --read-only takes no value")
				return 1
			}
			readOnly = true
		case "--tools":
			val, ok := mcpFlagValue(rest, &i, "--tools")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web: --tools requires a comma-separated list of tool names")
				return 1
			}
			allowTools = nil
			for _, part := range strings.Split(val, ",") {
				if t := strings.TrimSpace(part); t != "" {
					allowTools = append(allowTools, t)
				}
			}
			if len(allowTools) == 0 {
				fmt.Fprintln(env.stderr, "agentsec: web: --tools requires at least one tool name")
				return 1
			}
		case "--listen":
			val, ok := mcpFlagValue(rest, &i, "--listen")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web: --listen requires an address such as 127.0.0.1:8080")
				return 1
			}
			listen = strings.TrimSpace(val)
		case "--workspace":
			val, ok := mcpFlagValue(rest, &i, "--workspace")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web: --workspace requires a directory")
				return 1
			}
			workspace = val
		case "--token":
			val, ok := mcpFlagValue(rest, &i, "--token")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: web: --token requires a value")
				return 1
			}
			tokenFlag, tokenSet = val, true
		case "--token-file":
			val, ok := mcpFlagValue(rest, &i, "--token-file")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: web: --token-file requires a path")
				return 1
			}
			tokenFileFlag, tokenFileSet = val, true
		case "--tokens-file":
			val, ok := mcpFlagValue(rest, &i, "--tokens-file")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web: --tokens-file requires a path")
				return 1
			}
			tokensFile, tokensFileSet = val, true
		case "--tls-cert":
			val, ok := mcpFlagValue(rest, &i, "--tls-cert")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web: --tls-cert requires a PEM certificate file")
				return 1
			}
			tlsCertPath = val
		case "--tls-key":
			val, ok := mcpFlagValue(rest, &i, "--tls-key")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web: --tls-key requires a PEM private key file")
				return 1
			}
			tlsKeyPath = val
		case "--timeout":
			val, ok := mcpFlagValue(rest, &i, "--timeout")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: web: --timeout requires a duration such as 2m or 90s")
				return 1
			}
			d, err := time.ParseDuration(strings.TrimSpace(val))
			if err != nil || d <= 0 {
				fmt.Fprintf(env.stderr, "agentsec: web: invalid --timeout %q (use a Go duration such as 2m or 90s)\n", val)
				return 1
			}
			timeout = d
		case "--bin-dir":
			val, ok := mcpFlagValue(rest, &i, "--bin-dir")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web: --bin-dir requires a directory")
				return 1
			}
			opts.BinDir = val
		case "--audit-log":
			val, ok := mcpFlagValue(rest, &i, "--audit-log")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web: --audit-log requires a file path")
				return 1
			}
			auditLogPath = val
		case "--rate-limit":
			val, ok := mcpFlagValue(rest, &i, "--rate-limit")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: web: --rate-limit requires a positive number")
				return 1
			}
			f, err := parseRateLimit(val)
			if err != nil {
				fmt.Fprintf(env.stderr, "agentsec: web: %v\n", err)
				return 1
			}
			rateLimit = f
		default:
			fmt.Fprintf(env.stderr, "agentsec: web: unknown argument %q\n", a)
			return 1
		}
	}
	if opts.BinDir == "" {
		opts.BinDir = os.Getenv("AGENTSEC_BIN_DIR")
	}
	auth, err := resolveAuth(tokenFlag, tokenSet, tokenFileFlag, tokenFileSet, tokensFile, tokensFileSet, "AGENTSEC_WEB_TOKEN")
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: %v\n", err)
		return 1
	}
	if err := loadTLS(tlsCertPath, tlsKeyPath); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: %v\n", err)
		return 1
	}
	if _, _, err := net.SplitHostPort(listen); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: invalid --listen address %q: %v\n", listen, err)
		return 1
	}
	if !auth.Required() && !mcpserver.IsLoopbackListen(listen) {
		fmt.Fprintf(env.stderr, "agentsec: web: refusing to listen on non-loopback address %q without a token or --tokens-file (--token-file FILE, --token, or AGENTSEC_WEB_TOKEN)\n", listen)
		return 1
	}
	var auditLog io.Writer
	if auditLogPath != "" {
		f, err := openAuditLog(auditLogPath)
		if err != nil {
			fmt.Fprintf(env.stderr, "agentsec: web: open audit log: %v\n", err)
			return 1
		}
		defer f.Close()
		auditLog = f
	}
	srv, err := mcpserver.New(mcpserver.Options{
		Workspace: workspace,
		BinDir:    opts.BinDir,
		SelfDir:   opts.SelfDir,
		LookPath:  opts.LookPath,
		GOOS:      opts.GOOS,
		Timeout:   timeout,
		ReadOnly:  readOnly,
		Tools:     allowTools,
		AuditLog:  auditLog,
		RateLimit: rateLimit,

		ProtectedFiles: []string{tokensFile, tokenFileFlag, tlsKeyPath, auditLogPath},
	})
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: %v\n", err)
		return 1
	}
	mode := "read-write"
	if readOnly {
		mode = "read-only"
	}
	authDesc := auth.Describe()
	scheme := "http"
	if tlsCertPath != "" {
		scheme = "https"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ready := make(chan net.Addr, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- webui.ServeWithOptions(ctx, webui.Options{
			Addr:        listen,
			Auth:        auth,
			TLSCertFile: tlsCertPath,
			TLSKeyFile:  tlsKeyPath,
		}, srv, func(a net.Addr) { ready <- a })
	}()
	var serveErr error
	select {
	case bound := <-ready:
		fmt.Fprintf(env.stderr, "agentsec web: GUI at %s://%s/ (workspace %s, %s, %s, %d/%d tools, timeout %s)\n", scheme, bound.String(), srv.Workspace(), mode, authDesc, len(srv.Tools()), len(mcpserver.ToolNames()), timeout)
		serveErr = <-errCh
	case serveErr = <-errCh:
	}
	if serveErr != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: %v\n", serveErr)
		return 1
	}
	return 0
}

func cmdWebHealthcheck(env cliEnv, args []string) int {
	target := "http://127.0.0.1:8080/healthz"
	timeout := 5 * time.Second
	caFile := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		name := a
		if idx := strings.IndexByte(a, '='); idx >= 0 && strings.HasPrefix(a, "--") {
			name = a[:idx]
		}
		switch name {
		case "-h", "--help":
			fmt.Fprintln(env.stdout, "Usage: agentsec web healthcheck [--url URL] [--timeout DUR] [--ca FILE]")
			return 0
		case "--url":
			val, ok := mcpFlagValue(args, &i, "--url")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web healthcheck: --url requires a URL")
				return 1
			}
			target = strings.TrimSpace(val)
		case "--timeout":
			val, ok := mcpFlagValue(args, &i, "--timeout")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: web healthcheck: --timeout requires a duration")
				return 1
			}
			d, err := time.ParseDuration(strings.TrimSpace(val))
			if err != nil || d <= 0 {
				fmt.Fprintf(env.stderr, "agentsec: web healthcheck: invalid --timeout %q\n", val)
				return 1
			}
			timeout = d
		case "--ca":
			val, ok := mcpFlagValue(args, &i, "--ca")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: web healthcheck: --ca requires a PEM certificate file")
				return 1
			}
			caFile = val
		default:
			fmt.Fprintf(env.stderr, "agentsec: web healthcheck: unknown argument %q\n", a)
			return 1
		}
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pemData, err := os.ReadFile(caFile)
		if err != nil {
			fmt.Fprintf(env.stderr, "agentsec: web healthcheck: read --ca: %v\n", err)
			return 1
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			fmt.Fprintf(env.stderr, "agentsec: web healthcheck: --ca file %q contains no PEM certificates\n", caFile)
			return 1
		}
		tlsConf.RootCAs = pool
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: tlsConf},
	}
	resp, err := client.Get(target)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: web healthcheck: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Fprintf(env.stderr, "agentsec: web healthcheck: %s returned HTTP %d\n", target, resp.StatusCode)
		return 1
	}
	fmt.Fprintf(env.stdout, "ok %s\n", target)
	return 0
}
