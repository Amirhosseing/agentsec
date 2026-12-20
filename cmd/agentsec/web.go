package main

import (
	"context"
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
  --listen ADDR      listen address (default "127.0.0.1:8080")
  --workspace DIR    directory tools may access; every action path is relative to it (default ".")
  --read-only        expose only the ten read-only tools (hide catalog/incident writes)
  --tools NAMES      comma-separated allowlist of tool names to enable (default: all twelve)
  --token TOKEN      require "Authorization: Bearer TOKEN" (or AGENTSEC_WEB_TOKEN).
                     Required when --listen is not a loopback address. Prefer --token-file or the
                     environment variable: --token is visible in process listings.
  --token-file FILE  read the bearer token from FILE (mutually exclusive with --token)
  --timeout DUR      per tool-call timeout as a Go duration (default 2m)
  --bin-dir DIR      directory containing the AgentSec tools (same as AGENTSEC_BIN_DIR)
  --audit-log FILE   append one JSON line per tool call to FILE (tool, args, exit, error, duration)
  --rate-limit N     cap tool-call requests per second (float; default 0 = unlimited)

Healthcheck flags:
  --url URL          URL to probe (default "http://127.0.0.1:8080/healthz")
  --timeout DUR      request timeout (default 5s)

JSON API (all under the same origin as the GUI):
  GET  /healthz                 liveness probe {"ok":true,...} (public)
  GET  /api/tools               enabled tool definitions, workspace and server mode (auth)
  POST /api/tool/<name>         call one allowlisted tool with a JSON arguments object (auth)
  POST /api/jobs                start an async tool call -> {"id": ...} (auth); stream progress at
  GET  /api/jobs/<id>/events    Server-Sent Events: progress lines, result, done (auth)
  DELETE /api/jobs/<id>         cancel a running job (auth)
  GET  /api/workspace?path=DIR  list a workspace directory (auth)
  POST /api/upload?path=FILE    upload a file (<= 2 MiB, octet-stream) into the workspace (auth, not read-only)

Security model:
  * Same twelve allowlisted tools, workspace confinement, read-only mode, timeouts and
    locking as "agentsec mcp serve".
  * --audit-log FILE appends one JSON line per tool call; --rate-limit N caps tool/upload requests per second.
  * HTTP defaults to loopback; a non-loopback listen without a token is refused at startup.
    Browser API requests without a token must be same-origin or loopback.
  * One embedded offline page: no CDN, no inline script, strict Content-Security-Policy,
    1 MiB JSON / 2 MiB upload body caps, no-store API responses.
  * Jobs are in-memory and bounded (32 jobs, 2000 progress lines each); uploads stay inside --workspace.

Examples:
  agentsec web --workspace /home/me/projects
  agentsec web --listen 127.0.0.1:8080 --read-only --workspace /srv/workspace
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
	token, err := resolveToken(tokenFlag, tokenSet, tokenFileFlag, tokenFileSet, "AGENTSEC_WEB_TOKEN")
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: %v\n", err)
		return 1
	}
	if _, _, err := net.SplitHostPort(listen); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: invalid --listen address %q: %v\n", listen, err)
		return 1
	}
	if token == "" && !mcpserver.IsLoopbackListen(listen) {
		fmt.Fprintf(env.stderr, "agentsec: web: refusing to listen on non-loopback address %q without a token (--token-file FILE, --token, or AGENTSEC_WEB_TOKEN)\n", listen)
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
	})
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: web: %v\n", err)
		return 1
	}
	mode := "read-write"
	if readOnly {
		mode = "read-only"
	}
	auth := "no auth (loopback only)"
	if token != "" {
		auth = "bearer token required"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ready := make(chan net.Addr, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- webui.Serve(ctx, listen, srv, token, func(a net.Addr) { ready <- a })
	}()
	var serveErr error
	select {
	case bound := <-ready:
		fmt.Fprintf(env.stderr, "agentsec web: GUI at http://%s/ (workspace %s, %s, %s, %d/%d tools, timeout %s)\n", bound.String(), srv.Workspace(), mode, auth, len(srv.Tools()), len(mcpserver.ToolNames()), timeout)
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
	for i := 0; i < len(args); i++ {
		a := args[i]
		name := a
		if idx := strings.IndexByte(a, '='); idx >= 0 && strings.HasPrefix(a, "--") {
			name = a[:idx]
		}
		switch name {
		case "-h", "--help":
			fmt.Fprintln(env.stdout, "Usage: agentsec web healthcheck [--url URL] [--timeout DUR]")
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
		default:
			fmt.Fprintf(env.stderr, "agentsec: web healthcheck: unknown argument %q\n", a)
			return 1
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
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
