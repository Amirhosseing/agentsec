package main

import (
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
	"github.com/Amirhosseing/agentsec/internal/toolset"
)

const mcpHelp = `agentsec mcp — serve the Agent Security Stack as a Model Context Protocol server

Usage:
  agentsec mcp serve                         Run over stdio (default)
  agentsec mcp serve --http 127.0.0.1:8765   Run over Streamable HTTP at /mcp
  agentsec mcp help

Serve flags:
  --config FILE      JSON config file; flags given on the command line override it
  --stdio            use the stdio transport (default when --http is not set)
  --http ADDR        listen for Streamable HTTP MCP requests at http://ADDR/mcp
  --workspace DIR    directory tools may access; every tool path is relative to it (default ".")
  --read-only        expose only the eleven read-only tools (hide the two writing tools)
  --tools NAMES      comma-separated allowlist of MCP tool names to enable (default: all thirteen)
  --token TOKEN      require "Authorization: Bearer TOKEN" on HTTP requests (or AGENTSEC_MCP_TOKEN).
                     Required when --http listens on a non-loopback address. Prefer --token-file
                     or the environment variable: --token is visible in process listings.
  --token-file FILE  read the bearer token from FILE (mutually exclusive with --token)
  --tokens-file FILE JSON file of named bearer tokens with roles (viewer|operator); mutually
                     exclusive with --token, --token-file and AGENTSEC_MCP_TOKEN
  --tls-cert FILE    PEM certificate chain enabling HTTPS for --http (requires --tls-key)
  --tls-key FILE     PEM private key enabling HTTPS for --http (requires --tls-cert)
  --timeout DUR      per tool-call timeout as a Go duration (default 2m)
  --bin-dir DIR      directory containing the AgentSec tools (same as AGENTSEC_BIN_DIR)
  --audit-log FILE   append one JSON line per tool call to FILE (time, tool, args, exit, error, duration, actor, role, remote_ip)
  --rate-limit N     cap HTTP POST tool calls per second (float; default 0 = unlimited)

MCP tools (all return structuredContent {tool, exit_code, is_error, output, report?}):
  agentsec_tools                   list the eight tools with resolved path, source and version (read-only)
  agentsec_doctor                  run each tool's offline doctor self-test (read-only)
  agentsec_scan                    run the unified offline scan (agent-preflight, preflight, trustgate, preflight-detect, aig) -> agentsec.report/v1 or SARIF (read-only)
  agentsec_validate_preflight      agent-preflight check on a workspace path (+ optional catalog stats) (read-only)
  agentsec_trustgate_scan          offline GitHub Actions -> AWS IAM OIDC trust audit (read-only)
  agentsec_preflight_detect_scan   offline detection scan of agent traces, AgentIR reports or OTLP JSON (read-only)
  agentsec_mcpmap_plan             offline candidate plan for an authorized scope; zero requests (read-only)
  agentsec_aig_analyze             identity path queries against an existing AIG snapshot (read-only)
  agentsec_preflight_check         offline self-hosted stack config preflight (keycloak, ...) (read-only)
  agentsec_catalog_list            query an existing agent-catalog JSON file in the workspace (read-only)
  agentsec_catalog_diff            compare two agent-catalog JSON files in the workspace (read-only)
  agentsec_run_catalog             import artifacts into an agent-catalog JSON file in the workspace
  agentsec_run_incident            verify an AgentIR case and write report.json / timeline.jsonl / findings.ocsf.json

MCP protocol features:
  * Resources: resources/list and resources/read expose workspace files as read-only text previews (<= 64 KiB).
  * Prompts: prompts/list and prompts/get provide reusable templates (scan-workspace, validate-preflight, catalog-merge, incident).
  * Progress: tools/call with params._meta.progressToken streams notifications/progress while a tool runs.

Safety model:
  * Offline only; no downloads, no telemetry, no shell (tools are executed with argument arrays).
  * Tool arguments are paths relative to --workspace. Absolute paths, ".." traversal and symlinks
    that resolve outside the workspace are rejected.
  * --read-only removes agentsec_run_catalog and agentsec_run_incident; --tools enables only the named tools.
  * --tokens-file adds named viewer/operator tokens: viewers only see and call read-only tools.
  * HTTP defaults to loopback; non-loopback listens require a token or tokens file. Browser requests
    with a non-loopback Origin header are rejected. --tls-cert/--tls-key serve HTTPS (TLS 1.2+).
  * The server exposes a fixed allowlist of thirteen tools; it does not forward arbitrary commands.

Examples:
  # Hermes Agent (~/.hermes/config.yaml) or OpenClaw (mcp.servers):
  #   command: /opt/agentsec/agentsec
  #   args: ["mcp", "serve", "--workspace", "/home/me/projects"]
  agentsec mcp serve --workspace /home/me/projects

  # Strictly read-only subset:
  agentsec mcp serve --read-only --tools agentsec_tools,agentsec_validate_preflight --workspace /home/me/projects

  # Open WebUI / NanoClaw (Streamable HTTP; token from env avoids argv exposure):
  export AGENTSEC_MCP_TOKEN="$(openssl rand -hex 32)"
  agentsec mcp serve --http 127.0.0.1:8765 --workspace /srv/workspace
  agentsec mcp serve --http 127.0.0.1:8765 --token-file /run/secrets/agentsec-token --workspace /srv/workspace
  agentsec mcp serve --http 0.0.0.0:8765 --tls-cert cert.pem --tls-key key.pem --tokens-file tokens.json --workspace /srv/workspace
`

// parseRateLimit parses a positive requests-per-second value.
func parseRateLimit(raw string) (float64, error) {
	f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("invalid rate limit %q (must be a positive number)", raw)
	}
	return f, nil
}

// openAuditLog opens (or creates) the audit log for append with owner-only
// permissions.
func openAuditLog(path string) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("audit log path is empty")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}

// resolveToken picks the HTTP bearer token: explicit --token, --token-file,
// or the named environment variable. The two flags are mutually exclusive.
func resolveToken(flagValue string, flagSet bool, fileValue string, fileSet bool, envName string) (string, error) {
	if flagSet && fileSet {
		return "", fmt.Errorf("--token and --token-file cannot be combined")
	}
	if fileSet {
		if strings.TrimSpace(fileValue) == "" {
			return "", fmt.Errorf("--token-file requires a path")
		}
		data, err := os.ReadFile(fileValue)
		if err != nil {
			return "", fmt.Errorf("read token file: %v", err)
		}
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", fmt.Errorf("token file %q is empty", fileValue)
		}
		return token, nil
	}
	if flagSet {
		return strings.TrimSpace(flagValue), nil
	}
	return strings.TrimSpace(os.Getenv(envName)), nil
}

// resolveMCPToken picks the MCP bearer token: explicit --token, --token-file,
// or AGENTSEC_MCP_TOKEN. The two flags are mutually exclusive.
func resolveMCPToken(flagValue string, flagSet bool, fileValue string, fileSet bool) (string, error) {
	return resolveToken(flagValue, flagSet, fileValue, fileSet, "AGENTSEC_MCP_TOKEN")
}

func cmdMCP(env cliEnv, opts toolset.ResolveOptions, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(env.stderr, mcpHelp)
		return 1
	}
	sub := strings.ToLower(args[0])
	if sub == "help" || sub == "-h" || sub == "--help" {
		fmt.Fprint(env.stdout, mcpHelp)
		return 0
	}
	if sub != "serve" {
		fmt.Fprintf(env.stderr, "agentsec: unknown mcp command %q\n\n%s", args[0], mcpHelp)
		return 1
	}

	rest := args[1:]
	useStdio := false
	httpAddr := ""
	httpSet := false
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
		fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", cfgErr)
		return 1
	}
	if cfgPath != "" {
		cfg, err := loadServerConfig(cfgPath)
		if err != nil {
			fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", err)
			return 1
		}
		if cfg.Workspace != "" {
			workspace = cfg.Workspace
		}
		if cfg.HTTP != "" {
			httpAddr, httpSet = strings.TrimSpace(cfg.HTTP), true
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
			fmt.Fprint(env.stdout, mcpHelp)
			return 0
		case "--stdio":
			if strings.Contains(a, "=") {
				fmt.Fprintf(env.stderr, "agentsec: mcp serve: --stdio takes no value\n")
				return 1
			}
			useStdio = true
		case "--read-only":
			if strings.Contains(a, "=") {
				fmt.Fprintf(env.stderr, "agentsec: mcp serve: --read-only takes no value\n")
				return 1
			}
			readOnly = true
		case "--tools":
			val, ok := mcpFlagValue(rest, &i, "--tools")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --tools requires a comma-separated list of tool names")
				return 1
			}
			allowTools = nil
			for _, part := range strings.Split(val, ",") {
				if name := strings.TrimSpace(part); name != "" {
					allowTools = append(allowTools, name)
				}
			}
			if len(allowTools) == 0 {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --tools requires at least one tool name")
				return 1
			}
		case "--token-file":
			val, ok := mcpFlagValue(rest, &i, "--token-file")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --token-file requires a path")
				return 1
			}
			tokenFileFlag, tokenFileSet = val, true
		case "--tokens-file":
			val, ok := mcpFlagValue(rest, &i, "--tokens-file")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --tokens-file requires a path")
				return 1
			}
			tokensFile, tokensFileSet = val, true
		case "--tls-cert":
			val, ok := mcpFlagValue(rest, &i, "--tls-cert")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --tls-cert requires a PEM certificate file")
				return 1
			}
			tlsCertPath = val
		case "--tls-key":
			val, ok := mcpFlagValue(rest, &i, "--tls-key")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --tls-key requires a PEM private key file")
				return 1
			}
			tlsKeyPath = val
		case "--http":
			val, ok := mcpFlagValue(rest, &i, "--http")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --http requires an address such as 127.0.0.1:8765")
				return 1
			}
			httpAddr, httpSet = strings.TrimSpace(val), true
		case "--workspace":
			val, ok := mcpFlagValue(rest, &i, "--workspace")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --workspace requires a directory")
				return 1
			}
			workspace = val
		case "--token":
			val, ok := mcpFlagValue(rest, &i, "--token")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --token requires a value")
				return 1
			}
			tokenFlag, tokenSet = val, true
		case "--timeout":
			val, ok := mcpFlagValue(rest, &i, "--timeout")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --timeout requires a duration such as 2m or 90s")
				return 1
			}
			d, err := time.ParseDuration(strings.TrimSpace(val))
			if err != nil || d <= 0 {
				fmt.Fprintf(env.stderr, "agentsec: mcp serve: invalid --timeout %q (use a Go duration such as 2m or 90s)\n", val)
				return 1
			}
			timeout = d
		case "--bin-dir":
			val, ok := mcpFlagValue(rest, &i, "--bin-dir")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --bin-dir requires a directory")
				return 1
			}
			opts.BinDir = val
		case "--audit-log":
			val, ok := mcpFlagValue(rest, &i, "--audit-log")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --audit-log requires a file path")
				return 1
			}
			auditLogPath = val
		case "--rate-limit":
			val, ok := mcpFlagValue(rest, &i, "--rate-limit")
			if !ok {
				fmt.Fprintln(env.stderr, "agentsec: mcp serve: --rate-limit requires a positive number")
				return 1
			}
			f, err := parseRateLimit(val)
			if err != nil {
				fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", err)
				return 1
			}
			rateLimit = f
		default:
			fmt.Fprintf(env.stderr, "agentsec: mcp serve: unknown argument %q\n", a)
			return 1
		}
	}
	if useStdio && httpSet {
		fmt.Fprintln(env.stderr, "agentsec: mcp serve: --stdio and --http cannot be combined (stdio is the default)")
		return 1
	}
	if opts.BinDir == "" {
		opts.BinDir = os.Getenv("AGENTSEC_BIN_DIR")
	}
	auth, err := resolveAuth(tokenFlag, tokenSet, tokenFileFlag, tokenFileSet, tokensFile, tokensFileSet, "AGENTSEC_MCP_TOKEN")
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", err)
		return 1
	}
	if err := loadTLS(tlsCertPath, tlsKeyPath); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", err)
		return 1
	}

	if httpSet {
		if _, _, err := net.SplitHostPort(httpAddr); err != nil {
			fmt.Fprintf(env.stderr, "agentsec: mcp serve: invalid --http address %q: %v\n", httpAddr, err)
			return 1
		}
		if !auth.Required() && !mcpserver.IsLoopbackListen(httpAddr) {
			fmt.Fprintf(env.stderr, "agentsec: mcp serve: refusing to listen on non-loopback address %q without --token, --token-file, --tokens-file (or AGENTSEC_MCP_TOKEN)\n", httpAddr)
			return 1
		}
	}

	var auditLog io.Writer
	if auditLogPath != "" {
		f, err := openAuditLog(auditLogPath)
		if err != nil {
			fmt.Fprintf(env.stderr, "agentsec: mcp serve: open audit log: %v\n", err)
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
		fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", err)
		return 1
	}
	mode := "read-write"
	if readOnly {
		mode = "read-only"
	}

	if !httpSet {
		fmt.Fprintf(env.stderr, "agentsec mcp: stdio server ready (workspace %s, %s, %d/%d tools, timeout %s)\n", srv.Workspace(), mode, len(srv.Tools()), len(mcpserver.ToolNames()), timeout)
		// No signal context here: the stdio loop ends when the client closes
		// stdin, and the default SIGINT/SIGTERM behaviour terminates promptly.
		if err := srv.ServeStdio(context.Background(), env.stdin, env.stdout); err != nil {
			fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", err)
			return 1
		}
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ready := make(chan net.Addr, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ServeHTTPWithOptions(ctx, mcpserver.HTTPOptions{
			Addr:        httpAddr,
			Auth:        auth,
			TLSCertFile: tlsCertPath,
			TLSKeyFile:  tlsKeyPath,
		}, func(a net.Addr) { ready <- a })
	}()
	var serveErr error
	select {
	case bound := <-ready:
		authDesc := auth.Describe()
		endpoint := mcpserver.ListenDescription(bound)
		if tlsCertPath != "" {
			endpoint = mcpserver.ListenDescriptionTLS(bound)
		}
		fmt.Fprintf(env.stderr, "agentsec mcp: Streamable HTTP at %s (workspace %s, %s, %s, %d/%d tools, timeout %s)\n", endpoint, srv.Workspace(), mode, authDesc, len(srv.Tools()), len(mcpserver.ToolNames()), timeout)
		serveErr = <-errCh
	case serveErr = <-errCh:
	}
	if serveErr != nil {
		fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", serveErr)
		return 1
	}
	return 0
}

// mcpFlagValue accepts "--flag value" and "--flag=value".
func mcpFlagValue(args []string, i *int, name string) (string, bool) {
	a := args[*i]
	if strings.HasPrefix(a, name+"=") {
		return strings.TrimPrefix(a, name+"="), true
	}
	if *i+1 >= len(args) {
		return "", false
	}
	*i = *i + 1
	return args[*i], true
}
