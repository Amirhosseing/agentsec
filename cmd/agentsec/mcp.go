package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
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
  --stdio            use the stdio transport (default when --http is not set)
  --http ADDR        listen for Streamable HTTP MCP requests at http://ADDR/mcp
  --workspace DIR    directory tools may access; every tool path is relative to it (default ".")
  --token TOKEN      require "Authorization: Bearer TOKEN" on HTTP requests (or AGENTSEC_MCP_TOKEN).
                     Required when --http listens on a non-loopback address.
  --timeout DUR      per tool-call timeout as a Go duration (default 2m)
  --bin-dir DIR      directory containing the AgentSec tools (same as AGENTSEC_BIN_DIR)

MCP tools:
  agentsec_tools               list the eight tools with resolved path, source and version (read-only)
  agentsec_doctor              run each tool's offline doctor self-test (read-only)
  agentsec_validate_preflight  agent-preflight check on a workspace path (+ optional catalog stats)
  agentsec_run_catalog         import artifacts into an agent-catalog JSON file in the workspace
  agentsec_run_incident        verify an AgentIR case and write report.json / timeline.jsonl / findings.ocsf.json

Safety model:
  * Offline only; no downloads, no telemetry, no shell (tools are executed with argument arrays).
  * Tool arguments are paths relative to --workspace. Absolute paths, ".." traversal and symlinks
    that resolve outside the workspace are rejected.
  * HTTP defaults to loopback; non-loopback listens require a bearer token. Browser requests
    with a non-loopback Origin header are rejected.
  * The server exposes a fixed allowlist of five tools; it does not forward arbitrary commands.

Examples:
  # Hermes Agent (~/.hermes/config.yaml) or OpenClaw (mcp.servers):
  #   command: /opt/agentsec/agentsec
  #   args: ["mcp", "serve", "--workspace", "/home/me/projects"]
  agentsec mcp serve --workspace /home/me/projects

  # Open WebUI / NanoClaw (Streamable HTTP):
  agentsec mcp serve --http 127.0.0.1:8765 --token "$AGENTSEC_MCP_TOKEN" --workspace /srv/workspace
`

// envToken is kept separate so tests can reason about token selection.
func mcpToken(flagValue string, flagSet bool) string {
	if flagSet {
		return strings.TrimSpace(flagValue)
	}
	return strings.TrimSpace(os.Getenv("AGENTSEC_MCP_TOKEN"))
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
	timeout := 2 * time.Minute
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
	token := mcpToken(tokenFlag, tokenSet)

	if httpSet {
		if _, _, err := net.SplitHostPort(httpAddr); err != nil {
			fmt.Fprintf(env.stderr, "agentsec: mcp serve: invalid --http address %q: %v\n", httpAddr, err)
			return 1
		}
		if token == "" && !mcpserver.IsLoopbackListen(httpAddr) {
			fmt.Fprintf(env.stderr, "agentsec: mcp serve: refusing to listen on non-loopback address %q without --token (or AGENTSEC_MCP_TOKEN)\n", httpAddr)
			return 1
		}
	}

	srv, err := mcpserver.New(mcpserver.Options{
		Workspace: workspace,
		BinDir:    opts.BinDir,
		SelfDir:   opts.SelfDir,
		LookPath:  opts.LookPath,
		GOOS:      opts.GOOS,
		Timeout:   timeout,
	})
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: mcp serve: %v\n", err)
		return 1
	}

	if !httpSet {
		fmt.Fprintf(env.stderr, "agentsec mcp: stdio server ready (workspace %s, timeout %s)\n", srv.Workspace(), timeout)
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
		errCh <- srv.ServeHTTP(ctx, httpAddr, token, func(a net.Addr) { ready <- a })
	}()
	var serveErr error
	select {
	case bound := <-ready:
		auth := "no auth (loopback only)"
		if token != "" {
			auth = "bearer token required"
		}
		fmt.Fprintf(env.stderr, "agentsec mcp: Streamable HTTP at %s (workspace %s, %s, timeout %s)\n", mcpserver.ListenDescription(bound), srv.Workspace(), auth, timeout)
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
