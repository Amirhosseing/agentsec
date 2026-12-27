// Package toolset describes the eight tools managed by agentsec and resolves
// their binaries from the bundled directory, AGENTSEC_BIN_DIR or PATH.
package toolset

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Tool describes one managed binary.
type Tool struct {
	Name        string   `json:"name"`         // subcommand name
	Binary      string   `json:"binary"`       // executable base name (without .exe)
	DisplayName string   `json:"display_name"` // human-friendly product name
	Description string   `json:"description"`
	Aliases     []string `json:"aliases,omitempty"`
	DoctorArgs  []string `json:"doctor_args"` // args to run its offline self-test
	Homepage    string   `json:"homepage"`
}

// Tools is the ordered registry of managed tools.
var Tools = []Tool{
	{
		Name: "catalog", Binary: "agent-catalog", DisplayName: "Agent Catalog",
		Description: "Persistent merged registry of agents, MCP servers and skills",
		Aliases:     []string{"agent-catalog"}, DoctorArgs: []string{"doctor"},
		Homepage: "https://github.com/Amirhosseing/agent-catalog",
	},
	{
		Name: "mcpmap", Binary: "mcpmap", DisplayName: "MCPMap",
		Description: "Authorized, passive-first external discovery for MCP, A2A and OAuth endpoints",
		DoctorArgs:  []string{"doctor"},
		Homepage:    "https://github.com/Amirhosseing/mcpmap",
	},
	{
		Name: "aig", Binary: "aig", DisplayName: "Agent Identity Graph",
		Description: "Offline identity and privilege graph for agents, MCP servers, CI and cloud roles",
		Aliases:     []string{"agent-identity-graph"}, DoctorArgs: []string{"doctor"},
		Homepage: "https://github.com/Amirhosseing/agent-identity-graph",
	},
	{
		Name: "agentir", Binary: "agentir", DisplayName: "AgentIR",
		Description: "Offline DFIR, evidence vault and timeline reconstruction for coding agents",
		DoctorArgs:  []string{"doctor"},
		Homepage:    "https://github.com/Amirhosseing/agentir",
	},
	{
		Name: "trustgate", Binary: "trustgate", DisplayName: "TrustGate",
		Description: "Offline CI-to-cloud OIDC identity trust auditor for GitHub Actions and AWS IAM",
		DoctorArgs:  []string{"doctor"},
		Homepage:    "https://github.com/Amirhosseing/trustgate",
	},
	{
		Name: "preflight-detect", Binary: "preflight-detect", DisplayName: "Preflight Detect",
		Description: "Testable detections and fixture replay for agent and MCP telemetry",
		Aliases:     []string{"detect"}, DoctorArgs: []string{"doctor"},
		Homepage: "https://github.com/Amirhosseing/preflight-detect",
	},
	{
		Name: "agent-preflight", Binary: "agent-preflight", DisplayName: "Agent Preflight",
		Description: "Zero-execution configuration preflight for AI coding agents and MCP servers",
		DoctorArgs:  []string{"doctor"},
		Homepage:    "https://github.com/Amirhosseing/agent-preflight",
	},
	{
		Name: "preflight", Binary: "preflight", DisplayName: "Preflight",
		Description: "Runtime-aware configuration preflight for self-hosted security stacks",
		DoctorArgs:  []string{"doctor"},
		Homepage:    "https://github.com/Amirhosseing/preflight",
	},
}

// Lookup finds a tool by subcommand name or alias (case-insensitive).
func Lookup(name string) (Tool, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, t := range Tools {
		if strings.ToLower(t.Name) == n || strings.ToLower(t.Binary) == n {
			return t, true
		}
		for _, a := range t.Aliases {
			if strings.ToLower(a) == n {
				return t, true
			}
		}
	}
	return Tool{}, false
}

// ResolveOptions configures binary resolution.
type ResolveOptions struct {
	BinDir string // explicit directory (AGENTSEC_BIN_DIR or --bin-dir)
	// SelfDir is the directory containing the agentsec executable (defaults to
	// os.Executable's directory).
	SelfDir string
	// LookPath overrides exec.LookPath in tests.
	LookPath func(string) (string, error)
	// GOOS overrides runtime.GOOS in tests.
	GOOS string
}

// Resolved is the resolution result for one tool.
type Resolved struct {
	Tool         Tool
	Path         string `json:"path,omitempty"`
	Found        bool   `json:"found"`
	Source       string `json:"source,omitempty"` // bin-dir | bundled | path
	ErrorMessage string `json:"error,omitempty"`
}

func exeName(base, goos string) string {
	if goos == "windows" {
		return base + ".exe"
	}
	return base
}

// Resolve locates a tool binary without executing it.
func Resolve(t Tool, opts ResolveOptions) Resolved {
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	file := exeName(t.Binary, goos)
	checkFile := func(dir, source string) (Resolved, bool) {
		if strings.TrimSpace(dir) == "" {
			return Resolved{}, false
		}
		p := filepath.Join(dir, file)
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			return Resolved{Tool: t, Path: p, Found: true, Source: source}, true
		}
		return Resolved{}, false
	}
	if r, ok := checkFile(opts.BinDir, "bin-dir"); ok {
		return r
	}
	selfDir := opts.SelfDir
	if selfDir == "" {
		if exe, err := os.Executable(); err == nil {
			selfDir = filepath.Dir(exe)
		}
	}
	if r, ok := checkFile(selfDir, "bundled"); ok {
		return r
	}
	look := opts.LookPath
	if look == nil {
		look = exec.LookPath
	}
	if p, err := look(t.Binary); err == nil && p != "" {
		return Resolved{Tool: t, Path: p, Found: true, Source: "path"}
	}
	return Resolved{Tool: t, Found: false, ErrorMessage: fmt.Sprintf("%s not found (install it on PATH, place it next to agentsec, or set AGENTSEC_BIN_DIR)", file)}
}

// ResolveAll resolves every managed tool.
func ResolveAll(opts ResolveOptions) []Resolved {
	out := make([]Resolved, 0, len(Tools))
	for _, t := range Tools {
		out = append(out, Resolve(t, opts))
	}
	return out
}

// DataDir returns bundled share/<tool> data (rules, fixtures and demo
// snapshots). Homebrew installs files into its versioned Cellar and links only
// the executables into its prefix bin/, so also try the real executable path.
func DataDir(r Resolved) string {
	if !r.Found || r.Path == "" {
		return ""
	}
	paths := []string{r.Path}
	if real, err := filepath.EvalSymlinks(r.Path); err == nil && real != r.Path {
		paths = append(paths, real)
	}
	for _, path := range paths {
		p := filepath.Join(filepath.Dir(path), "share", r.Tool.Name)
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			return p
		}
	}
	return ""
}

// DoctorArgs returns the self-test arguments for a tool, pointing at bundled
// demo/rules/fixtures data when it is available (aig, agentir, preflight-detect
// default to repo-relative paths that do not exist beside a release binary).
func DoctorArgs(t Tool, dataDir string) []string {
	has := dataDir != ""
	if has {
		if info, err := os.Stat(dataDir); err != nil || !info.IsDir() {
			has = false
		}
	}
	if has {
		switch t.Name {
		case "aig":
			return []string{"doctor", "-snapshot", filepath.Join(dataDir, "examples", "demo", "snapshot.json")}
		case "agentir":
			return []string{"doctor", "-demo", filepath.Join(dataDir, "examples", "demo", "home")}
		case "preflight-detect":
			return []string{"doctor", "-rules", filepath.Join(dataDir, "rules"), "-fixtures", filepath.Join(dataDir, "fixtures")}
		}
	}
	return append([]string(nil), t.DoctorArgs...)
}
