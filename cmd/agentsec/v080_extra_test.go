package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompletionCLI(t *testing.T) {
	var out, errBuf bytes.Buffer
	for shell, want := range map[string]string{
		"bash":       "complete -F _agentsec agentsec",
		"zsh":        "#compdef agentsec",
		"fish":       "complete -c agentsec",
		"powershell": "Register-ArgumentCompleter",
		"pwsh":       "Register-ArgumentCompleter",
	} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"completion", shell}, nil, &out, &errBuf); code != 0 {
			t.Errorf("completion %s: code=%d err=%q", shell, code, errBuf.String())
			continue
		}
		policyNeedle := "--policy"
		if shell == "fish" {
			policyNeedle = "-l policy"
		}
		for _, needle := range []string{want, "scan", policyNeedle, "agent-preflight"} {
			if !strings.Contains(out.String(), needle) {
				t.Errorf("completion %s missing %q", shell, needle)
			}
		}
	}
	out.Reset()
	if code := run([]string{"completion", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Usage: agentsec completion") {
		t.Errorf("completion help: code=%d out=%q", code, out.String())
	}
	for _, args := range [][]string{{"completion"}, {"completion", "tcsh"}, {"completion", "bash", "extra"}} {
		out.Reset()
		errBuf.Reset()
		if code := run(args, nil, &out, &errBuf); code != 1 || errBuf.Len() == 0 {
			t.Errorf("completion %v: code=%d err=%q", args, code, errBuf.String())
		}
	}
}

func TestTUICLI(t *testing.T) {
	t.Setenv("AGENTSEC_BIN_DIR", t.TempDir())
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".agentsec"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".agentsec", "policy.yml"), []byte(`version: agentsec.policy/v1
fail_on: high
paths:
  - pattern: "examples/**"
    fail_on: critical
rules:
  - id: active-rule
    owner: sec@example.com
    expires: 2099-01-01
    reason: test waiver
    tool: agent-preflight
  - id: old-rule
    owner: sec@example.com
    expires: 2020-01-01
    tool: aig
    severity: low
`), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"tui", "--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agentsec tui") {
		t.Fatalf("tui help: code=%d out=%q", code, out.String())
	}

	// Option 4 shows the policy with active/expired markers; option 1 lists tools; q exits.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"tui", "--workspace", ws}, strings.NewReader("4\n1\nq\n"), &out, &errBuf); code != 0 {
		t.Fatalf("tui: code=%d err=%q\n%s", code, errBuf.String(), out.String())
	}
	text := out.String()
	for _, want := range []string{
		"AgentSec " + versionForTest() + " TUI",
		"policy: .agentsec/policy.yml (fail_on high, 2 rule(s), 1 path rule(s), 1 expired)",
		"path thresholds (first match wins):",
		"examples/** -> fail_on critical",
		"active-rule [allow] tool=agent-preflight owner=sec@example.com expires=2099-01-01 (active)",
		"old-rule [override severity=low] tool=aig owner=sec@example.com expires=2020-01-01 (EXPIRED)",
		"reason: test waiver",
		"tools available",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("tui output missing %q:\n%s", want, text)
		}
	}

	// EOF exits cleanly; unknown choices are reported; a workspace without a policy says so.
	out.Reset()
	if code := run([]string{"tui", "--workspace", ws}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Choose: [1] tools") {
		t.Errorf("tui EOF: code=%d", code)
	}
	out.Reset()
	empty := t.TempDir()
	if code := run([]string{"tui", "--workspace", empty}, strings.NewReader("bogus\n4\nq\n"), &out, &errBuf); code != 0 {
		t.Errorf("tui unknown/empty: code=%d", code)
	}
	if !strings.Contains(out.String(), `unknown choice "bogus"`) || !strings.Contains(out.String(), "policy: none") || !strings.Contains(out.String(), "No policy found at .agentsec/policy.yml") {
		t.Errorf("tui empty workspace output:\n%s", out.String())
	}

	// Flag and workspace validation.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"tui", "--bogus"}, "unknown flag"},
		{[]string{"tui", "--workspace"}, "--workspace requires"},
		{[]string{"tui", "extra"}, "unexpected argument"},
		{[]string{"tui", "--workspace", filepath.Join(empty, "missing")}, "not a directory"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(tc.args, strings.NewReader("q\n"), &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("tui %v: code=%d err=%q (want %q)", tc.args, code, errBuf.String(), tc.want)
		}
	}
}

func versionForTest() string {
	var out bytes.Buffer
	run([]string{"version"}, nil, &out, &bytes.Buffer{})
	s := out.String()
	if i := strings.Index(s, "agentsec "); i >= 0 {
		s = s[i+len("agentsec "):]
		if j := strings.IndexByte(s, ' '); j > 0 {
			return s[:j]
		}
	}
	return strings.TrimSpace(s)
}
