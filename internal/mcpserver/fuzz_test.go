package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/toolset"
)

func FuzzCleanRel(f *testing.F) {
	for _, seed := range []string{"", ".", "a", "a/b", "../x", "a/../../b", "/etc/passwd", "C:\\x", "a\\b", "a\x00b", " ./a/./b ", "..", "a//b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		for _, allowRoot := range []bool{false, true} {
			clean, err := cleanRel(input, allowRoot)
			if err != nil {
				continue
			}
			if clean == "" {
				t.Fatalf("cleanRel(%q, %v) returned empty clean path", input, allowRoot)
			}
			if strings.Contains(clean, "\\") || strings.HasPrefix(clean, "/") || strings.Contains(clean, ":") {
				t.Fatalf("cleanRel(%q, %v) = %q with unsafe characters", input, allowRoot, clean)
			}
			if clean == ".." || strings.HasPrefix(clean, "../") {
				t.Fatalf("cleanRel(%q, %v) = %q escapes workspace", input, allowRoot, clean)
			}
			if clean == "." && !allowRoot {
				t.Fatalf("cleanRel(%q, false) returned root", input)
			}
			// A cleaned relative path must be accepted again unchanged.
			again, err := cleanRel(clean, allowRoot)
			if err != nil || again != clean {
				t.Fatalf("cleanRel not idempotent for %q: %q, %v", clean, again, err)
			}
		}
	})
}

func FuzzJSONRPCHandle(f *testing.F) {
	seeds := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"agentsec_tools","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope","arguments":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"agentsec://workspace/x"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"scan-workspace"}}`,
		`not json`,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		`null`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	ws := f.TempDir()
	srv, err := New(Options{Workspace: ws, Timeout: 5})
	if err != nil {
		f.Fatal(err)
	}
	srv.resolveFn = func(name string) (toolset.Resolved, bool) {
		tool, ok := toolset.Lookup(name)
		if !ok {
			return toolset.Resolved{}, false
		}
		return toolset.Resolved{Tool: tool, Found: false}, true
	}
	srv.execFn = func(ctx context.Context, r toolset.Resolved, args []string, dir string) (string, string, int) {
		return "", "not installed", 1
	}
	srv.streamExecFn = nil
	srv.versionFn = func(ctx context.Context, r toolset.Resolved) string { return "" }
	f.Fuzz(func(t *testing.T, data []byte) {
		resp, ok := srv.Handle(context.Background(), data)
		if !ok {
			return
		}
		if len(resp) == 0 || !json.Valid(resp) {
			t.Fatalf("Handle(%q) returned invalid JSON: %q", data, resp)
		}
	})
}

func FuzzParseWorkspaceResourceURI(f *testing.F) {
	for _, seed := range []string{"", "agentsec://workspace/", "agentsec://workspace/a.txt", "agentsec://workspace/../x", "agentsec://workspace/a?b", "file:///etc/passwd", "agentsec://workspace/C:/x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		rel, err := ParseWorkspaceResourceURI(uri)
		if err != nil {
			return
		}
		if strings.ContainsAny(rel, "?#") || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "../") || rel == ".." {
			t.Fatalf("ParseWorkspaceResourceURI(%q) = unsafe %q", uri, rel)
		}
		if WorkspaceResourceURI(rel) == "" {
			t.Fatalf("WorkspaceResourceURI(%q) empty", rel)
		}
	})
}
