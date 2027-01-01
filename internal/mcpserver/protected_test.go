package mcpserver

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedFilesAreNeverReturned(t *testing.T) {
	ws := t.TempDir()
	const secret = "operator-secret-value"
	protected := []string{".agentsec/tokens.json", ".agentsec/audit.jsonl", "ops/custom-tokens.json", ".env", "app/.env.production", "certs/server.pem", "keys/id_ed25519"}
	for _, rel := range protected {
		mustWrite(t, filepath.Join(ws, filepath.FromSlash(rel)), secret)
	}
	allowed := []string{"notes.txt", ".env.example", "keycloak/keycloak.env", ".agentsec/policy.yml"}
	for _, rel := range allowed {
		mustWrite(t, filepath.Join(ws, filepath.FromSlash(rel)), "safe")
	}
	s, _ := testServer(t, ws)
	s.opts.ProtectedFiles = []string{"", filepath.Join(ws, "ops", "custom-tokens.json")}

	// A symlink must not provide another name for a protected file.
	if os.Symlink(filepath.Join(ws, "ops", "custom-tokens.json"), filepath.Join(ws, "innocent.txt")) == nil {
		protected = append(protected, "innocent.txt")
	}
	// Neither may a hard link.
	if os.Link(filepath.Join(ws, "ops", "custom-tokens.json"), filepath.Join(ws, "copy.txt")) == nil {
		protected = append(protected, "copy.txt")
	}

	listed := map[string]bool{}
	for _, f := range s.ListWorkspaceFiles(200) {
		listed[f.Path] = true
	}
	for _, role := range []Role{RoleViewer, RoleOperator} {
		ctx := WithPrincipal(context.Background(), Principal{Name: "test", Role: role})
		for _, rel := range protected {
			resp, _ := s.Handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"`+WorkspaceResourceURI(rel)+`"}}`))
			if strings.Contains(string(resp), secret) || !strings.Contains(string(resp), "protected credential file") {
				t.Errorf("%s read %s: %s", role, rel, resp)
			}
		}
	}
	for _, rel := range protected {
		if _, err := s.PreviewFile(rel); err == nil {
			t.Errorf("preview returned protected file %s", rel)
		}
		if listed[rel] {
			t.Errorf("resources list includes protected file %s", rel)
		}
	}
	for _, rel := range allowed {
		if _, err := s.PreviewFile(rel); err != nil {
			t.Errorf("preview %s: %v", rel, err)
		}
		if !listed[rel] {
			t.Errorf("resources list is missing %s", rel)
		}
	}
}
