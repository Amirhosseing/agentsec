package webui

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
)

func TestFileAccessIsAudited(t *testing.T) {
	var audit bytes.Buffer
	srv := newTestServer(t, mcpserver.Options{AuditLog: &audit})
	auth, err := mcpserver.LoadTokensFile(writeRoleTokens(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(HandlerAuth(srv, auth))
	defer ts.Close()
	client := noProxyClient()
	const secret = "file-body-must-not-be-logged"

	if resp, body := do(t, client, http.MethodPost, ts.URL+"/api/upload?path=notes.txt", secret, "application/octet-stream", "operator-test-token", ""); resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload = %d %s", resp.StatusCode, body)
	}
	do(t, client, http.MethodGet, ts.URL+"/api/preview?path=notes.txt", "", "", "viewer-test-token", "")
	do(t, client, http.MethodGet, ts.URL+"/api/preview?path=.env", "", "", "viewer-test-token", "")

	lines := strings.Split(strings.TrimSpace(audit.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("audit has %d lines:\n%s", len(lines), audit.String())
	}
	for i, want := range [][]string{
		{`"web_file_upload"`, `notes.txt`, `"actor":"alice"`, `"is_error":false`},
		{`"web_file_preview"`, `notes.txt`, `"actor":"ci"`, `"is_error":false`},
		{`"web_file_preview"`, `.env`, `"actor":"ci"`, `"is_error":true`},
	} {
		for _, part := range want {
			if !strings.Contains(lines[i], part) {
				t.Errorf("line %d lacks %s: %s", i, part, lines[i])
			}
		}
	}
	if strings.Contains(audit.String(), secret) || strings.Contains(audit.String(), "test-token") {
		t.Error("audit log contains file contents or a token")
	}
}
