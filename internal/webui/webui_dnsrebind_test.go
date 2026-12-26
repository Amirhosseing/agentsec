package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
)

// Regression: in no-token (loopback-only) mode a DNS-rebinding page sends a
// Host it controls together with a matching Origin. The server must reject the
// request because the Host is not a loopback name, even though Origin == Host.
func TestLoopbackModeRejectsDNSRebindingHost(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	open := httptest.NewServer(Handler(srv, ""))
	defer open.Close()
	client := noProxyClient()

	doHost := func(host, origin string) (*http.Response, string) {
		req, err := http.NewRequest(http.MethodGet, open.URL+"/api/tools", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	// Attacker page on evil.example rebound to 127.0.0.1: Host and Origin both evil.example.
	if resp, body := doHost("evil.example:18089", "http://evil.example:18089"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("rebound Host+Origin = %d %s, want 403 forbidden host", resp.StatusCode, body)
	}
	// Same rebound Host without an Origin header must also be rejected.
	if resp, _ := doHost("evil.example:18089", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("rebound Host without Origin = %d, want 403", resp.StatusCode)
	}
	// A legitimate loopback Host must keep working.
	if resp, body := doHost("127.0.0.1:18089", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("loopback Host = %d %s, want 200", resp.StatusCode, body)
	}
	if resp, body := doHost("localhost:18089", "http://localhost:18089"); resp.StatusCode != http.StatusOK {
		t.Errorf("localhost Host+Origin = %d %s, want 200", resp.StatusCode, body)
	}
}

// A non-loopback Origin with a loopback Host is still rejected.
func TestLoopbackModeRejectsCrossOrigin(t *testing.T) {
	srv := newTestServer(t, mcpserver.Options{})
	open := httptest.NewServer(Handler(srv, ""))
	defer open.Close()
	req, err := http.NewRequest(http.MethodGet, open.URL+"/api/tools", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://evil.example")
	resp, err := noProxyClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "forbidden origin") {
		t.Errorf("cross-origin = %d %s, want 403 forbidden origin", resp.StatusCode, b)
	}
}
