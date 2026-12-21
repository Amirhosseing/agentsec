package mcpserver

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
)

// Role determines what an authenticated caller may do. Viewers may only call
// read-only tools and cannot upload files or cancel jobs; operators may use
// every tool enabled on the server (still subject to --read-only/--tools).
type Role string

const (
	// RoleViewer is restricted to the read-only tool set.
	RoleViewer Role = "viewer"
	// RoleOperator is allowed to call writing tools enabled on the server.
	RoleOperator Role = "operator"
)

// Principal identifies an authenticated caller for audit logging and role
// checks. Unauthenticated loopback deployments use the anonymous operator.
type Principal struct {
	Name string `json:"name"`
	Role Role   `json:"role"`
}

// AnonymousPrincipal is used when no token is configured (loopback-only mode).
func AnonymousPrincipal() Principal {
	return Principal{Name: "anonymous", Role: RoleOperator}
}

type tokenEntry struct {
	name string
	role Role
	hash [32]byte
}

// Authenticator verifies bearer tokens against a single shared token or a
// tokens file with named roles. A nil Authenticator means no auth is
// configured (loopback-only deployments).
type Authenticator struct {
	single  bool
	entries []tokenEntry
}

// NewSingleToken returns an authenticator that accepts exactly one bearer
// token as an operator named "default". An empty token returns nil (no auth).
func NewSingleToken(token string) *Authenticator {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil
	}
	return &Authenticator{single: true, entries: []tokenEntry{{name: "default", role: RoleOperator, hash: sha256.Sum256([]byte(token))}}}
}

// Required reports whether any credential is configured. It is safe to call
// on a nil Authenticator.
func (a *Authenticator) Required() bool {
	return a != nil && len(a.entries) > 0
}

// Describe returns a short, log-safe description of the auth policy (never
// containing token material).
func (a *Authenticator) Describe() string {
	if !a.Required() {
		return "no auth (loopback only)"
	}
	if a.single {
		return "bearer token required"
	}
	return fmt.Sprintf("%d role tokens required", len(a.entries))
}

// Authenticate validates an Authorization header value ("Bearer <token>") and
// returns the matching principal. It returns false when no credential matches.
func (a *Authenticator) Authenticate(header string) (Principal, bool) {
	if !a.Required() {
		return AnonymousPrincipal(), false
	}
	const prefix = "bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return Principal{}, false
	}
	provided := strings.TrimSpace(header[len(prefix):])
	if provided == "" {
		return Principal{}, false
	}
	sum := sha256.Sum256([]byte(provided))
	var matched *tokenEntry
	for i := range a.entries {
		if subtle.ConstantTimeCompare(sum[:], a.entries[i].hash[:]) == 1 {
			matched = &a.entries[i]
		}
	}
	if matched == nil {
		return Principal{}, false
	}
	return Principal{Name: matched.name, Role: matched.role}, true
}

type tokensFile struct {
	Tokens []tokensFileEntry `json:"tokens"`
}

type tokensFileEntry struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	Token  string `json:"token,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

var (
	tokenNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	sha256Pattern    = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

const maxTokensFileSize = 256 << 10

// LoadTokensFile reads a JSON tokens file:
//
//	{"tokens":[{"name":"alice","role":"operator","token":"<secret>"},
//	           {"name":"ci","role":"viewer","sha256":"<64 hex chars>"}]}
//
// Each entry needs a unique name, a role ("viewer" or "operator") and exactly
// one of a plaintext "token" or a "sha256" digest of the token. Plaintext
// tokens are hashed immediately and never stored or logged.
func LoadTokensFile(path string) (*Authenticator, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("tokens file path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read tokens file: %v", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("tokens file %q is a directory", path)
	}
	if info.Size() > maxTokensFileSize {
		return nil, fmt.Errorf("tokens file %q is too large (limit %d bytes)", path, maxTokensFileSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read tokens file: %v", err)
	}
	var tf tokensFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tf); err != nil {
		return nil, fmt.Errorf("parse tokens file %q: %v", path, err)
	}
	if len(tf.Tokens) == 0 {
		return nil, fmt.Errorf("tokens file %q contains no tokens", path)
	}
	if len(tf.Tokens) > 256 {
		return nil, fmt.Errorf("tokens file %q has too many tokens (limit 256)", path)
	}
	auth := &Authenticator{entries: make([]tokenEntry, 0, len(tf.Tokens))}
	seen := map[string]bool{}
	for i, e := range tf.Tokens {
		name := strings.TrimSpace(e.Name)
		if !tokenNamePattern.MatchString(name) {
			return nil, fmt.Errorf("tokens[%d]: name must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}", i)
		}
		if seen[name] {
			return nil, fmt.Errorf("tokens[%d]: duplicate name %q", i, name)
		}
		seen[name] = true
		var role Role
		switch strings.ToLower(strings.TrimSpace(e.Role)) {
		case string(RoleViewer):
			role = RoleViewer
		case string(RoleOperator):
			role = RoleOperator
		default:
			return nil, fmt.Errorf("tokens[%d] (%s): role must be \"viewer\" or \"operator\"", i, name)
		}
		hasToken := strings.TrimSpace(e.Token) != ""
		hasHash := strings.TrimSpace(e.SHA256) != ""
		if hasToken == hasHash {
			return nil, fmt.Errorf("tokens[%d] (%s): set exactly one of \"token\" or \"sha256\"", i, name)
		}
		var hash [32]byte
		if hasToken {
			if len(e.Token) > 4096 {
				return nil, fmt.Errorf("tokens[%d] (%s): token is too long", i, name)
			}
			hash = sha256.Sum256([]byte(e.Token))
		} else {
			raw := strings.TrimSpace(e.SHA256)
			if !sha256Pattern.MatchString(raw) {
				return nil, fmt.Errorf("tokens[%d] (%s): sha256 must be 64 hex characters", i, name)
			}
			b, derr := hex.DecodeString(raw)
			if derr != nil || len(b) != 32 {
				return nil, fmt.Errorf("tokens[%d] (%s): sha256 must be 64 hex characters", i, name)
			}
			copy(hash[:], b)
		}
		auth.entries = append(auth.entries, tokenEntry{name: name, role: role, hash: hash})
	}
	return auth, nil
}

// ---------------------------------------------------------------------------
// Request-scoped principal, remote address and notifier contexts
// ---------------------------------------------------------------------------

type principalContextKey struct{}

// WithPrincipal attaches an authenticated principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFrom returns the principal attached to ctx. When none is attached
// (for example stdio without HTTP auth) it returns the anonymous operator.
func PrincipalFrom(ctx context.Context) Principal {
	if p, ok := ctx.Value(principalContextKey{}).(Principal); ok && p.Role != "" {
		return p
	}
	return AnonymousPrincipal()
}

// PrincipalFromContext is an alias kept for callers in other packages.
func PrincipalFromContext(ctx context.Context) Principal { return PrincipalFrom(ctx) }

type remoteAddrContextKey struct{}

// WithRemoteAddr records the caller's IP address for audit entries.
func WithRemoteAddr(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, remoteAddrContextKey{}, ip)
}

func remoteAddrFrom(ctx context.Context) string {
	ip, _ := ctx.Value(remoteAddrContextKey{}).(string)
	return ip
}

// RemoteHost extracts the host part of a net.Addr or "host:port" string for
// audit entries.
func RemoteHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

type notifierContextKey struct{}

// WithNotifier attaches a progress-line notifier used by MCP transports to
// emit notifications/progress for a tools/call request.
func WithNotifier(ctx context.Context, fn func(line string)) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, notifierContextKey{}, fn)
}

func notifierFrom(ctx context.Context) func(line string) {
	fn, _ := ctx.Value(notifierContextKey{}).(func(string))
	return fn
}
