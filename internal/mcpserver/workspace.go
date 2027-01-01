package mcpserver

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// WorkspaceEntry describes one entry of a workspace directory listing.
type WorkspaceEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"` // workspace-relative path using forward slashes
	Dir     bool   `json:"dir"`
	Size    int64  `json:"size,omitempty"`
	Symlink bool   `json:"symlink,omitempty"`
}

const maxWorkspaceEntries = 1000

// ListWorkspace lists a directory inside the workspace ("" or "." for the
// root). Symlinks are reported but never followed; hidden files such as
// .mcp.json are included because they are valid scan targets.
func (s *Server) ListWorkspace(input string) (clean string, entries []WorkspaceEntry, truncated bool, err error) {
	if strings.TrimSpace(input) == "" {
		input = "."
	}
	abs, clean, err := s.resolveExisting(input, true)
	if err != nil {
		return "", nil, false, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", nil, false, fmt.Errorf("path %q is not accessible", input)
	}
	if !info.IsDir() {
		return "", nil, false, fmt.Errorf("path %q is not a directory", input)
	}
	dirEntries, err := os.ReadDir(abs)
	if err != nil {
		return "", nil, false, fmt.Errorf("cannot read directory %q", input)
	}
	out := make([]WorkspaceEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		rel := name
		if clean != "." {
			rel = path.Join(clean, name)
		}
		entry := WorkspaceEntry{Name: name, Path: rel}
		info, ierr := de.Info()
		if ierr == nil {
			entry.Symlink = info.Mode()&os.ModeSymlink != 0
			if info.IsDir() {
				entry.Dir = true
			} else {
				entry.Size = info.Size()
			}
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	if len(out) > maxWorkspaceEntries {
		out = out[:maxWorkspaceEntries]
		truncated = true
	}
	return clean, out, truncated, nil
}

// PrepareUpload validates a new file path for upload into the workspace. The
// parent directory must already exist inside the workspace and be free of
// escaping symlinks; the target itself must not be a symlink or directory.
// Existing regular files are rejected unless overwrite is true.
func (s *Server) PrepareUpload(input string, overwrite bool) (abs, clean string, err error) {
	clean, err = cleanRel(input, false)
	if err != nil {
		return "", "", err
	}
	full := filepath.Join(s.root, filepath.FromSlash(clean))
	realParent, err := filepath.EvalSymlinks(filepath.Dir(full))
	if err != nil {
		return "", "", fmt.Errorf("parent directory of %q must exist inside the workspace", input)
	}
	if !s.within(realParent) {
		return "", "", fmt.Errorf("path %q resolves outside the workspace", input)
	}
	out := filepath.Join(realParent, filepath.Base(full))
	if info, lerr := os.Lstat(out); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("refusing to overwrite symlink %q", input)
		}
		if info.IsDir() {
			return "", "", fmt.Errorf("%q is a directory", input)
		}
		if !overwrite {
			return "", "", fmt.Errorf("file %q already exists", input)
		}
	}
	return out, clean, nil
}

// isProtectedFile reports whether a resolved workspace file must never be
// returned by previews or MCP resources. It covers the files configured for
// this server (compared by identity, so links and renamed paths match) and
// common credential file names. All roles are refused: no caller needs the
// server to hand back credentials.
func (s *Server) isProtectedFile(abs string, info os.FileInfo) bool {
	for _, configured := range s.opts.ProtectedFiles {
		if strings.TrimSpace(configured) == "" {
			continue
		}
		if other, err := os.Stat(configured); err == nil && os.SameFile(info, other) {
			return true
		}
	}
	name := strings.ToLower(filepath.Base(abs))
	if strings.EqualFold(filepath.Base(filepath.Dir(abs)), ".agentsec") && (name == "tokens.json" || name == "audit.jsonl") {
		return true
	}
	switch name {
	case ".env.example", ".env.sample", ".env.template":
		return false
	case ".env", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
		return true
	}
	if strings.HasPrefix(name, ".env.") {
		return true
	}
	switch filepath.Ext(name) {
	case ".pem", ".key", ".p12", ".pfx":
		return true
	}
	return false
}

// MaxPreviewBytes caps how much of a file the preview and MCP resource
// readers return.
const MaxPreviewBytes = 64 << 10

// FilePreview is a bounded, text-only preview of a workspace file.
type FilePreview struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated"`
	Binary    bool   `json:"binary"`
	Text      string `json:"text,omitempty"`
}

// PreviewFile reads at most MaxPreviewBytes of an existing workspace file.
// Directories are rejected, symlinks must resolve inside the workspace and
// binary content (invalid UTF-8 or NUL bytes) is reported without text.
func (s *Server) PreviewFile(input string) (FilePreview, error) {
	clean, err := cleanRel(input, false)
	if err != nil {
		return FilePreview{}, err
	}
	abs, _, err := s.resolveExisting(input, false)
	if err != nil {
		return FilePreview{}, err
	}
	rel, err := filepath.Rel(s.root, abs)
	if err != nil {
		return FilePreview{}, fmt.Errorf("path %q is not accessible", input)
	}
	// Open through os.Root and check the opened file itself: a path swapped for
	// a link after resolveExisting cannot leave the workspace or dodge the
	// protected-file check.
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return FilePreview{}, fmt.Errorf("path %q is not accessible", input)
	}
	defer root.Close()
	info, err := root.Stat(rel)
	if err != nil {
		return FilePreview{}, fmt.Errorf("path %q is not accessible", input)
	}
	if info.IsDir() {
		return FilePreview{}, fmt.Errorf("path %q is a directory", input)
	}
	if !info.Mode().IsRegular() {
		return FilePreview{}, fmt.Errorf("path %q is not a regular file", input)
	}
	f, err := root.Open(rel)
	if err != nil {
		return FilePreview{}, fmt.Errorf("cannot read %q", input)
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return FilePreview{}, fmt.Errorf("cannot read %q", input)
	}
	if s.isProtectedFile(abs, info) {
		return FilePreview{}, fmt.Errorf("path %q is a protected credential file", input)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxPreviewBytes+1))
	if err != nil {
		return FilePreview{}, fmt.Errorf("cannot read %q", input)
	}
	p := FilePreview{Path: clean, Size: info.Size()}
	if len(data) > MaxPreviewBytes {
		data = data[:MaxPreviewBytes]
		p.Truncated = true
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		p.Binary = true
		return p, nil
	}
	p.Text = string(data)
	return p, nil
}

// ListWorkspaceFiles recursively lists regular files inside the workspace for
// MCP resources/list. Hidden files are included, symlinks and VCS/dependency
// directories are skipped, depth is capped at 6 levels and the result is
// capped at limit entries (default and maximum 200).
func (s *Server) ListWorkspaceFiles(limit int) []WorkspaceEntry {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	skip := map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "dist": true, "target": true}
	out := make([]WorkspaceEntry, 0, 16)
	_ = filepath.WalkDir(s.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if len(out) >= limit {
			return fs.SkipAll
		}
		if p == s.root {
			return nil
		}
		rel, rerr := filepath.Rel(s.root, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			if strings.Count(rel, "/") >= 6 {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() || s.isProtectedFile(p, info) {
			return nil
		}
		out = append(out, WorkspaceEntry{Name: d.Name(), Path: rel, Size: info.Size()})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// WorkspaceResourceURI returns the MCP resource URI for a workspace file.
func WorkspaceResourceURI(rel string) string {
	return "agentsec://workspace/" + strings.TrimPrefix(strings.ReplaceAll(rel, "\\", "/"), "./")
}

// ParseWorkspaceResourceURI extracts a workspace-relative path from an
// agentsec://workspace/<rel> URI.
func ParseWorkspaceResourceURI(uri string) (string, error) {
	const prefix = "agentsec://workspace/"
	if !strings.HasPrefix(uri, prefix) {
		return "", fmt.Errorf("unsupported resource URI %q (want agentsec://workspace/<path>)", uri)
	}
	rel := strings.TrimPrefix(uri, prefix)
	if strings.TrimSpace(rel) == "" {
		return "", fmt.Errorf("resource URI is missing a path")
	}
	if strings.ContainsAny(rel, "?#") {
		return "", fmt.Errorf("resource URI must not contain a query or fragment")
	}
	if _, err := cleanRel(rel, false); err != nil {
		return "", err
	}
	return rel, nil
}
