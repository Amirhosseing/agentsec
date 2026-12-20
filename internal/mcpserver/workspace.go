package mcpserver

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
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
