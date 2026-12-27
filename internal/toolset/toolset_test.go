package toolset

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLookup(t *testing.T) {
	for _, name := range []string{"mcpmap", "AIG", "agent-identity-graph", "catalog", "agent-catalog", "detect", "preflight-detect", "trustgate", "agentir", "preflight", "agent-preflight"} {
		if _, ok := Lookup(name); !ok {
			t.Errorf("Lookup(%q) failed", name)
		}
	}
	if _, ok := Lookup("nope"); ok {
		t.Error("unknown tool should not resolve")
	}
	if len(Tools) != 8 {
		t.Errorf("tools = %d, want 8", len(Tools))
	}
}

func TestResolveOrder(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	selfDir := filepath.Join(root, "bundle")
	pathDir := filepath.Join(root, "path")
	touch(t, filepath.Join(binDir, "mcpmap"))
	touch(t, filepath.Join(selfDir, "mcpmap"))
	touch(t, filepath.Join(pathDir, "mcpmap"))
	touch(t, filepath.Join(pathDir, "aig"))
	touch(t, filepath.Join(selfDir, "agentir"))

	mp, _ := Lookup("mcpmap")
	aig, _ := Lookup("aig")
	air, _ := Lookup("agentir")
	tr, _ := Lookup("trustgate")
	look := func(name string) (string, error) {
		p := filepath.Join(pathDir, name)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
		return "", os.ErrNotExist
	}
	opts := ResolveOptions{BinDir: binDir, SelfDir: selfDir, LookPath: look, GOOS: "linux"}
	if r := Resolve(mp, opts); !r.Found || r.Source != "bin-dir" || r.Path != filepath.Join(binDir, "mcpmap") {
		t.Errorf("mcpmap resolution = %+v", r)
	}
	if r := Resolve(aig, opts); !r.Found || r.Source != "path" {
		t.Errorf("aig resolution = %+v", r)
	}
	if r := Resolve(air, opts); !r.Found || r.Source != "bundled" {
		t.Errorf("agentir resolution = %+v", r)
	}
	if r := Resolve(tr, opts); r.Found || r.Path != "" || r.ErrorMessage == "" {
		t.Errorf("trustgate should be missing: %+v", r)
	}
	// No bin-dir falls back to bundled.
	opts.BinDir = ""
	if r := Resolve(mp, opts); !r.Found || r.Source != "bundled" {
		t.Errorf("mcpmap bundled fallback = %+v", r)
	}
	// Windows binary naming.
	touch(t, filepath.Join(binDir, "mcpmap.exe"))
	opts.BinDir = binDir
	opts.GOOS = "windows"
	if r := Resolve(mp, opts); !r.Found || filepath.Base(r.Path) != "mcpmap.exe" {
		t.Errorf("windows resolution = %+v", r)
	}
	all := ResolveAll(opts)
	if len(all) != 8 {
		t.Errorf("ResolveAll = %d", len(all))
	}
}

func TestDataDirAndDoctorArgs(t *testing.T) {
	bundle := t.TempDir()
	for _, tool := range []string{"aig", "agentir", "preflight-detect", "mcpmap"} {
		touch(t, filepath.Join(bundle, "bin", tool))
	}
	// No share dirs yet: default doctor args and empty DataDir.
	for _, name := range []string{"aig", "agentir", "preflight-detect", "mcpmap"} {
		tool, _ := Lookup(name)
		r := Resolved{Tool: tool, Path: filepath.Join(bundle, "bin", name), Found: true}
		if got := DataDir(r); got != "" {
			t.Errorf("DataDir(%s) without share = %q", name, got)
		}
		if args := DoctorArgs(tool, ""); len(args) != 1 || args[0] != "doctor" {
			t.Errorf("default DoctorArgs(%s) = %v", name, args)
		}
	}
	// Create share data for each tool.
	for _, tool := range []string{"aig", "agentir", "preflight-detect"} {
		if err := os.MkdirAll(filepath.Join(bundle, "bin", "share", tool), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		want []string
	}{
		{"aig", []string{"doctor", "-snapshot", filepath.Join(bundle, "bin", "share", "aig", "examples", "demo", "snapshot.json")}},
		{"agentir", []string{"doctor", "-demo", filepath.Join(bundle, "bin", "share", "agentir", "examples", "demo", "home")}},
		{"preflight-detect", []string{"doctor", "-rules", filepath.Join(bundle, "bin", "share", "preflight-detect", "rules"), "-fixtures", filepath.Join(bundle, "bin", "share", "preflight-detect", "fixtures")}},
	}
	for _, c := range cases {
		tool, _ := Lookup(c.name)
		r := Resolved{Tool: tool, Path: filepath.Join(bundle, "bin", c.name), Found: true}
		dataDir := DataDir(r)
		if dataDir != filepath.Join(bundle, "bin", "share", c.name) {
			t.Errorf("DataDir(%s) = %q", c.name, dataDir)
		}
		got := DoctorArgs(tool, dataDir)
		if len(got) != len(c.want) {
			t.Fatalf("DoctorArgs(%s) = %v, want %v", c.name, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("DoctorArgs(%s)[%d] = %q, want %q", c.name, i, got[i], c.want[i])
			}
		}
	}
	// Homebrew links prefix/bin/aig to Cellar/agentsec/<version>/bin/aig but
	// leaves the share/ directory in the Cellar. Follow the link to find it.
	if runtime.GOOS != "windows" {
		cellar := filepath.Join(bundle, "Cellar", "agentsec", "0.9.0", "bin")
		if err := os.MkdirAll(filepath.Join(cellar, "share", "aig"), 0o755); err != nil {
			t.Fatal(err)
		}
		touch(t, filepath.Join(cellar, "aig"))
		homebrewBin := filepath.Join(bundle, "homebrew", "bin")
		if err := os.MkdirAll(homebrewBin, 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(homebrewBin, "aig")
		if err := os.Symlink(filepath.Join(cellar, "aig"), link); err != nil {
			t.Fatal(err)
		}
		tool, _ := Lookup("aig")
		got := DataDir(Resolved{Tool: tool, Path: link, Found: true})
		want := filepath.Join(cellar, "share", "aig")
		if resolved, err := filepath.EvalSymlinks(want); err == nil {
			want = resolved
		}
		if got != want {
			t.Errorf("Homebrew Cellar DataDir = %q, want %q", got, want)
		}
	}
	// A tool without share data still gets default doctor args.
	mp, _ := Lookup("mcpmap")
	r := Resolved{Tool: mp, Path: filepath.Join(bundle, "bin", "mcpmap"), Found: true}
	if got := DataDir(r); got != "" {
		t.Errorf("mcpmap DataDir = %q", got)
	}
	if args := DoctorArgs(mp, filepath.Join(bundle, "missing")); len(args) != 1 || args[0] != "doctor" {
		t.Errorf("mcpmap fallback args = %v", args)
	}
}
