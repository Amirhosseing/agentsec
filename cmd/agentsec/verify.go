package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const verifyHelp = `agentsec verify — check bundle files against the bundle's CycloneDX SBOM

Usage:
  agentsec verify [bundle-dir] [--sbom FILE] [--json]

Verifies every file listed in sbom.cdx.json (the agentsec launcher plus the
eight tool binaries) against its recorded SHA-256 hash and size. The check is
fully offline and never executes the binaries. Exit code 0 means every file
matches; 1 means a mismatch, missing file or invalid SBOM.

Flags:
  --sbom FILE   SBOM file to verify against (default <bundle-dir>/sbom.cdx.json)
  --json        print a machine-readable agentsec.verify/v1 report`

type sbomComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Hashes  []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
}

type verifyRow struct {
	Name           string `json:"name"`
	Binary         string `json:"binary,omitempty"`
	Version        string `json:"version,omitempty"`
	Status         string `json:"status"` // ok | mismatch | missing | invalid
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ActualSHA256   string `json:"actual_sha256,omitempty"`
	ExpectedSize   int64  `json:"expected_size,omitempty"`
	ActualSize     int64  `json:"actual_size,omitempty"`
	Error          string `json:"error,omitempty"`
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func propValue(c sbomComponent, name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return strings.TrimSpace(p.Value)
		}
	}
	return ""
}

func verifyComponent(bundleDir string, c sbomComponent) verifyRow {
	row := verifyRow{Name: c.Name, Version: c.Version}
	binary := propValue(c, "agentsec:bundle-binary")
	if binary == "" {
		row.Status = "invalid"
		row.Error = "component has no agentsec:bundle-binary property"
		return row
	}
	// The SBOM is untrusted input: only a plain base name inside the bundle is allowed.
	if filepath.Base(binary) != binary || binary == "." || binary == ".." || strings.ContainsAny(binary, `/\`) {
		row.Status = "invalid"
		row.Error = fmt.Sprintf("unsafe bundle-binary value %q", binary)
		return row
	}
	row.Binary = binary
	for _, h := range c.Hashes {
		if strings.EqualFold(h.Alg, "SHA-256") {
			row.ExpectedSHA256 = strings.ToLower(strings.TrimSpace(h.Content))
		}
	}
	if row.ExpectedSHA256 == "" || len(row.ExpectedSHA256) != 64 {
		row.Status = "invalid"
		row.Error = "component has no valid SHA-256 hash"
		return row
	}
	if sizeStr := propValue(c, "agentsec:size-bytes"); sizeStr != "" {
		var size int64
		if _, err := fmt.Sscanf(sizeStr, "%d", &size); err != nil || size < 0 {
			row.Status = "invalid"
			row.Error = fmt.Sprintf("invalid agentsec:size-bytes value %q", sizeStr)
			return row
		}
		row.ExpectedSize = size
	}
	actualHash, actualSize, err := sha256File(filepath.Join(bundleDir, binary))
	if err != nil {
		row.Status = "missing"
		row.Error = "file is missing or unreadable"
		return row
	}
	row.ActualSHA256 = actualHash
	row.ActualSize = actualSize
	if actualHash != row.ExpectedSHA256 {
		row.Status = "mismatch"
		row.Error = "SHA-256 does not match the SBOM"
		return row
	}
	if row.ExpectedSize > 0 && actualSize != row.ExpectedSize {
		row.Status = "mismatch"
		row.Error = "file size does not match the SBOM"
		return row
	}
	row.Status = "ok"
	return row
}

func cmdVerify(env cliEnv, args []string) int {
	asJSON := false
	sbomPath := ""
	bundle := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		name := a
		if idx := strings.IndexByte(a, '='); idx >= 0 && strings.HasPrefix(a, "--") {
			name = a[:idx]
		}
		switch name {
		case "-h", "--help":
			fmt.Fprintln(env.stdout, verifyHelp)
			return 0
		case "--json":
			asJSON = true
		case "--sbom":
			val, ok := mcpFlagValue(args, &i, "--sbom")
			if !ok || strings.TrimSpace(val) == "" {
				fmt.Fprintln(env.stderr, "agentsec: verify: --sbom requires a file path")
				return 1
			}
			sbomPath = val
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(env.stderr, "agentsec: verify: unknown flag %q\n", a)
				return 1
			}
			if bundle != "" {
				fmt.Fprintf(env.stderr, "agentsec: verify: unexpected argument %q (only one bundle directory is accepted)\n", a)
				return 1
			}
			bundle = a
		}
	}
	if bundle == "" {
		bundle = "."
	}
	absBundle, err := filepath.Abs(bundle)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: verify: %v\n", err)
		return 1
	}
	info, err := os.Stat(absBundle)
	if err != nil || !info.IsDir() {
		fmt.Fprintf(env.stderr, "agentsec: verify: bundle directory %q not found\n", bundle)
		return 1
	}
	if sbomPath == "" {
		sbomPath = filepath.Join(absBundle, "sbom.cdx.json")
	}
	data, err := os.ReadFile(sbomPath)
	if err != nil {
		fmt.Fprintf(env.stderr, "agentsec: verify: read SBOM: %v\n", err)
		return 1
	}
	var doc struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component *sbomComponent `json:"component"`
		} `json:"metadata"`
		Components []sbomComponent `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		fmt.Fprintf(env.stderr, "agentsec: verify: SBOM is not valid JSON: %v\n", err)
		return 1
	}
	if doc.BomFormat != "CycloneDX" {
		fmt.Fprintf(env.stderr, "agentsec: verify: SBOM bomFormat is %q, want CycloneDX\n", doc.BomFormat)
		return 1
	}
	var comps []sbomComponent
	if doc.Metadata.Component != nil {
		comps = append(comps, *doc.Metadata.Component)
	}
	comps = append(comps, doc.Components...)
	if len(comps) == 0 {
		fmt.Fprintln(env.stderr, "agentsec: verify: SBOM lists no components")
		return 1
	}
	rows := make([]verifyRow, 0, len(comps))
	failed := 0
	seen := map[string]bool{}
	for _, c := range comps {
		row := verifyComponent(absBundle, c)
		if row.Binary != "" {
			if seen[row.Binary] {
				row.Status = "invalid"
				row.Error = "duplicate bundle-binary entry"
			}
			seen[row.Binary] = true
		}
		if row.Status != "ok" {
			failed++
		}
		rows = append(rows, row)
	}
	ok := failed == 0
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"schema":  "agentsec.verify/v1",
			"bundle":  absBundle,
			"sbom":    sbomPath,
			"ok":      ok,
			"checked": len(rows),
			"failed":  failed,
			"files":   rows,
		}, "", "  ")
		fmt.Fprintln(env.stdout, string(b))
	} else {
		fmt.Fprintf(env.stdout, "AgentSec verify %s (SBOM: %s)\n\n", absBundle, sbomPath)
		for _, r := range rows {
			status := strings.ToUpper(r.Status)
			label := r.Name
			if r.Binary != "" && r.Binary != r.Name && r.Name != "agentsec" {
				label = fmt.Sprintf("%s (%s)", r.Binary, r.Name)
			} else if r.Binary != "" {
				label = r.Binary
			}
			line := fmt.Sprintf("  %-9s %s", status, label)
			if r.Version != "" {
				line += " " + r.Version
			}
			fmt.Fprintln(env.stdout, line)
			if r.Status != "ok" {
				fmt.Fprintf(env.stdout, "            %s\n", r.Error)
				if r.ExpectedSHA256 != "" && r.ActualSHA256 != "" && r.Status == "mismatch" {
					fmt.Fprintf(env.stdout, "            expected sha256 %s\n            actual   sha256 %s\n", r.ExpectedSHA256, r.ActualSHA256)
				}
			}
		}
		if ok {
			fmt.Fprintf(env.stdout, "\nverified %d/%d files against sbom.cdx.json (SHA-256 + size)\n", len(rows), len(rows))
		} else {
			fmt.Fprintf(env.stdout, "\nFAILED: %d of %d files did not match sbom.cdx.json\n", failed, len(rows))
		}
	}
	if !ok {
		return 1
	}
	return 0
}
