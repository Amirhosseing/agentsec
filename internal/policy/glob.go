package policy

import (
	"errors"
	"fmt"
	"strings"
)

// ValidatePattern checks a workspace-relative path glob pattern. Patterns use
// forward slashes, must not be absolute and must not contain "." or ".."
// segments or control characters. Supported wildcards: "**" (zero or more path
// segments), "*" (any run of characters inside one segment) and "?" (one
// character inside one segment).
func ValidatePattern(pattern string) error {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return errors.New("pattern is empty")
	}
	if strings.ContainsAny(p, "\x00\r\n\t\\") {
		return fmt.Errorf("pattern %q contains unsupported characters", pattern)
	}
	if strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') {
		return fmt.Errorf("pattern %q must be relative to the scan root", pattern)
	}
	if strings.HasSuffix(p, "/") {
		return fmt.Errorf("pattern %q must not end with '/'", pattern)
	}
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "":
			return fmt.Errorf("pattern %q contains an empty path segment", pattern)
		case ".", "..":
			return fmt.Errorf("pattern %q must not contain '.' or '..' segments", pattern)
		}
		if seg == "**" {
			continue
		}
		for _, r := range seg {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("pattern %q contains control characters", pattern)
			}
		}
	}
	return nil
}

// MatchPath reports whether the slash-separated workspace-relative path matches
// the glob pattern. "**" matches zero or more path segments.
func MatchPath(pattern, name string) bool {
	pat := normalizePath(pattern)
	p := normalizePath(name)
	if pat == "" || p == "" {
		return false
	}
	return matchSegments(strings.Split(pat, "/"), strings.Split(p, "/"))
}

// MatchSimple reports whether value matches a simple wildcard pattern where
// "*" matches any run of characters (including "/") and "?" matches one
// character. It is used for rule id patterns such as "mcp/*".
func MatchSimple(pattern, value string) bool {
	return matchSegment(pattern, value)
}

func normalizePath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	return p
}

func matchSegments(pat, name []string) bool {
	memo := make(map[[2]int]bool, len(pat)*len(name)+1)
	seen := make(map[[2]int]bool, len(pat)*len(name)+1)
	var rec func(i, j int) bool
	rec = func(i, j int) bool {
		if i == len(pat) {
			return j == len(name)
		}
		key := [2]int{i, j}
		if seen[key] {
			return memo[key]
		}
		res := false
		if pat[i] == "**" {
			// Match zero segments, or consume one segment and stay on "**".
			res = rec(i+1, j) || (j < len(name) && rec(i, j+1))
		} else if j < len(name) && matchSegment(pat[i], name[j]) {
			res = rec(i+1, j+1)
		}
		seen[key] = true
		memo[key] = res
		return res
	}
	return rec(0, 0)
}

// matchSegment matches "*" and "?" against a string. "*" matches any run of
// characters; "?" matches exactly one character.
func matchSegment(pat, s string) bool {
	p := []rune(pat)
	v := []rune(s)
	pi, vi := 0, 0
	star, mark := -1, 0
	for vi < len(v) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]):
			pi++
			vi++
		case pi < len(p) && p[pi] == '*':
			star = pi
			mark = vi
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			vi = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
