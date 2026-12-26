package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The policy file supports a strict, documented subset of YAML so AgentSec can
// stay dependency-free:
//   - block mappings ("key: value" / "key:" followed by an indented block)
//   - block sequences ("- value" or "- key: value" with aligned continuation keys)
//   - plain, single-quoted and double-quoted scalars
//   - flat flow sequences on one line: [a, b, "c"]
//   - comments introduced by "#" outside quotes
//
// Anchors, aliases, tags, multi-line block scalars, flow mappings, tabs for
// indentation and multi-document streams are rejected with a line number.
// JSON policy files are accepted as well (a document starting with "{").

const (
	maxYAMLDepth = 32
	indentless   = true
)

type yamlLine struct {
	num    int
	indent int
	text   string
}

// yamlToJSON converts the supported YAML subset to a JSON document.
func yamlToJSON(src []byte) ([]byte, error) {
	if !utf8.Valid(src) {
		return nil, errors.New("policy YAML is not valid UTF-8")
	}
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	raw := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	lines := make([]yamlLine, 0, len(raw))
	for idx, r := range raw {
		ln := idx + 1
		cut, err := stripYAMLComment(r)
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", ln, err)
		}
		text := strings.TrimRight(cut, " \t")
		if strings.TrimSpace(text) == "" {
			continue
		}
		indent := 0
		for indent < len(text) && text[indent] == ' ' {
			indent++
		}
		if indent < len(text) && text[indent] == '\t' {
			return nil, fmt.Errorf("line %d: tabs are not allowed for indentation", ln)
		}
		rest := text[indent:]
		if rest == "---" || rest == "..." {
			return nil, fmt.Errorf("line %d: multi-document YAML is not supported", ln)
		}
		lines = append(lines, yamlLine{num: ln, indent: indent, text: rest})
	}
	if len(lines) == 0 {
		return nil, errors.New("policy file is empty")
	}
	i := 0
	doc, err := parseYAMLBlock(lines, &i, lines[0].indent, 0)
	if err != nil {
		return nil, err
	}
	if i < len(lines) {
		return nil, fmt.Errorf("line %d: unexpected indentation", lines[i].num)
	}
	if _, ok := doc.(map[string]any); !ok {
		return nil, errors.New("policy document must be a mapping")
	}
	return json.Marshal(doc)
}

// stripYAMLComment removes a trailing comment that starts with "#" outside
// quotes (at the start of the line or after whitespace) and returns the rest.
func stripYAMLComment(s string) (string, error) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i], nil
			}
		}
	}
	if quote != 0 {
		return "", errors.New("unterminated quoted string")
	}
	return s, nil
}

func isYAMLSeqLine(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func parseYAMLBlock(lines []yamlLine, i *int, indent, depth int) (any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: nesting is too deep", lines[*i].num)
	}
	if isYAMLSeqLine(lines[*i].text) {
		return parseYAMLSeq(lines, i, indent, depth)
	}
	return parseYAMLMap(lines, i, indent, depth)
}

func parseYAMLSeq(lines []yamlLine, i *int, indent, depth int) ([]any, error) {
	out := []any{}
	for *i < len(lines) && lines[*i].indent == indent && isYAMLSeqLine(lines[*i].text) {
		ln := lines[*i]
		rest := strings.TrimLeft(ln.text[1:], " ")
		if strings.TrimSpace(rest) == "" {
			*i++
			if *i < len(lines) && lines[*i].indent > indent {
				v, err := parseYAMLBlock(lines, i, lines[*i].indent, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			} else {
				out = append(out, nil)
			}
			continue
		}
		if _, _, ok := splitYAMLKey(rest); ok {
			keyCol := indent + (len(ln.text) - len(rest))
			lines[*i] = yamlLine{num: ln.num, indent: keyCol, text: rest}
			v, err := parseYAMLMap(lines, i, keyCol, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		v, err := parseYAMLInline(rest, ln.num)
		if err != nil {
			return nil, err
		}
		*i++
		out = append(out, v)
	}
	return out, nil
}

func parseYAMLMap(lines []yamlLine, i *int, indent, depth int) (map[string]any, error) {
	m := map[string]any{}
	for *i < len(lines) && lines[*i].indent == indent && !isYAMLSeqLine(lines[*i].text) {
		ln := lines[*i]
		keyRaw, rest, ok := splitYAMLKey(ln.text)
		if !ok {
			return nil, fmt.Errorf("line %d: expected \"key: value\"", ln.num)
		}
		key, err := parseYAMLKey(keyRaw, ln.num)
		if err != nil {
			return nil, err
		}
		if _, dup := m[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate key %q", ln.num, key)
		}
		*i++
		if rest == "" {
			if *i < len(lines) && lines[*i].indent > indent {
				v, err := parseYAMLBlock(lines, i, lines[*i].indent, depth+1)
				if err != nil {
					return nil, err
				}
				m[key] = v
			} else if *i < len(lines) && lines[*i].indent == indent && isYAMLSeqLine(lines[*i].text) {
				// Indentless block sequence under a mapping key.
				v, err := parseYAMLSeq(lines, i, indent, depth+1)
				if err != nil {
					return nil, err
				}
				m[key] = v
			} else {
				m[key] = nil
			}
			continue
		}
		v, err := parseYAMLInline(rest, ln.num)
		if err != nil {
			return nil, err
		}
		m[key] = v
	}
	return m, nil
}

// splitYAMLKey splits "key: value" at the first ":" outside quotes that is
// followed by whitespace or the end of the line.
func splitYAMLKey(s string) (key, rest string, ok bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ':':
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				key = strings.TrimSpace(s[:i])
				rest = strings.TrimSpace(s[i+1:])
				if key == "" {
					return "", "", false
				}
				return key, rest, true
			}
		}
	}
	return "", "", false
}

func parseYAMLKey(raw string, ln int) (string, error) {
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') {
		v, err := parseYAMLQuoted(raw, ln)
		if err != nil {
			return "", err
		}
		if v == "" {
			return "", fmt.Errorf("line %d: empty key", ln)
		}
		return v, nil
	}
	for _, r := range raw {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return "", fmt.Errorf("line %d: unsupported key %q (keys must be plain identifiers)", ln, raw)
		}
	}
	return raw, nil
}

func parseYAMLInline(rest string, ln int) (any, error) {
	switch {
	case strings.HasPrefix(rest, "["):
		if !strings.HasSuffix(rest, "]") {
			return nil, fmt.Errorf("line %d: unterminated flow sequence", ln)
		}
		inner := strings.TrimSpace(rest[1 : len(rest)-1])
		if inner == "" {
			return []any{}, nil
		}
		parts, err := splitYAMLFlow(inner, ln)
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, len(parts))
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				return nil, fmt.Errorf("line %d: empty item in flow sequence", ln)
			}
			if strings.HasPrefix(part, "[") || strings.HasPrefix(part, "{") {
				return nil, fmt.Errorf("line %d: nested flow collections are not supported", ln)
			}
			v, err := parseYAMLScalar(part, ln)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case strings.HasPrefix(rest, "{"):
		if strings.TrimSpace(rest) == "{}" {
			return map[string]any{}, nil
		}
		return nil, fmt.Errorf("line %d: flow mappings are not supported; use a block mapping", ln)
	}
	return parseYAMLScalar(rest, ln)
}

func splitYAMLFlow(s string, ln int) ([]string, error) {
	var parts []string
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case ',', '[', ']', '{', '}':
			if c == ',' {
				parts = append(parts, s[start:i])
				start = i + 1
				continue
			}
			return nil, fmt.Errorf("line %d: nested flow collections are not supported", ln)
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("line %d: unterminated quoted string", ln)
	}
	parts = append(parts, s[start:])
	return parts, nil
}

func parseYAMLScalar(s string, ln int) (any, error) {
	if s == "" {
		return nil, nil
	}
	if s[0] == '"' || s[0] == '\'' {
		return parseYAMLQuoted(s, ln)
	}
	switch s[0] {
	case '&', '*', '!', '|', '>', '%', '@', '`':
		return nil, fmt.Errorf("line %d: unsupported YAML syntax %q (remove anchors/tags/block scalars or quote the value)", ln, s)
	case '?':
		if len(s) == 1 || s[1] == ' ' {
			return nil, fmt.Errorf("line %d: unsupported YAML syntax %q", ln, s)
		}
	}
	if strings.Contains(s, ": ") || strings.Contains(s, " :") {
		return nil, fmt.Errorf("line %d: plain value %q contains \": \"; quote the value", ln, s)
	}
	switch s {
	case "~", "null", "Null", "NULL":
		return nil, nil
	case "true", "True", "TRUE":
		return true, nil
	case "false", "False", "FALSE":
		return false, nil
	}
	return s, nil
}

func parseYAMLQuoted(s string, ln int) (string, error) {
	if len(s) < 2 {
		return "", fmt.Errorf("line %d: unterminated quoted string", ln)
	}
	if s[0] == '\'' {
		if s[len(s)-1] != '\'' {
			return "", fmt.Errorf("line %d: unterminated single-quoted string", ln)
		}
		inner := s[1 : len(s)-1]
		if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
			return "", fmt.Errorf("line %d: unsupported quote inside single-quoted string", ln)
		}
		return strings.ReplaceAll(inner, "''", "'"), nil
	}
	if s[0] != '"' || s[len(s)-1] != '"' {
		return "", fmt.Errorf("line %d: unterminated double-quoted string", ln)
	}
	inner := s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '"' {
			return "", fmt.Errorf("line %d: unsupported quote inside double-quoted string", ln)
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(inner) {
			return "", fmt.Errorf("line %d: unfinished escape sequence", ln)
		}
		switch inner[i] {
		case '\\':
			b.WriteByte('\\')
		case '"':
			b.WriteByte('"')
		case '/':
			b.WriteByte('/')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'u':
			if i+4 >= len(inner) {
				return "", fmt.Errorf("line %d: invalid \\u escape", ln)
			}
			cp, err := strconv.ParseUint(inner[i+1:i+5], 16, 32)
			if err != nil {
				return "", fmt.Errorf("line %d: invalid \\u escape", ln)
			}
			b.WriteRune(rune(cp))
			i += 4
		default:
			return "", fmt.Errorf("line %d: unsupported escape sequence \\%c", ln, inner[i])
		}
	}
	return b.String(), nil
}
