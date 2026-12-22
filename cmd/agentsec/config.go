package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

// serverConfig is the JSON configuration file accepted by `agentsec web
// --config FILE` and `agentsec mcp serve --config FILE`. Command-line flags
// always override values from the file. Unknown keys are rejected so typos do
// not silently change server behavior.
type serverConfig struct {
	Workspace  string   `json:"workspace"`
	Listen     string   `json:"listen"` // web only
	HTTP       string   `json:"http"`   // mcp serve only
	ReadOnly   *bool    `json:"read_only"`
	Tools      []string `json:"tools"`
	TokenFile  string   `json:"token_file"`
	TokensFile string   `json:"tokens_file"`
	TLSCert    string   `json:"tls_cert"`
	TLSKey     string   `json:"tls_key"`
	Timeout    string   `json:"timeout"`
	BinDir     string   `json:"bin_dir"`
	AuditLog   string   `json:"audit_log"`
	RateLimit  *float64 `json:"rate_limit"`
}

// extractConfigFlag finds and removes --config FILE / --config=FILE anywhere
// in args so the config can seed defaults before other flags are parsed.
func extractConfigFlag(args []string) (cleaned []string, path string, err error) {
	cleaned = make([]string, 0, len(args))
	set := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" {
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "--") {
				return nil, "", fmt.Errorf("--config requires a JSON config file path")
			}
			if set {
				return nil, "", fmt.Errorf("--config may only be given once")
			}
			path, set = args[i+1], true
			i++
			continue
		}
		if strings.HasPrefix(a, "--config=") {
			if set {
				return nil, "", fmt.Errorf("--config may only be given once")
			}
			path = strings.TrimPrefix(a, "--config=")
			if strings.TrimSpace(path) == "" {
				return nil, "", fmt.Errorf("--config requires a JSON config file path")
			}
			set = true
			continue
		}
		cleaned = append(cleaned, a)
	}
	return cleaned, path, nil
}

func loadServerConfig(path string) (serverConfig, error) {
	var cfg serverConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %q: %v", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %q: %v", path, err)
	}
	if dec.More() {
		return cfg, fmt.Errorf("parse config %q: unexpected trailing data", path)
	}
	if cfg.TokenFile != "" && cfg.TokensFile != "" {
		return cfg, fmt.Errorf("config %q: token_file and tokens_file cannot both be set", path)
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return cfg, fmt.Errorf("config %q: tls_cert and tls_key must be set together", path)
	}
	if cfg.Timeout != "" {
		d, err := time.ParseDuration(strings.TrimSpace(cfg.Timeout))
		if err != nil || d <= 0 {
			return cfg, fmt.Errorf("config %q: invalid timeout %q (use a Go duration such as 2m or 90s)", path, cfg.Timeout)
		}
	}
	if cfg.RateLimit != nil {
		f := *cfg.RateLimit
		if f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			return cfg, fmt.Errorf("config %q: rate_limit must be a non-negative number", path)
		}
	}
	for i, t := range cfg.Tools {
		cfg.Tools[i] = strings.TrimSpace(t)
		if cfg.Tools[i] == "" {
			return cfg, fmt.Errorf("config %q: tools[%d] is empty", path, i)
		}
	}
	return cfg, nil
}
