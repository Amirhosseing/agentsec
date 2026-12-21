package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
)

// resolveAuth builds the bearer-token policy for `agentsec web` and
// `agentsec mcp serve --http`: either a named-role tokens file or the single
// token from --token/--token-file/the environment variable. The two styles are
// mutually exclusive. A nil Authenticator means no auth (loopback-only).
func resolveAuth(tokenFlag string, tokenSet bool, tokenFileFlag string, tokenFileSet bool, tokensFile string, tokensFileSet bool, envName string) (*mcpserver.Authenticator, error) {
	if tokensFileSet {
		if tokenSet || tokenFileSet {
			return nil, fmt.Errorf("--tokens-file cannot be combined with --token or --token-file")
		}
		if strings.TrimSpace(os.Getenv(envName)) != "" {
			return nil, fmt.Errorf("--tokens-file cannot be combined with %s", envName)
		}
		if strings.TrimSpace(tokensFile) == "" {
			return nil, fmt.Errorf("--tokens-file requires a path")
		}
		auth, err := mcpserver.LoadTokensFile(tokensFile)
		if err != nil {
			return nil, err
		}
		return auth, nil
	}
	token, err := resolveToken(tokenFlag, tokenSet, tokenFileFlag, tokenFileSet, envName)
	if err != nil {
		return nil, err
	}
	return mcpserver.NewSingleToken(token), nil
}

// loadTLS validates the TLS pair early so startup fails clearly before binding.
func loadTLS(certFile, keyFile string) error {
	_, err := mcpserver.LoadTLSConfig(certFile, keyFile)
	return err
}
