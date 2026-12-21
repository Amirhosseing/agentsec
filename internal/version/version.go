// Package version holds build metadata for agentsec.
package version

// Overridden at release time with -ldflags "-X .../internal/version.Version=...".
var (
	Version = "0.6.0"
	Commit  = "dev"
	Date    = "unknown"
)
