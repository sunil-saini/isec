package paths

import (
	"os"
	"path/filepath"
)

// Config holds state that must survive (SonarQube token); Cache holds reports and can go.
// XDG locations on every OS, so nothing lands inside the scanned repos.
func Config() string { return xdg("XDG_CONFIG_HOME", ".config") }

func Cache() string { return xdg("XDG_CACHE_HOME", ".cache") }

func xdg(env, fallback string) string {
	if d := os.Getenv(env); d != "" {
		return filepath.Join(d, "isec")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, fallback, "isec")
}
