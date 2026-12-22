package paths

import (
	"path/filepath"
	"testing"
)

func TestXDG(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/x/config")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "/home/me")
	if got := Config(); got != filepath.Join("/x/config", "isec") {
		t.Errorf("Config = %s", got)
	}
	if got := Cache(); got != filepath.Join("/home/me", ".cache", "isec") {
		t.Errorf("Cache = %s", got)
	}
}
