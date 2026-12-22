package version

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	v, c, d, bi := Version, Commit, Date, buildInfo
	t.Cleanup(func() { Version, Commit, Date, buildInfo = v, c, d, bi })

	buildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
	if got := String(); !strings.HasPrefix(got, "isec dev go") {
		t.Errorf("plain build: %s", got)
	}
	buildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}}, true
	}
	if got := String(); !strings.HasPrefix(got, "isec v1.2.3 go") {
		t.Errorf("go install: %s", got)
	}
	Version, Commit, Date = "v2.0.0", "abc1234", "2026-01-02"
	if got := String(); !strings.HasPrefix(got, "isec v2.0.0 (commit abc1234, 2026-01-02) go") {
		t.Errorf("release: %s", got)
	}
}
