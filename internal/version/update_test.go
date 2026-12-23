package version

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sunil-saini/isec/internal/paths"
)

func TestUpdate(t *testing.T) {
	ctx := context.Background()
	v, u := Version, latestURL
	t.Cleanup(func() { Version, latestURL = v, u })
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	tag, asked := "v0.10.0", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if tag != "" {
			w.Header().Set("Location", "/releases/tag/"+tag)
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer srv.Close()
	latestURL = srv.URL

	expire := func() {
		old := time.Now().Add(-2 * checkEvery)
		if err := os.Chtimes(filepath.Join(paths.Cache(), "latest-release"), old, old); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step, version string, want bool, wantAsked int) {
		t.Helper()
		Version = version
		got := Update(ctx)
		if (got != nil) != want || asked != wantAsked {
			t.Errorf("%s: %v, asked %d", step, got, asked)
		}
		if got != nil && !strings.Contains(got.String(), "isec v0.10.0 is available") {
			t.Errorf("%s: %s", step, got)
		}
	}
	check("not a release", "v0.9.0-3-gabc-dirty", false, 0)
	check("older", "v0.9.0", true, 1)
	check("same day", "v0.9.0", true, 1)
	check("current", "v0.10.0", false, 1)
	check("newer", "v1.0.0", false, 1)
	expire()
	tag = ""
	check("no answer keeps the known one", "v0.9.0", true, 2)
	check("and waits a day", "v0.9.0", true, 2)
	expire()
	srv.Close()
	check("offline", "v0.9.0", true, 2)
}

func TestFirstAsk(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	first, next := &Release{Tag: "v1.0.0"}, &Release{Tag: "v1.1.0"}
	if first.FirstAsk() {
		t.Error("asks although it can't remember")
	}
	if err := os.MkdirAll(paths.Cache(), 0o755); err != nil {
		t.Fatal(err)
	}
	if !first.FirstAsk() || first.FirstAsk() || !next.FirstAsk() || next.FirstAsk() {
		t.Error("not once per release")
	}
}

func TestCommands(t *testing.T) {
	const url = "https://raw.githubusercontent.com/sunil-saini/isec/v1.2.0/install.sh"
	for exe, want := range map[string]string{
		"/opt/homebrew/Caskroom/isec/0.1.0/isec": "brew update && brew upgrade isec && isec plugin install",
		"/home/me/.local/bin/isec":               "curl -fsSL " + url + " | ISEC_VERSION=v1.2.0 sh",
		"/home/me/it's/isec":                     "curl -fsSL " + url + ` | BINDIR='/home/me/it'\''s' ISEC_VERSION=v1.2.0 sh`,
	} {
		if got, _ := commands(exe, "/home/me", "v1.2.0"); got != want {
			t.Errorf("%s: %s", exe, got)
		}
	}
}
