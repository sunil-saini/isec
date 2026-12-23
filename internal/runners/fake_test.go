package runners

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/sonar"
)

type call struct {
	dir, name string
	args      []string
}

func (c call) has(s string) bool { return slices.Contains(c.args, s) }

func (c call) after(flag string) string {
	if i := slices.Index(c.args, flag); i >= 0 && i+1 < len(c.args) {
		return c.args[i+1]
	}
	return ""
}

// tool is the scanner image a docker run starts, or the command name otherwise.
func (c call) tool() string {
	if c.name != "docker" || len(c.args) == 0 || c.args[0] != "run" {
		return c.name
	}
	for _, img := range Images() {
		if c.has(img) {
			return img
		}
	}
	return "docker"
}

type fake struct {
	mu    sync.Mutex
	calls []call
}

func (f *fake) count(tool string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.tool() == tool {
			n++
		}
	}
	return n
}

var errBoom = errors.New("boom")

// fakeExec routes every command to fn; image inspect succeeds unless fn says otherwise.
func fakeExec(t *testing.T, fn func(c call) (execx.Result, error)) *fake {
	t.Helper()
	f := &fake{}
	orig := execx.Run
	execx.Run = func(ctx context.Context, dir, name string, args ...string) (execx.Result, error) {
		c := call{dir, name, args}
		f.mu.Lock()
		f.calls = append(f.calls, c)
		f.mu.Unlock()
		return fn(c)
	}
	pullMu.Lock()
	pulled, updated = map[string]bool{}, map[string]bool{}
	pullMu.Unlock()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Cleanup(func() { execx.Run = orig })
	return f
}

func ok() (execx.Result, error) { return execx.Result{}, nil }

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func newEnv(t *testing.T, full bool) *Env {
	t.Helper()
	root := t.TempDir()
	return &Env{
		Repo: &repo.Repo{Root: root, Name: "my repo", Base: "origin/main", Kinds: map[repo.Kind]bool{repo.Go: true},
			GoModules: []string{"."}, Workflows: []string{".github/workflows/ci.yml"}, Changed: map[string][]repo.Span{}},
		Full: full, Work: t.TempDir(), Docker: true, Log: io.Discard,
		Images: []Image{{Name: "img:local", Tar: "/w/image.tar"}},
	}
}

// sonarAPI fakes the SonarQube endpoints the runner reads; handlers override per path.
type sonarAPI struct {
	mu       sync.Mutex
	handlers map[string]func(w http.ResponseWriter, q url.Values)
	hits     map[string]int
}

func newSonarAPI(t *testing.T, token bool) *sonarAPI {
	t.Helper()
	a := &sonarAPI{hits: map[string]int{}, handlers: map[string]func(http.ResponseWriter, url.Values){
		"system/status": func(w http.ResponseWriter, _ url.Values) { reply(w, map[string]string{"status": "UP"}) },
		"ce/task": func(w http.ResponseWriter, _ url.Values) {
			reply(w, map[string]any{"task": map[string]string{"status": "SUCCESS"}})
		},
		"issues/search": func(w http.ResponseWriter, _ url.Values) { reply(w, map[string]any{"total": 0}) },
		"hotspots/search": func(w http.ResponseWriter, _ url.Values) {
			reply(w, map[string]any{})
		},
		"qualitygates/project_status": func(w http.ResponseWriter, _ url.Values) {
			reply(w, map[string]any{"projectStatus": map[string]string{"status": "OK"}})
		},
		"measures/component": func(w http.ResponseWriter, _ url.Values) {
			reply(w, map[string]any{"component": map[string]any{"measures": []map[string]string{{"metric": "coverage", "value": "97.5"}}}})
		},
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path[len("/api/"):]
		a.mu.Lock()
		a.hits[p]++
		h := a.handlers[p]
		a.mu.Unlock()
		if h == nil {
			http.Error(w, "nope", http.StatusNotFound)
			return
		}
		h(w, r.URL.Query())
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	port := sonar.Port
	sonar.Port = u.Port()
	t.Cleanup(func() { sonar.Port = port })
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	if token {
		dir := filepath.Join(cfg, "isec", "sonar")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "token"), []byte("tok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func (a *sonarAPI) on(path string, h func(w http.ResponseWriter, q url.Values)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.handlers[path] = h
}

func (a *sonarAPI) hit(path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hits[path]
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, _ url.Values) { http.Error(w, "down", http.StatusInternalServerError) }
