package sonar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/tools"
)

var errBoom = errors.New("boom")

type api struct {
	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
	srv      *httptest.Server
}

func newAPI(t *testing.T) *api {
	t.Helper()
	a := &api{handlers: map[string]http.HandlerFunc{
		"system/status":          func(w http.ResponseWriter, _ *http.Request) { reply(w, map[string]string{"status": "UP"}) },
		"users/change_password":  func(w http.ResponseWriter, _ *http.Request) {},
		"qualityprofiles/search": func(w http.ResponseWriter, _ *http.Request) { reply(w, map[string]any{"profiles": []any{}}) },
		"user_tokens/generate":   func(w http.ResponseWriter, _ *http.Request) { reply(w, map[string]string{"token": "squ_1"}) },
	}}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		h := a.handlers[strings.TrimPrefix(r.URL.Path, "/api/")]
		a.mu.Unlock()
		if h == nil {
			http.Error(w, "nope", http.StatusNotFound)
			return
		}
		h(w, r)
	}))
	t.Cleanup(a.srv.Close)
	u, _ := url.Parse(a.srv.URL)
	setPort(t, u.Port())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	return a
}

func setPort(t *testing.T, p string) {
	t.Helper()
	old := Port
	Port = p
	t.Cleanup(func() { Port = old })
}

func (a *api) on(path string, h http.HandlerFunc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.handlers[path] = h
}

func reply(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func fail(w http.ResponseWriter, _ *http.Request) { http.Error(w, "bad", http.StatusBadRequest) }

func fakeExec(t *testing.T, fn func(name string, args []string) (execx.Result, error)) *[][]string {
	t.Helper()
	var calls [][]string
	var mu sync.Mutex
	orig := execx.Run
	execx.Run = func(_ context.Context, _, name string, args ...string) (execx.Result, error) {
		mu.Lock()
		calls = append(calls, append([]string{name}, args...))
		mu.Unlock()
		return fn(name, args)
	}
	t.Cleanup(func() { execx.Run = orig })
	return &calls
}

func quick(t *testing.T) {
	t.Helper()
	p, d := startPoll, startTimeout
	startPoll, startTimeout = time.Millisecond, time.Second
	t.Cleanup(func() { startPoll, startTimeout = p, d })
}

func blockConfig(t *testing.T) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", f)
}

func TestComposeFile(t *testing.T) {
	if !strings.Contains(composeFile, "- 127.0.0.1:"+Port+":9000\n") {
		t.Errorf("compose.yaml doesn't publish port %s", Port)
	}
	for _, image := range []string{tools.SonarQube, tools.Postgres} {
		if !strings.Contains(composeFile, "image: "+image+"\n") {
			t.Errorf("compose.yaml doesn't use %s", image)
		}
	}
	for _, want := range []string{"dns: 127.0.0.1\n", "  scan:\n    internal: true\n", "SONAR_TELEMETRY_ENABLE: \"false\"", "SONAR_UPDATECENTER_ACTIVATE: \"false\""} {
		if !strings.Contains(composeFile, want) {
			t.Errorf("SonarQube could reach the internet: compose.yaml lacks %q", want)
		}
	}
}

func TestUpAlreadyRunning(t *testing.T) {
	newAPI(t)
	calls := fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, nil })
	if err := writeState(tokenFile, "squ_0"); err != nil {
		t.Fatal(err)
	}
	tok, err := Up(context.Background(), &bytes.Buffer{})
	if err != nil || tok != "squ_0" || composed(*calls) {
		t.Errorf("tok %q err %v calls %v", tok, err, *calls)
	}
	if Status(context.Background()) != "up" {
		t.Error("status not up")
	}
}

func composed(calls [][]string) bool {
	return slices.ContainsFunc(calls, func(c []string) bool { return slices.Contains(c, "compose") })
}

func TestUpIsolatesOldServer(t *testing.T) {
	quick(t)
	newAPI(t)
	calls := fakeExec(t, func(_ string, args []string) (execx.Result, error) {
		if args[0] == "network" {
			return execx.Result{Code: 1}, nil
		}
		return execx.Result{}, nil
	})
	if err := writeState(tokenFile, "squ_0"); err != nil {
		t.Fatal(err)
	}
	if _, err := Up(context.Background(), &bytes.Buffer{}); err != nil || !composed(*calls) {
		t.Errorf("err %v calls %v", err, *calls)
	}
}

func TestUpMovesOldServer(t *testing.T) {
	quick(t)
	for version, moves := range map[string]bool{
		"26.2.0.1":      true,
		shipped():       false,
		"99.1.0.1":      false,
		"":              false,
		"10.0-SNAPSHOT": false,
	} {
		t.Run(version, func(t *testing.T) {
			a := newAPI(t)
			a.on("system/status", func(w http.ResponseWriter, _ *http.Request) {
				reply(w, map[string]string{"status": "UP", "version": version})
			})
			calls := fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, nil })
			if err := writeState(tokenFile, "squ_0"); err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			tok, err := Up(context.Background(), &log)
			if err != nil || tok != "squ_0" || composed(*calls) != moves || strings.Contains(log.String(), "moving the local SonarQube") != moves {
				t.Errorf("tok %q err %v calls %v log %s", tok, err, *calls, log.String())
			}
		})
	}
}

func TestUpStartsAndBootstraps(t *testing.T) {
	quick(t)
	a := newAPI(t)
	var mu sync.Mutex
	polls := 0
	a.on("system/status", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		polls++
		status := "STARTING"
		if polls > 3 {
			status = "UP"
		}
		reply(w, map[string]string{"status": status})
	})
	var gotPassword string
	a.on("users/change_password", func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "admin" || p != "admin" {
			fail(w, r)
		}
		_ = r.ParseForm()
		gotPassword = r.PostForm.Get("password")
	})
	calls := fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, nil })
	var log bytes.Buffer
	tok, err := Up(context.Background(), &log)
	if err != nil || tok != "squ_1" {
		t.Fatalf("tok %q err %v", tok, err)
	}
	if !slices.Contains((*calls)[0], "up") || !strings.Contains(log.String(), "ready at") {
		t.Errorf("calls %v log %s", *calls, log.String())
	}
	if saved, _ := os.ReadFile(PasswordFile()); strings.TrimSpace(string(saved)) != gotPassword || len(gotPassword) < 20 {
		t.Errorf("password %q saved %q", gotPassword, saved)
	}
	if fi, _ := os.Stat(PasswordFile()); fi.Mode().Perm() != 0o600 {
		t.Errorf("password mode %v", fi.Mode())
	}
	if got, _ := Token(); got != "squ_1" {
		t.Errorf("token %q", got)
	}
}

// dbExits starts fine, then finds the database container dead with this log.
func dbExits(log string) func(string, []string) (execx.Result, error) {
	return func(_ string, args []string) (execx.Result, error) {
		switch {
		case slices.Contains(args, "ps"):
			return execx.Result{Stdout: []byte("isec-sonar-db-1\n")}, nil
		case slices.Contains(args, "logs"):
			return execx.Result{Stderr: []byte(log)}, nil
		}
		return execx.Result{}, nil
	}
}

func TestStartFailures(t *testing.T) {
	quick(t)
	startTimeout = 100 * time.Millisecond
	cases := map[string]struct {
		exec func(string, []string) (execx.Result, error)
		want string
	}{
		"compose exec": {func(string, []string) (execx.Result, error) { return execx.Result{}, errBoom }, "boom"},
		"compose exit": {func(string, []string) (execx.Result, error) {
			return execx.Result{Code: 1, Stderr: []byte("no daemon")}, nil
		}, "no daemon"},
		"disk full": {dbExits("initdb: No space left on device"), "Docker's disk is full"},
		"old data":  {dbExits("FATAL:  database files are incompatible with server"), "isec sonar purge"},
		"timeout":   {func(string, []string) (execx.Result, error) { return execx.Result{}, nil }, "did not come up"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			newAPI(t).on("system/status", fail)
			fakeExec(t, c.exec)
			if _, err := Up(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestStartCancelled(t *testing.T) {
	quick(t)
	startPoll = time.Hour
	a := newAPI(t)
	a.on("system/status", fail)
	fakeExec(t, func(name string, args []string) (execx.Result, error) { return execx.Result{}, nil })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := Up(ctx, &bytes.Buffer{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}

func TestExited(t *testing.T) {
	fakeExec(t, func(name string, args []string) (execx.Result, error) {
		if slices.Contains(args, "logs") {
			return execx.Result{Stdout: []byte("a\nb\nfatal: bad config")}, nil
		}
		return execx.Result{Stdout: []byte("isec-sonar-sonarqube-1")}, nil
	})
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := exited(context.Background()); err == nil || !strings.Contains(err.Error(), "fatal: bad config") {
		t.Errorf("err = %v", err)
	}
	fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, nil })
	if err := exited(context.Background()); err != nil {
		t.Errorf("nothing exited: %v", err)
	}
}

func TestBootstrapFailures(t *testing.T) {
	ctx := context.Background()
	a := newAPI(t)
	a.on("users/change_password", fail)
	if _, err := bootstrap(ctx, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "isec sonar purge") {
		t.Errorf("password: %v", err)
	}

	a = newAPI(t)
	a.on("user_tokens/generate", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "", http.StatusInternalServerError) })
	if _, err := bootstrap(ctx, &bytes.Buffer{}); err == nil {
		t.Error("token api: no error")
	}

	newAPI(t)
	blockConfig(t)
	if _, err := bootstrap(ctx, &bytes.Buffer{}); err == nil {
		t.Error("state dir: no error")
	}

	newAPI(t)
	if err := os.MkdirAll(filepath.Join(stateDir(), tokenFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap(ctx, &bytes.Buffer{}); err == nil {
		t.Error("token file: no error")
	}
}

func TestDownAndPurge(t *testing.T) {
	ctx := context.Background()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	calls := fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, nil })
	if err := Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := writeState(tokenFile, "x"); err != nil {
		t.Fatal(err)
	}
	if err := Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := Token(); err == nil {
		t.Error("token survived purge")
	}
	if !slices.Contains((*calls)[0], "stop") || !slices.Contains((*calls)[1], "-v") {
		t.Errorf("calls = %v", *calls)
	}

	fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{Code: 1}, nil })
	if Down(ctx) == nil || Purge(ctx) == nil {
		t.Error("exit 1: no error")
	}
	fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, errBoom })
	if Down(ctx) == nil || Purge(ctx) == nil {
		t.Error("exec failure: no error")
	}
}

func TestComposeStateErrors(t *testing.T) {
	fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, nil })
	blockConfig(t)
	if _, err := compose(context.Background(), "ps"); err == nil {
		t.Error("blocked state dir: no error")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := os.MkdirAll(filepath.Join(stateDir(), "compose.yaml"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := compose(context.Background(), "ps"); err == nil {
		t.Error("compose.yaml is a dir: no error")
	}
}

func TestTokenAndGet(t *testing.T) {
	ctx := context.Background()
	a := newAPI(t)
	if _, err := Token(); err == nil {
		t.Error("no token: no error")
	}
	if Get(ctx, "system/status", nil, nil) == nil {
		t.Error("Get without token: no error")
	}
	if err := writeState(tokenFile, " "); err != nil {
		t.Fatal(err)
	}
	if _, err := Token(); err == nil {
		t.Error("blank token: no error")
	}
	if err := writeState(tokenFile, "squ_2"); err != nil {
		t.Fatal(err)
	}
	a.on("thing", func(w http.ResponseWriter, r *http.Request) {
		if u, _, _ := r.BasicAuth(); u != "squ_2" || r.URL.Query().Get("q") != "1" {
			fail(w, r)
			return
		}
		reply(w, map[string]int{"n": 7})
	})
	a.on("empty", func(w http.ResponseWriter, r *http.Request) {})
	var out struct{ N int }
	if err := Get(ctx, "thing", url.Values{"q": {"1"}}, &out); err != nil || out.N != 7 {
		t.Errorf("Get: %v %+v", err, out)
	}
	if err := Get(ctx, "empty", nil, &out); err != nil {
		t.Errorf("empty body: %v", err)
	}
	if err := Get(ctx, "missing", nil, &out); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404: %v", err)
	}
	a.srv.Close()
	if err := Get(ctx, "thing", nil, &out); err == nil {
		t.Error("server down: no error")
	}
	if Status(ctx) != "down" {
		t.Error("status of a closed server")
	}
	setPort(t, "bad port")
	if getJSON(ctx, "", "x", nil, nil) == nil || post(ctx, "", "x", nil, nil) == nil {
		t.Error("bad URL: no error")
	}
}

func TestUpMigratesDatabase(t *testing.T) {
	quick(t)
	a := newAPI(t)
	fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, nil })
	if err := writeState(tokenFile, "squ_0"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	migrations, polls := 0, 0
	a.on("system/status", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		status := "DB_MIGRATION_NEEDED"
		if migrations > 0 {
			if polls++; polls > 2 {
				status = "UP"
			}
		}
		reply(w, map[string]string{"status": status})
	})
	a.on("system/migrate_db", func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		migrations++
	})
	if tok, err := Up(context.Background(), &bytes.Buffer{}); err != nil || tok != "squ_0" || migrations != 1 {
		t.Errorf("tok %q err %v migrations %d", tok, err, migrations)
	}

	migrations = 0
	a.on("system/migrate_db", fail)
	if _, err := Up(context.Background(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "upgrade the SonarQube database") {
		t.Errorf("failed migration: %v", err)
	}
}

func TestUpSelectsFullProfiles(t *testing.T) {
	quick(t)
	a := newAPI(t)
	fakeExec(t, func(string, []string) (execx.Result, error) { return execx.Result{}, nil })
	profile := func(name, lang string, def bool) map[string]any {
		return map[string]any{"name": name, "language": lang, "isDefault": def}
	}
	a.on("qualityprofiles/search", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"profiles": []any{
			profile(coreProfile, "go", true), profile(fullProfile, "go", false),
			profile("Team", "py", true), profile(coreProfile, "py", false), profile(fullProfile, "py", false),
			profile("Sonar way", "java", true),
			profile(coreProfile, "css", true),
		}})
	})
	var set []string
	a.on("qualityprofiles/set_default", func(_ http.ResponseWriter, r *http.Request) {
		set = append(set, r.FormValue("language")+"="+r.FormValue("qualityProfile"))
	})
	if _, err := Up(context.Background(), &bytes.Buffer{}); err != nil || !slices.Equal(set, []string{"go=" + fullProfile}) {
		t.Errorf("set %v err %v", set, err)
	}

	for _, path := range []string{"qualityprofiles/set_default", "qualityprofiles/search"} {
		_ = os.Remove(filepath.Join(stateDir(), tokenFile))
		a.on(path, fail)
		if _, err := Up(context.Background(), &bytes.Buffer{}); err == nil {
			t.Errorf("%s failing: no error", path)
		}
	}
}
