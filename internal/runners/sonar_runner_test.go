package runners

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/tools"
)

func fastTasks(t *testing.T) {
	t.Helper()
	p, d := taskPoll, taskTimeout
	taskPoll, taskTimeout = time.Millisecond, time.Second
	t.Cleanup(func() { taskPoll, taskTimeout = p, d })
}

// scannerOK fakes go test and the scanner container; goCode is go test's exit code.
func scannerOK(t *testing.T, e *Env, goCode int) func(c call) (execx.Result, error) {
	return func(c call) (execx.Result, error) {
		switch c.tool() {
		case tools.Go:
			i := slices.IndexFunc(c.args, func(a string) bool { return strings.HasPrefix(a, "-coverprofile=") })
			if i < 0 {
				return ok() // govulncheck
			}
			cov := strings.TrimPrefix(c.args[i], "-coverprofile=")
			if err := os.WriteFile(cov, []byte("mode: set\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return execx.Result{Code: goCode, Stdout: []byte(`{"Action":"pass"}`)}, nil
		case tools.SonarScanner:
			dir := filepath.Join(e.Work, "scannerwork")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "report-task.txt"), []byte("projectKey=x\nceTaskId=abc\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return ok()
	}
}

func changedEnv(t *testing.T) *Env {
	e := newEnv(t, false)
	e.Repo.Changed["main.go"] = []repo.Span{{From: 1, To: 2}}
	return e
}

func TestRunSonar(t *testing.T) {
	fastTasks(t)
	api := newSonarAPI(t, true)
	polls := 0
	api.on("ce/task", func(w http.ResponseWriter, q url.Values) {
		polls++
		status := "PENDING"
		if polls > 1 {
			status = "SUCCESS"
		}
		reply(w, map[string]any{"task": map[string]string{"status": status}})
	})
	api.on("issues/search", func(w http.ResponseWriter, q url.Values) {
		issue := map[string]any{"rule": "go:S1", "severity": "MAJOR", "component": "my_repo:a.go", "line": 3}
		if q.Get("p") == "2" {
			issue = map[string]any{"rule": "go:S2", "component": "my_repo:b.go", "impacts": []map[string]string{{"severity": "HIGH"}}}
		}
		reply(w, map[string]any{"total": 501, "issues": []any{issue}})
	})
	api.on("hotspots/search", func(w http.ResponseWriter, q url.Values) {
		reply(w, map[string]any{"hotspots": []any{map[string]any{"component": "my_repo:c.go", "message": "weak hash", "ruleKey": "go:S4790", "vulnerabilityProbability": "LOW"}}})
	})
	e := changedEnv(t)
	var scanner call
	fn := scannerOK(t, e, 0)
	fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() == tools.SonarScanner {
			scanner = c
		}
		return fn(c)
	})
	fs, detail, err := runSonar(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 || fs[0].Severity != findings.Medium || fs[1].Severity != findings.High || fs[2].Category != findings.Hotspot || fs[0].File != "a.go" {
		t.Errorf("findings = %+v", fs)
	}
	if !strings.Contains(detail, "gate OK · coverage 97.5% (changed packages only)") {
		t.Errorf("detail = %s", detail)
	}
	if !scanner.has("-Dsonar.projectKey="+e.Repo.ID()) || !strings.Contains(strings.Join(scanner.args, " "), "-Dsonar.go.coverage.reportPaths=/scanwork/coverage-0.out") {
		t.Errorf("scanner args = %v", scanner.args)
	}
	if !scanner.has("-Dproject.settings=/dev/null") || !scanner.has("SONAR_TOKEN") || os.Getenv("SONAR_TOKEN") == "tok" {
		t.Errorf("the repo can redirect the token, or it shows in the arguments: %v", scanner.args)
	}
	if polls != 2 {
		t.Errorf("ce/task polled %d times", polls)
	}
}

func TestSonarListsAreComplete(t *testing.T) {
	api := newSonarAPI(t, true)
	total := 501
	api.on("hotspots/search", func(w http.ResponseWriter, q url.Values) {
		reply(w, map[string]any{"paging": map[string]int{"total": total}, "hotspots": []any{map[string]any{"component": "k:a.go", "line": 1}}})
	})
	hs, err := sonarHotspots(context.Background(), "k")
	if err != nil || len(hs) != 2 {
		t.Errorf("two pages: %d hotspots, %v", len(hs), err)
	}
	total = 10_001
	if hs, err = sonarHotspots(context.Background(), "k"); err == nil || len(hs) != 20 {
		t.Errorf("more than SonarQube serves: %d hotspots, %v", len(hs), err)
	}
}

func TestRunSonarTestsFail(t *testing.T) {
	fastTasks(t)
	newSonarAPI(t, true)
	e := changedEnv(t)
	fakeExec(t, scannerOK(t, e, 1))
	_, detail, err := runSonar(context.Background(), e)
	if err != nil || !strings.Contains(detail, "go test failed in 1 module(s)") {
		t.Errorf("detail %q, err %v", detail, err)
	}
}

func scannerFails(res execx.Result, err error) func(*Env) func(call) (execx.Result, error) {
	return func(*Env) func(call) (execx.Result, error) {
		return func(c call) (execx.Result, error) {
			if c.tool() == tools.SonarScanner {
				return res, err
			}
			return ok()
		}
	}
}

func TestRunSonarFailures(t *testing.T) {
	fastTasks(t)
	cases := map[string]struct {
		exec func(e *Env) func(c call) (execx.Result, error)
		api  func(a *sonarAPI)
	}{
		"server won't start": {
			exec: func(*Env) func(call) (execx.Result, error) {
				return func(call) (execx.Result, error) { return execx.Result{}, errBoom }
			},
			api: func(a *sonarAPI) { a.on("system/status", fail) },
		},
		"scanner exec": {exec: scannerFails(execx.Result{}, errBoom)},
		"scanner exit": {exec: scannerFails(execx.Result{Code: 1, Stderr: []byte("ERROR")}, nil)},
		"no task file": {exec: func(*Env) func(call) (execx.Result, error) {
			return func(call) (execx.Result, error) { return ok() }
		}},
		"analysis failed": {
			api: func(a *sonarAPI) {
				a.on("ce/task", func(w http.ResponseWriter, _ url.Values) {
					reply(w, map[string]any{"task": map[string]string{"status": "FAILED", "errorMessage": "bad"}})
				})
			},
		},
		"task api":     {api: func(a *sonarAPI) { a.on("ce/task", fail) }},
		"issues api":   {api: func(a *sonarAPI) { a.on("issues/search", fail) }},
		"hotspots api": {api: func(a *sonarAPI) { a.on("hotspots/search", fail) }},
		"task pending": {
			api: func(a *sonarAPI) {
				a.on("ce/task", func(w http.ResponseWriter, _ url.Values) {
					reply(w, map[string]any{"task": map[string]string{"status": "IN_PROGRESS"}})
				})
			},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if name == "task pending" {
				taskTimeout = 20 * time.Millisecond
			}
			api := newSonarAPI(t, true)
			if c.api != nil {
				c.api(api)
			}
			e := changedEnv(t)
			fn := scannerOK(t, e, 0)
			if c.exec != nil {
				fn = c.exec(e)
			}
			fakeExec(t, fn)
			if _, _, err := runSonar(context.Background(), e); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestRunSonarCacheDir(t *testing.T) {
	newSonarAPI(t, true)
	e := changedEnv(t)
	fakeExec(t, scannerOK(t, e, 0))
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CACHE_HOME", blocker)
	if _, _, err := runSonar(context.Background(), e); err == nil {
		t.Error("no error")
	}
}

func TestWaitTaskCancelled(t *testing.T) {
	fastTasks(t)
	taskPoll = time.Hour
	api := newSonarAPI(t, true)
	api.on("ce/task", func(w http.ResponseWriter, _ url.Values) {
		reply(w, map[string]any{"task": map[string]string{"status": "PENDING"}})
	})
	f := filepath.Join(t.TempDir(), "report-task.txt")
	if err := os.WriteFile(f, []byte("ceTaskId=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for api.hit("ce/task") == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	if err := waitTask(ctx, f); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestTestModule(t *testing.T) {
	ctx := context.Background()
	e := changedEnv(t)
	fakeExec(t, func(call) (execx.Result, error) { return execx.Result{}, errBoom })
	if testModule(ctx, e, 0, ".") {
		t.Error("exec failure passed")
	}
	fakeExec(t, func(call) (execx.Result, error) { return ok() })
	e.Work = filepath.Join(t.TempDir(), "gone")
	if testModule(ctx, e, 0, ".") {
		t.Error("unwritable report passed")
	}
	e.NoTests = true
	if !testModule(ctx, e, 0, ".") {
		t.Error("--no-tests failed")
	}
	e.Repo.Kinds = map[repo.Kind]bool{}
	if goTests(ctx, e) != "" {
		t.Error("tests ran without Go")
	}
}

func TestCoverageLabel(t *testing.T) {
	e := changedEnv(t)
	for _, c := range []struct {
		full, noTests, goRepo, report bool
		want                          string
	}{
		{goRepo: false, want: "not measured (only Go tests are run)"},
		{goRepo: true, noTests: true, want: "not measured (tests not run)"},
		{goRepo: true, full: true, want: "80%"},
		{goRepo: true, want: "not measured (no Go package changed)"},
		{goRepo: true, report: true, want: "80% (changed packages only)"},
	} {
		e.Full, e.NoTests = c.full, c.noTests
		e.Repo.Kinds = map[repo.Kind]bool{repo.Go: c.goRepo}
		_ = os.Remove(e.file(coverageFile(0)))
		if c.report {
			if err := os.WriteFile(e.file(coverageFile(0)), []byte("mode: set\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got := coverageLabel(e, "80%"); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

func TestTestGlobs(t *testing.T) {
	r := &repo.Repo{Kinds: map[repo.Kind]bool{repo.Python: true}}
	if g := testGlobs(r); len(g) != 4 {
		t.Errorf("python globs = %v", g)
	}
	r.Kinds = map[repo.Kind]bool{}
	if g := testGlobs(r); len(g) != 1 || g[0] != "**/*_test.*" {
		t.Errorf("default globs = %v", g)
	}
}

func TestSonarScannerFreezes(t *testing.T) {
	limit := scanTimeout
	scanTimeout = 20 * time.Millisecond
	t.Cleanup(func() { scanTimeout = limit })
	newSonarAPI(t, true)
	e := newEnv(t, true)
	e.NoTests = true
	run := execx.Run
	t.Cleanup(func() { execx.Run = run })
	var name, removed string
	execx.Run = func(ctx context.Context, _, _ string, args ...string) (execx.Result, error) {
		if i := slices.Index(args, "--name"); i >= 0 {
			name = args[i+1]
			<-ctx.Done()
			return execx.Result{Code: -1}, nil
		}
		if args[0] == "rm" && ctx.Err() == nil {
			removed = args[len(args)-1]
		}
		return execx.Result{}, nil
	}
	if _, _, err := runSonar(context.Background(), e); err == nil || !strings.Contains(err.Error(), "run the scan again") {
		t.Errorf("error = %v", err)
	}
	if name == "" || removed != name {
		t.Errorf("started %q, removed %q", name, removed)
	}
}

func TestJavaScannerArgs(t *testing.T) {
	e := newEnv(t, true)
	e.Repo.Kinds[repo.Java] = true
	e.Repo.JavaModules = []string{".", "api", "not-built"}
	for _, d := range []string{"target/classes", "api/build/classes/java/main"} {
		if err := os.MkdirAll(filepath.Join(e.Repo.Root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	args := strings.Join(scannerArgs(e, "k", "/h", sonarFilters{}), " ")
	for _, want := range []string{"-Dsonar.java.binaries=target/classes,api/build/classes/java/main", "**/src/test/**"} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %s in %s", want, args)
		}
	}
}
