package runners

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/paths"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/sonar"
	"github.com/sunil-saini/isec/internal/tools"
)

func TestRegistry(t *testing.T) {
	var names []string
	for _, r := range All() {
		names = append(names, r.Name)
	}
	if strings.Join(names, ",") != "gitleaks,sonar,trivy-fs,grype-fs,zizmor,govulncheck,trivy-image,grype" {
		t.Errorf("All = %v", names)
	}
	if len(Images()) != 6 {
		t.Errorf("Images = %v", Images())
	}
}

func TestSkips(t *testing.T) {
	e := newEnv(t, true)
	if needDocker(e) != "" || needImage(e) != "" || Govulncheck.Skip(e) != "" {
		t.Error("skipped with docker, image and go.mod")
	}
	if Zizmor.Skip(e) != "" || Zizmor.Skip(&Env{Repo: &repo.Repo{}, Docker: true}) == "" {
		t.Error("zizmor should run only with a workflow")
	}
	e.Images = nil
	if needImage(e) == "" {
		t.Error("ran without an image")
	}
	e.Docker = false
	if needDocker(e) == "" || needImage(e) == "" {
		t.Error("ran without docker")
	}
	e.Repo.Kinds = map[repo.Kind]bool{}
	if Govulncheck.Skip(e) == "" {
		t.Error("govulncheck ran without go.mod")
	}
}

func TestReadJSON(t *testing.T) {
	var v any
	if err := readJSON(filepath.Join(t.TempDir(), "none.json"), "x", &v); err == nil {
		t.Error("missing file: no error")
	}
}

func TestContainer(t *testing.T) {
	e := newEnv(t, true)
	inspect := 1
	f := fakeExec(t, func(c call) (execx.Result, error) {
		switch {
		case c.has("inspect"):
			return execx.Result{Code: inspect}, nil
		case c.has("pull"):
			return execx.Result{}, nil
		}
		if c.tool() == tools.Trivy && (!c.has("GIT_CONFIG_VALUE_0=*") || !c.has("A=1") || c.after("-w") != e.Repo.Root) {
			t.Errorf("run args = %v", c.args)
		}
		return execx.Result{Stdout: []byte("hi")}, nil
	})
	for range 2 {
		res, err := container(context.Background(), e, tools.Trivy, "trivy", []string{"-e", "A=1"}, "version")
		if err != nil || string(res.Stdout) != "hi" {
			t.Fatalf("%v %v", res, err)
		}
	}
	if f.count("docker") != 2 || f.count(tools.Trivy) != 2 {
		t.Errorf("want one inspect, one pull, then two runs; got %v", f.calls)
	}
	inspect = 0
	pulled = map[string]bool{}
	if _, err := container(context.Background(), e, tools.Grype, "grype", nil); err != nil {
		t.Fatal(err)
	}
}

func TestRepoMountsGitDir(t *testing.T) {
	e := newEnv(t, true)
	e.Repo.GitDir = "/main/.git"
	for name, args := range map[string][]string{"container": repoMounts(e), "sonar": scannerArgs(e, "k", "/h", sonarFilters{})} {
		if !slices.Contains(args, "/main/.git:/main/.git:ro") || !slices.Contains(args, e.Repo.Root+":"+e.Repo.Root+":ro") {
			t.Errorf("%s: not mounted read-only: %v", name, args)
		}
	}
}

func TestContainerFailures(t *testing.T) {
	e := newEnv(t, true)
	for name, fn := range map[string]func(c call) (execx.Result, error){
		"pull exit": func(c call) (execx.Result, error) { return execx.Result{Code: 1, Stderr: []byte("denied")}, nil },
		"pull exec": func(c call) (execx.Result, error) {
			if c.has("inspect") {
				return execx.Result{Code: 1}, nil
			}
			return execx.Result{}, errBoom
		},
	} {
		fakeExec(t, fn)
		if _, err := container(context.Background(), e, tools.Trivy, "trivy", nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	fakeExec(t, func(call) (execx.Result, error) { return ok() })
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CACHE_HOME", blocker)
	if _, err := container(context.Background(), e, tools.Trivy, "trivy", nil); err == nil {
		t.Error("cache dir under a file: no error")
	}
}

// failsCleanly checks that run reports an error when the scanner exits 1, can't start, or writes no report.
func failsCleanly(t *testing.T, img string, run func(context.Context, *Env) ([]findings.Finding, string, error)) {
	t.Helper()
	for name, fn := range map[string]func() (execx.Result, error){
		"exit":   func() (execx.Result, error) { return execx.Result{Code: 1}, nil },
		"docker": func() (execx.Result, error) { return execx.Result{}, errBoom },
		"report": ok,
	} {
		fakeExec(t, func(c call) (execx.Result, error) {
			if c.tool() == img {
				return fn()
			}
			return ok()
		})
		if _, _, err := run(context.Background(), newEnv(t, true)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// gitleaksMode names the scan a gitleaks call runs; --pre-commit comes last because --staged goes with it.
func gitleaksMode(c call) string {
	for _, k := range []string{"--log-opts=origin/main..HEAD", "--staged", "dir"} {
		if c.has(k) {
			return k
		}
	}
	return "--pre-commit"
}

func TestGitleaks(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, false)
	leakIn := map[string][]leak{
		"--log-opts=origin/main..HEAD": {{RuleID: "aws", Description: "AWS key", File: "a.go", StartLine: 3, Commit: "abcdef123456"}},
		"--staged":                     {{RuleID: "aws", Description: "AWS key", File: "a.go", StartLine: 3, Commit: "abcdef123456"}},
		"--pre-commit":                 {{RuleID: "gh", Description: "token", File: "b.go", StartLine: 1}},
		"dir":                          {{RuleID: "x", File: "./new.env", StartLine: 1}, {RuleID: "x", File: "tracked.go", StartLine: 1}},
	}
	f := fakeExec(t, func(c call) (execx.Result, error) {
		if c.name == "git" {
			return execx.Result{Stdout: []byte("new.env\x00")}, nil
		}
		if c.tool() != tools.Gitleaks {
			return ok()
		}
		writeJSON(t, c.after("--report-path"), leakIn[gitleaksMode(c)])
		return ok()
	})
	fs, _, err := runGitleaks(ctx, e)
	if err != nil {
		t.Fatal(err)
	}
	if f.count(tools.Gitleaks) != 4 || len(fs) != 3 {
		t.Fatalf("scans %d, findings %+v", f.count(tools.Gitleaks), fs)
	}
	if fs[0].Message != "AWS key (commit abcdef1)" || !fs[0].Changed || fs[2].File != "./new.env" {
		t.Errorf("findings = %+v", fs)
	}

	e.Full = true
	f = fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() == tools.Gitleaks {
			writeJSON(t, c.after("--report-path"), []leak{})
		}
		return ok()
	})
	if fs, _, err := runGitleaks(ctx, e); err != nil || len(fs) != 0 || f.count(tools.Gitleaks) != 1 {
		t.Errorf("full: %v %v %d", fs, err, f.count(tools.Gitleaks))
	}
}

func TestPlainFolder(t *testing.T) {
	e := newEnv(t, true)
	e.Repo.NoGit = true
	f := fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() == tools.Gitleaks {
			writeJSON(t, c.after("--report-path"), []leak{{RuleID: "x", File: ".env", StartLine: 1}})
		}
		return ok()
	})
	fs, _, err := runGitleaks(context.Background(), e)
	if err != nil || len(fs) != 1 || f.count(tools.Gitleaks) != 1 || f.count("git") != 0 {
		t.Errorf("%v %v %v", fs, err, f.calls)
	}
	if args := scannerArgs(e, "k", "/h", sonarFilters{}); !slices.Contains(args, "-Dsonar.scm.disabled=true") {
		t.Errorf("sonar expects git: %v", args)
	}
}

// gitleaksDoes answers every other command with success.
func gitleaksDoes(fn func(c call) (execx.Result, error)) func(c call) (execx.Result, error) {
	return func(c call) (execx.Result, error) {
		if c.tool() == tools.Gitleaks {
			return fn(c)
		}
		return ok()
	}
}

func TestGitleaksFailures(t *testing.T) {
	ctx := context.Background()
	for name, fn := range map[string]func(c call) (execx.Result, error){
		"ls-files": func(c call) (execx.Result, error) {
			if c.name == "git" {
				return execx.Result{}, errBoom
			}
			return ok()
		},
		"exit code": gitleaksDoes(func(call) (execx.Result, error) {
			return execx.Result{Code: 2, Stderr: []byte("bad flag")}, nil
		}),
		"unreadable history": gitleaksDoes(func(c call) (execx.Result, error) {
			writeJSON(t, c.after("--report-path"), []leak{})
			return execx.Result{Stderr: []byte("ERR [git] fatal: not a git repository")}, nil
		}),
		"bad report": gitleaksDoes(func(c call) (execx.Result, error) {
			_ = os.WriteFile(c.after("--report-path"), []byte("{"), 0o644)
			return ok()
		}),
		"docker": gitleaksDoes(func(call) (execx.Result, error) { return execx.Result{}, errBoom }),
	} {
		fakeExec(t, fn)
		if _, _, err := runGitleaks(ctx, newEnv(t, false)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestGrype(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, true)
	fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() == tools.Grype && !c.has("update") {
			if !c.has("docker-archive:/w/image.tar") || !c.has("GRYPE_DB_UPDATE_URL=https://grype.anchore.io/databases") {
				t.Errorf("args = %v", c.args)
			}
			writeJSON(t, c.after("--file"), map[string]any{"matches": []any{
				map[string]any{"vulnerability": map[string]any{"id": "CVE-1", "severity": "High", "fix": map[string]any{"state": "fixed", "versions": []string{"2"}}},
					"artifact": map[string]any{"name": "busybox", "version": "1"}},
				map[string]any{"vulnerability": map[string]any{"id": "CVE-2", "severity": "Low", "fix": map[string]any{"state": "not-fixed"}},
					"artifact": map[string]any{"name": "zlib", "version": "1"}},
			}})
		}
		return ok()
	})
	fs, _, err := Grype.Run(ctx, e)
	if err != nil || len(fs) != 2 || fs[0].Fixed != "2" || fs[1].Fixed != "" || fs[0].Target != "img:local" || fs[0].Severity != findings.High {
		t.Fatalf("%+v %v", fs, err)
	}
	failsCleanly(t, tools.Grype, Grype.Run)
	failsCleanly(t, tools.Grype, GrypeFS.Run)
}

func TestGrypeFS(t *testing.T) {
	match := func(id, title, cwe, name, purl, path string) map[string]any {
		return map[string]any{"vulnerability": map[string]any{"id": id, "severity": "Critical", "description": title, "cwes": []any{map[string]string{"cwe": cwe}}},
			"artifact": map[string]any{"name": name, "version": "1", "purl": purl, "locations": []any{map[string]string{"path": path}}}}
	}
	fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() == tools.Grype && !c.has("update") {
			writeJSON(t, c.after("--file"), map[string]any{"matches": []any{
				match("GHSA-1", "Malware in chalk", "", "chalk", "pkg:npm/chalk@1", "/web/package-lock.json"),
				match("GHSA-2", "debug contains malware", "CWE-506", "debug", "pkg:npm/debug@1", "/web/package-lock.json"),
				match("GHSA-3", "Lets attackers run malicious code in the browser", "", "core", "pkg:maven/org.x/core@1", "/pom.xml"),
				match("GHSA-4", "", "", "stdlib", "pkg:golang/stdlib@1", "/bin/tool"),
			}})
		}
		return ok()
	})
	fs, _, err := GrypeFS.Run(context.Background(), newEnv(t, true))
	if err != nil || len(fs) != 3 {
		t.Fatalf("%+v %v", fs, err)
	}
	if !fs[0].Malicious || fs[0].Target != "web/package-lock.json" || !fs[1].Malicious || fs[2].Malicious || fs[2].Package != "org.x:core" {
		t.Errorf("%+v", fs)
	}
}

// TestScansAreSandboxed: a container gets the repo or a network, never both, and nothing
// but git touches the repo outside a container.
func TestScansAreSandboxed(t *testing.T) {
	fastTasks(t)
	newSonarAPI(t, true)
	fakeVulnDB(t)
	e := newEnv(t, true)
	e.Repo.Kinds[repo.Java] = true
	f := fakeExec(t, scannerOK(t, e, 0))
	for _, r := range All() {
		_, _, _ = r.Run(context.Background(), e)
	}
	scanned := map[string]bool{}
	for _, c := range f.calls {
		switch {
		case c.name == "docker" && c.args[0] == "run" && c.sees(e):
			scanned[c.tool()] = true
			checkSandbox(t, e, c)
		case c.name != "docker" && c.name != "git" && strings.HasPrefix(c.dir, e.Repo.Root):
			t.Errorf("runs in the repo outside a container: %s %v", c.name, c.args)
		}
	}
	for _, img := range Images() {
		if !scanned[img] {
			t.Errorf("not checked: %s", img)
		}
	}
}

// sees: the container is given the repo, its reports or its image.
func (c call) sees(e *Env) bool {
	line := strings.Join(c.args, " ")
	return slices.ContainsFunc([]string{e.Repo.Root, e.Work, e.Images[0].Tar}, func(p string) bool { return strings.Contains(line, p) })
}

func checkSandbox(t *testing.T, e *Env, c call) {
	t.Helper()
	if network := c.after("--network"); network != "none" && network != sonar.Network {
		t.Errorf("has the repo and a network: %v", c.args)
	}
	if !c.has(e.Repo.Root + ":" + e.Repo.Root + ":ro") {
		t.Errorf("can change the repo: %v", c.args)
	}
}

func fakeVulnDB(t *testing.T) {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("index/modules.json")
	_, _ = w.Write([]byte("[]"))
	_ = z.Close()
	serveVulnDB(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(b.Bytes()) })
}

func serveVulnDB(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	old := vulnDBURL
	vulnDBURL = srv.URL
	t.Cleanup(func() { vulnDBURL = old; srv.Close() })
}

func TestVulnDB(t *testing.T) {
	ctx := context.Background()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	for name, h := range map[string]http.HandlerFunc{
		"status":  func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusBadGateway) },
		"not zip": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello")) },
	} {
		serveVulnDB(t, h)
		if _, err := vulnDB(ctx); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	fakeVulnDB(t)
	stale := filepath.Join(paths.Cache(), "go", "db", "2020-01-01")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := vulnDB(ctx)
	if err != nil || exists(stale) {
		t.Fatalf("%v, old copy kept: %v", err, exists(stale))
	}
	vulnDBURL = "http://127.0.0.1:1"
	if again, err := vulnDB(ctx); err != nil || again != first {
		t.Errorf("downloaded twice in a day: %q %v", again, err)
	}
}

func trivyResults() map[string]any {
	return map[string]any{"Results": []any{
		map[string]any{"Target": "go.mod", "Vulnerabilities": []any{
			map[string]any{"VulnerabilityID": "CVE-1", "PkgName": "x/net", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"}}},
		map[string]any{"Target": "Dockerfile", "Misconfigurations": []any{
			map[string]any{"ID": "DS-1", "Title": "t", "Message": "m", "Severity": "HIGH", "Status": "FAIL", "CauseMetadata": map[string]int{"StartLine": 4}},
			map[string]any{"ID": "DS-2", "Severity": "HIGH", "Status": "PASS"}}},
		map[string]any{"Target": "/app/.env", "Secrets": []any{map[string]any{"RuleID": "aws", "Title": "key", "Severity": "CRITICAL", "StartLine": 1}}},
	}}
}

func TestTrivy(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, true)
	if err := os.WriteFile(filepath.Join(e.Repo.Root, ".trivyignore"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() == tools.Trivy && c.has("--offline-scan") {
			if c.after("--ignorefile") != ".trivyignore" || c.after("--config") != "/dev/null" {
				t.Errorf("args = %v", c.args)
			}
			writeJSON(t, c.after("--output"), trivyResults())
		}
		return ok()
	})
	fs, _, err := TrivyFS.Run(ctx, e)
	if err != nil || len(fs) != 3 {
		t.Fatalf("fs: %+v %v", fs, err)
	}
	if fs[0].Target != "go.mod" || fs[1].File != "Dockerfile" || fs[1].Line != 4 || fs[1].Target != "" || fs[2].Category != findings.Secret {
		t.Errorf("fs findings = %+v", fs)
	}
	fs, _, err = TrivyImage.Run(ctx, e)
	if err != nil || len(fs) != 3 || fs[0].Target != "img:local" || fs[1].Target != "img:local" {
		t.Fatalf("image: %+v %v", fs, err)
	}
	if ignoreFile(t.TempDir()) != nil {
		t.Error("ignorefile without one")
	}
	failsCleanly(t, tools.Trivy, TrivyFS.Run)
}

func TestGovulncheckRun(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, true)
	e.Repo.GoModules = []string{".", "tools", "broken"}
	stream := `{"osv":{"id":"GO-1","summary":"s"}}
{"finding":{"osv":"GO-1","trace":[{"module":"stdlib","version":"v1.27.3","function":"Parse"}]}}
{"finding":{"osv":"GO-1","trace":[{"module":"example.com/m","version":"v1.0.0","function":"Parse"}]}}
`
	fakeVulnDB(t)
	fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() != tools.Go || c.has("install") {
			return ok()
		}
		switch filepath.Base(lastAfter(c, "-w")) {
		case "tools":
			return execx.Result{Code: 3, Stdout: []byte(stream)}, nil
		case "broken":
			return execx.Result{Stdout: []byte("{")}, nil
		}
		return execx.Result{}, nil
	})
	fs, _, err := runGovulncheck(ctx, e)
	if len(fs) != 1 || fs[0].Package != "example.com/m" || fs[0].Target != filepath.Join("tools", "go.mod") {
		t.Errorf("findings = %+v", fs)
	}
	if err == nil || !strings.Contains(err.Error(), "broken") {
		t.Errorf("err = %v", err)
	}
	fakeExec(t, func(call) (execx.Result, error) { return execx.Result{Code: 1}, nil })
	if _, _, err := runGovulncheck(ctx, e); err == nil {
		t.Error("failing run without findings: no error")
	}
	fakeExec(t, func(call) (execx.Result, error) { return execx.Result{}, errBoom })
	if _, _, err := runGovulncheck(ctx, e); err == nil {
		t.Error("exec failure: no error")
	}
}

func TestGovulncheckHints(t *testing.T) {
	fakeVulnDB(t)
	e := newEnv(t, true)
	for stderr, want := range map[string]string{
		"module lookup disabled by GOPROXY=off":                                            "go mod download",
		"go.mod requires go >= 1.99 (running go 1.27.5; GOTOOLCHAIN=local)":                "upgrade isec",
		"errors:\n\nmain.go:2:8: missing go.sum entry\n\nFor details, see\nhttps://go.dev": ": main.go:2:8: missing go.sum entry",
	} {
		fakeExec(t, func(c call) (execx.Result, error) {
			if c.has("install") || c.tool() != tools.Go {
				return ok()
			}
			return execx.Result{Code: 1, Stderr: []byte(stderr)}, nil
		})
		if _, _, err := runGovulncheck(context.Background(), e); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", stderr, err)
		}
	}
}

// lastAfter: docker uses the last of a repeated flag.
func lastAfter(c call, flag string) string {
	v := ""
	for i, a := range c.args[:len(c.args)-1] {
		if a == flag {
			v = c.args[i+1]
		}
	}
	return v
}

func TestTrivyMaven(t *testing.T) {
	e := newEnv(t, true)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	if mavenCache(e) != nil {
		t.Error("mounted ~/.m2 without a Java project")
	}
	e.Repo.Kinds[repo.Java] = true
	if mavenCache(e) != nil {
		t.Error("mounted a missing ~/.m2")
	}
	m2 := filepath.Join(home, ".m2", "repository")
	if err := os.MkdirAll(m2, 0o755); err != nil {
		t.Fatal(err)
	}
	m2, _ = filepath.EvalSymlinks(m2)
	log := ""
	fakeExec(t, func(c call) (execx.Result, error) {
		if c.tool() != tools.Trivy || !c.has("--offline-scan") {
			return ok()
		}
		if !c.has(m2 + ":/cache/home/.m2/repository:ro") {
			t.Errorf("args = %v", c.args)
		}
		writeJSON(t, c.after("--output"), trivyResults())
		return execx.Result{Stderr: []byte(log)}, nil
	})
	resolving := "DEBUG	[pom] Resolving...	group_id=\"a\"\n"
	missing := "DEBUG	[pom] Repository error	err=\"a:b:1 was not found in local/remote repositories\"\n"
	for _, c := range []struct {
		log, note string
		fails     bool
	}{
		{resolving, "", false},
		{strings.Repeat(resolving, 9) + missing + missing, "1 Maven package not in ~/.m2", false},
		{resolving + missing, "", true},
	} {
		log = c.log
		fs, note, err := TrivyFS.Run(context.Background(), e)
		if len(fs) != 3 || !strings.HasPrefix(note, c.note) || c.note == "" && note != "" || (err != nil) != c.fails {
			t.Errorf("%q: %d findings, %q, %v", c.log, len(fs), note, err)
		}
	}
}

func TestTrivyJavaDB(t *testing.T) {
	have := false
	f := fakeExec(t, func(c call) (execx.Result, error) {
		if c.has("--download-java-db-only") {
			have = true
		}
		if c.has("--offline-scan") {
			if !have {
				return execx.Result{Code: 1, Stderr: []byte("FATAL Unable to initialize the Java DB")}, nil
			}
			writeJSON(t, c.after("--output"), trivyResults())
		}
		return ok()
	})
	if fs, _, err := TrivyImage.Run(context.Background(), newEnv(t, true)); err != nil || len(fs) != 3 || f.count(tools.Trivy) != 4 {
		t.Errorf("%d findings, %v, %d runs", len(fs), err, f.count(tools.Trivy))
	}
}
