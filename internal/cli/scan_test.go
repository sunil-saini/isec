package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/runners"
)

func TestScanFull(t *testing.T) {
	root := newRepo(t)
	f := fakeExec(t)
	var seen string
	useRunners(t,
		fakeRunner("gitleaks"),
		fakeRunner("sonar", findings.Finding{Tool: "sonar", Category: findings.Code, Severity: findings.Medium, Rule: "go:S1", File: "a.go", Line: 3}),
		imageRunner("trivy-image", &seen),
	)
	code, out, log := scanIn(t, root, "--full")
	if !strings.Contains(log, "whole repo") || !strings.Contains(log, "scanners") {
		t.Errorf("banner:\n%s", log)
	}
	if code != 1 {
		t.Fatalf("code %d\n%s\n%s", code, out, log)
	}
	for _, want := range []string{"✓ docker-build  built", "✗ sonar         1 blocking of 1", "CVE-1", "go:S1", "FAIL  2 blocking findings"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	r, err := repo.Open(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if seen != "image from Dockerfile" || !f.ran("save") {
		t.Errorf("image %q, calls %v", seen, f.calls)
	}
	if !slices.ContainsFunc(f.calls, func(c []string) bool { return slices.Contains(c, "--no-cache") }) {
		t.Error("--full build used the cache")
	}
	b, err := os.ReadFile(filepath.Join(os.Getenv("XDG_CACHE_HOME"), "isec", "reports", r.ID(), "findings.json"))
	var rep findings.Report
	if err != nil || json.Unmarshal(b, &rep) != nil || len(rep.Findings) != 2 {
		t.Errorf("findings.json: %v %s", err, b)
	}
}

func TestScanPlainFolder(t *testing.T) {
	root := t.TempDir()
	put(t, root, "go.mod", "module x\n")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	fakeExec(t)
	noTests := false
	r := fakeRunner("sonar", findings.Finding{Tool: "sonar", Category: findings.Code, Rule: "go:S1", File: "a.go", Line: 3})
	run := r.Run
	r.Run = func(ctx context.Context, e *runners.Env) ([]findings.Finding, string, error) {
		noTests = e.NoTests
		return run(ctx, e)
	}
	useRunners(t, r)
	code, out, log := scanIn(t, root)
	if code != 1 || !noTests || !strings.Contains(log, "not a git repo") || !strings.Contains(out, "go:S1") {
		t.Errorf("code %d, no tests %v\n%s%s", code, noTests, log, out)
	}
}

func TestScanChanged(t *testing.T) {
	root := newRepo(t)
	f := fakeExec(t)
	var seen string
	useRunners(t,
		fakeRunner("sonar",
			findings.Finding{Tool: "sonar", Category: findings.Code, Rule: "touched", File: "a.go", Line: 2},
			findings.Finding{Tool: "sonar", Category: findings.Code, Rule: "untouched", File: "a.go", Line: 3}),
		imageRunner("grype", &seen),
	)
	code, out, _ := scanIn(t, root, "--base", "main", "--all")
	if code != 1 || !strings.Contains(out, "touched") || strings.Contains(out, "untouched") {
		t.Errorf("code %d:\n%s", code, out)
	}
	if !strings.Contains(out, "no Dockerfile or dependency change") || f.ran("build") {
		t.Errorf("image scanned without a Dockerfile change:\n%s", out)
	}

	put(t, root, "Dockerfile", "FROM alpine\n")
	code, out, _ = scanIn(t, root, "--base", "main", "--json")
	var rep findings.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != 1 || seen == "" {
		t.Fatalf("code %d, image %q, %v:\n%s", code, seen, err, out)
	}
	if slices.ContainsFunc(f.calls, func(c []string) bool { return slices.Contains(c, "--no-cache") }) {
		t.Error("changed-mode build skipped the cache")
	}
}

func TestScanStates(t *testing.T) {
	root := newRepo(t)
	fakeExec(t)
	failing := fakeRunner("trivy-fs")
	failing.Run = func(context.Context, *runners.Env) ([]findings.Finding, string, error) { return nil, "", errBoom }
	skipped := fakeRunner("gitleaks")
	skipped.Skip = func(*runners.Env) string { return "not today" }
	needsBin := fakeRunner("govulncheck")
	needsBin.Bin = "go"
	useRunners(t, skipped, failing, needsBin, fakeRunner("sonar"))

	execx.LookPath = func(string) (string, error) { return "", errBoom }
	code, out, _ := scanIn(t, root, "--full", "--skip", "sonar")
	if code != 2 || !strings.Contains(out, "✗ trivy-fs     failed") || !strings.Contains(out, "not today") ||
		!strings.Contains(out, "go not installed") || strings.Contains(out, "did sonar") || !strings.Contains(out, "1 scanner failed") {
		t.Errorf("code %d:\n%s", code, out)
	}
	code, out, _ = scanIn(t, root, "--full", "--only", "sonar")
	if code != 0 || !strings.Contains(out, "PASS  clean") || strings.Contains(out, "gitleaks") {
		t.Errorf("code %d:\n%s", code, out)
	}
}

func TestScanSetupErrors(t *testing.T) {
	root := newRepo(t)
	fakeExec(t)
	useRunners(t)
	if code, _, _ := scanIn(t, root, "--bogus"); code != 2 {
		t.Errorf("bad flag: %d", code)
	}
	if code, _, log := scanIn(t, filepath.Join(root, "nope")); code != 2 || !strings.Contains(log, "no such file") {
		t.Errorf("no folder: %d %s", code, log)
	}
	if code, _, log := scanIn(t, root); code != 2 || !strings.Contains(log, "origin/main") {
		t.Errorf("no origin: %d %s", code, log)
	}
	blocker := filepath.Join(t.TempDir(), "file")
	put(t, filepath.Dir(blocker), "file", "")
	t.Setenv("XDG_CACHE_HOME", blocker)
	if code, _, _ := scanIn(t, root, "--full"); code != 2 {
		t.Errorf("unwritable cache: %d", code)
	}
}

func TestUnchangedBranchScansEverything(t *testing.T) {
	root := newRepo(t)
	git(t, root, "commit", "-qam", "change")
	git(t, root, "update-ref", "refs/remotes/origin/main", "HEAD")
	fakeExec(t)
	useRunners(t, fakeRunner("sonar", findings.Finding{Tool: "sonar", Category: findings.Code, Rule: "old", File: "a.go", Line: 3}))
	if code, out, log := scanIn(t, root); code != 1 || !strings.Contains(out, "old") || !strings.Contains(log, "whole repo (nothing changed vs origin/main)") {
		t.Errorf("code %d:\n%s%s", code, log, out)
	}
	if code, out, _ := scanIn(t, root, "--base", "origin/main"); code != 0 {
		t.Errorf("--base: code %d:\n%s", code, out)
	}
	t.Chdir(root)
	var b bytes.Buffer
	if code := runHook(context.Background(), streams{in: strings.NewReader("refs/heads/main a refs/heads/main b\n"), out: &b, err: &b}); code != 0 {
		t.Errorf("hook: code %d:\n%s", code, &b)
	}
	put(t, root, "a.go", "package x\n")
	if _, _, log := scanIn(t, root); strings.Contains(log, "whole repo") {
		t.Errorf("changed branch scanned everything:\n%s", log)
	}
}
