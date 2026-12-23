package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
)

func TestDowngradeUncalled(t *testing.T) {
	ran := map[string]findings.Status{"govulncheck": {State: findings.Ran}}
	fs := []findings.Finding{
		{Tool: "govulncheck", Rule: "GO-1", Aliases: []string{"CVE-1"}},
		{Tool: "trivy", Category: findings.Vuln, Rule: "CVE-1", Target: "go.mod", Blocking: true},
		{Tool: "trivy", Category: findings.Vuln, Rule: "CVE-2", Target: "go.mod", Blocking: true},
		{Tool: "trivy", Category: findings.Vuln, Rule: "CVE-3", Target: "img", Blocking: true},
		{Tool: "trivy", Category: findings.Vuln, Rule: "CVE-4", Target: "not/read/go.mod", Blocking: true},
		{Tool: "grype", Category: findings.Vuln, Rule: "GHSA-5", Target: "go.mod", Blocking: true, Malicious: true},
	}
	modules := []string{"."}
	note := downgradeUncalled(ran, fs, modules)
	if !strings.HasPrefix(note, "1 Go module vuln not blocking") || !fs[1].Blocking || fs[2].Blocking || !fs[3].Blocking || !fs[4].Blocking || !fs[5].Blocking {
		t.Errorf("note %q, %+v", note, fs)
	}
	if downgradeUncalled(ran, fs[:2], modules) != "" || downgradeUncalled(map[string]findings.Status{}, fs, modules) != "" {
		t.Error("note without downgrades")
	}
}

func TestScanNotesUncalledVulns(t *testing.T) {
	root := newRepo(t)
	fakeExec(t)
	useRunners(t,
		fakeRunner("govulncheck"),
		fakeRunner("trivy-fs", findings.Finding{Tool: "trivy", Category: findings.Vuln, Severity: findings.High, Rule: "CVE-9", Package: "x/net", Version: "1", Fixed: "2", Target: "go.mod"}),
	)
	code, out, _ := scanIn(t, root, "--full")
	if code != 0 || !strings.Contains(out, "1 Go module vuln not blocking") {
		t.Errorf("code %d:\n%s", code, out)
	}
}

func TestPartialRunKeepsFullReport(t *testing.T) {
	root := newRepo(t)
	fakeExec(t)
	useRunners(t, fakeRunner("sonar"), fakeRunner("gitleaks"))
	saved := func(args ...string) (string, findings.Report) {
		_, out, _ := scanIn(t, root, append(args, "--full", "--json")...)
		var printed, file findings.Report
		if err := json.Unmarshal([]byte(out), &printed); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(printed.Saved)
		if err != nil || json.Unmarshal(b, &file) != nil || file.Saved != printed.Saved {
			t.Fatalf("saved report: %v\n%s", err, b)
		}
		return printed.Saved, file
	}
	full, _ := saved()
	partial, rep := saved("--only", "sonar")
	b, _ := os.ReadFile(full)
	if full == partial || len(rep.Tools) != 1 || !strings.Contains(string(b), "gitleaks") {
		t.Errorf("full %s, partial %s:\n%s", full, partial, b)
	}
}

func TestScopeMarksNewDependencies(t *testing.T) {
	root := newRepo(t)
	put(t, root, "requirements.txt", "old==1.0\nPy_Thing==2.0\n")
	r, err := repo.Open(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	r.Changed = map[string][]repo.Span{"requirements.txt": {{From: 2, To: 2}}}
	vuln := func(pkg, version, target string) findings.Finding {
		return findings.Finding{Category: findings.Vuln, Package: pkg, Version: version, Target: target}
	}
	in := []findings.Finding{vuln("py-thing", "2.0", "requirements.txt"), vuln("old", "1.0", "requirements.txt"), vuln("py-thing", "2.0", "isec/x:local")}
	got := scope(r, false, in)
	if len(got) != 3 || !got[0].Changed || got[1].Changed || got[2].Changed {
		t.Errorf("%+v", got)
	}
}

func TestProjectWideIssues(t *testing.T) {
	root := newRepo(t)
	fakeExec(t)
	useRunners(t, fakeRunner("sonar", findings.Finding{Tool: "sonar", Category: findings.Code, Severity: findings.Low, Rule: "java:S120", Message: "Rename package"}))
	if code, out, _ := scanIn(t, root, "--base", "main"); code != 0 || !strings.Contains(out, "1 SonarQube issue about the whole project not shown") {
		t.Errorf("branch: code %d:\n%s", code, out)
	}
	if code, out, _ := scanIn(t, root, "--full"); code != 1 || !strings.Contains(out, "whole project") || strings.Contains(out, "not shown") {
		t.Errorf("full: code %d:\n%s", code, out)
	}
}
