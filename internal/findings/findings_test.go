package findings

import (
	"slices"
	"strings"
	"testing"
)

func TestGate(t *testing.T) {
	for _, c := range []struct {
		f    Finding
		want bool
	}{
		{Finding{Category: Secret, Severity: Low}, true},
		{Finding{Category: Code, Severity: Info}, true},
		{Finding{Category: Vuln, Severity: High, Fixed: "1.2"}, true},
		{Finding{Category: Vuln, Severity: Critical}, false},
		{Finding{Category: Vuln, Severity: Medium, Fixed: "1.2"}, false},
		{Finding{Category: Misconfig, Severity: High}, true},
		{Finding{Category: Misconfig, Severity: Medium}, false},
	} {
		c.f.Gate()
		if c.f.Blocking != c.want {
			t.Errorf("%+v: blocking = %v", c.f, c.f.Blocking)
		}
	}
}

func TestMaliciousPackageBlocks(t *testing.T) {
	f := Finding{Tool: "grype", Category: Vuln, Severity: Critical, Rule: "GHSA-1", Package: "chalk", Version: "5.6.1", Target: "package-lock.json", Malicious: true}
	f.Gate()
	if !f.Blocking {
		t.Error("no fix, so it didn't block")
	}
	var b strings.Builder
	(&Report{Findings: []Finding{f}}).Text(&b, false)
	if !strings.Contains(b.String(), "malicious package: remove it") {
		t.Error(b.String())
	}
}

func TestDedupe(t *testing.T) {
	in := []Finding{
		{Tool: "trivy", Category: Vuln, Rule: "CVE-1", Package: "p", Version: "1", Target: "img", Severity: Medium, Sources: []string{"trivy-image"}},
		{Tool: "grype", Category: Vuln, Rule: "CVE-1", Package: "p", Version: "1", Target: "img", Severity: High, Fixed: "2", Sources: []string{"grype"}},
		{Tool: "sonar", Category: Code, Rule: "go:S1", File: "a.go"},
	}
	out := Dedupe(in)
	if len(out) != 2 {
		t.Fatalf("got %d findings", len(out))
	}
	v := out[0]
	if v.Tool != "grype+trivy" || v.Severity != High || v.Fixed != "2" || !v.Blocking || len(v.Sources) != 2 {
		t.Errorf("merged = %+v", v)
	}
}

func TestDedupeAcrossDatabases(t *testing.T) {
	vuln := func(tool, target, rule string, aliases ...string) Finding {
		return Finding{Tool: tool, Category: Vuln, Severity: High, Rule: rule, Aliases: aliases, Package: "p", Version: "1", Fixed: "2", Target: target, Sources: []string{tool}}
	}
	other := vuln("trivy", "img", "CVE-1")
	other.Version = "3"
	out := JoinTargets(Dedupe([]Finding{
		vuln("trivy", "go.mod", "CVE-1"),
		vuln("trivy", "img", "CVE-1"),
		vuln("grype", "img", "GHSA-1", "CVE-1"),
		vuln("govulncheck", "go.mod", "GO-1", "CVE-1", "GHSA-1"),
		vuln("trivy", "img", "CVE-2"),
		other,
	}))
	if len(out) != 3 {
		t.Fatalf("got %+v", out)
	}
	v := out[0]
	if v.Rule != "CVE-1" || !slices.Equal(v.Aliases, []string{"GHSA-1", "GO-1"}) || v.Target != "go.mod, img" || v.Tool != "govulncheck+trivy+grype" || !v.Blocking {
		t.Errorf("merged = %+v", v)
	}
}

func TestDedupePackageSpelling(t *testing.T) {
	out := Dedupe([]Finding{
		{Tool: "trivy", Category: Vuln, Rule: "CVE-1", Package: "Typing_Extensions", Version: "1", Target: "requirements.txt"},
		{Tool: "grype", Category: Vuln, Rule: "GHSA-1", Aliases: []string{"CVE-1"}, Package: "typing-extensions", Version: "1", Target: "requirements.txt"},
	})
	if len(out) != 1 {
		t.Errorf("got %+v", out)
	}
}

func TestDedupeLinksLater(t *testing.T) {
	out := Dedupe([]Finding{
		{Tool: "a", Category: Vuln, Rule: "CVE-1"},
		{Tool: "b", Category: Vuln, Rule: "GHSA-1"},
		{Tool: "c", Category: Vuln, Rule: "GO-1", Aliases: []string{"CVE-1", "GHSA-1"}},
	})
	if len(out) != 1 || out[0].Rule != "CVE-1" {
		t.Errorf("got %+v", out)
	}
}

func TestJoinTargetsKeepsBlockingApart(t *testing.T) {
	out := JoinTargets([]Finding{
		{Category: Vuln, Rule: "CVE-1", Target: "go.mod", Severity: High, Fixed: "2"},
		{Category: Vuln, Rule: "CVE-1", Target: "tools/go.mod", Severity: High, Fixed: "2"},
		{Category: Vuln, Rule: "CVE-1", Target: "img", Severity: High, Fixed: "2", Blocking: true},
	})
	if len(out) != 2 || out[0].Blocking || !out[1].Blocking || out[0].Target != "go.mod, tools/go.mod" {
		t.Errorf("got %+v", out)
	}
}

func TestDedupeSecrets(t *testing.T) {
	leak := Finding{Tool: "gitleaks", Category: Secret, Severity: Critical, Rule: "github-pat", File: "c.yaml", Line: 1}
	sonar := Finding{Tool: "sonar", Category: Code, Severity: Critical, Rule: "secrets:S6689", File: "c.yaml", Line: 1}
	elsewhere := sonar
	elsewhere.Line = 9
	out := Dedupe([]Finding{sonar, elsewhere, leak})
	if len(out) != 2 || out[0].Category != Secret || out[0].Rule != "github-pat" || out[0].Tool != "gitleaks+sonar" || !out[0].Blocking {
		t.Errorf("got %+v", out)
	}
}

func TestParseSeverity(t *testing.T) {
	for in, want := range map[string]Severity{"BLOCKER": Critical, "High": High, "MAJOR": Medium, "Negligible": Low, "": Info} {
		if got := ParseSeverity(in); got != want {
			t.Errorf("%q → %s, want %s", in, got, want)
		}
	}
}
