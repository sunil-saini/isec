package findings

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestUpgrade(t *testing.T) {
	for _, c := range []struct {
		installed, want string
		fixes           []string
	}{
		{"10.3.0", "13.0.0", []string{"13.0.0", "12.3.0"}},
		{"4.1.91.Final", "4.1.136.Final", []string{"4.1.132.Final, 4.2.10.Final", "4.2.16.Final, 4.1.136.Final"}},
		{"2.17.0", "2.21.4", []string{"2.18.8, 2.21.4", "2.19.0"}},
		{"2.12.1", "2.16.1", []string{"3.0.10, 2.15.0", "3.0.13, 2.16.1"}},
		{"5.3.23", "6.2.0", []string{"5.3.26, 6.0.7", "6.2.0"}},
		{"1.38.0-r9", "1.38.0-r11", []string{"1.38.0-r10", "1.38.0-r11"}},
		{"v0.1.0", "0.38.0", []string{"0.7.0", "0.38.0", ""}},
		{"1.0", "", []string{""}},
	} {
		var fs []Finding
		for _, f := range c.fixes {
			fs = append(fs, Finding{Version: c.installed, Fixed: f})
		}
		if got := upgrade(fs); got != c.want {
			t.Errorf("%s with %q: got %q, want %q", c.installed, c.fixes, got, c.want)
		}
	}
	for _, c := range [][2]string{{"1.0-rc1", "1.0"}, {"1.0", "1.0.1"}, {"1.9", "1.10"}, {"1.0a", "1.0.1"}, {"1.0-alpha", "1.0-beta"}} {
		if compareVersions(c[0], c[1]) >= 0 || compareVersions(c[1], c[0]) <= 0 {
			t.Errorf("%s should come before %s", c[0], c[1])
		}
	}
}

func TestShortMessage(t *testing.T) {
	for msg, want := range map[string]string{
		"Pillow is a Python imaging library. Prior to 13.0.0, the decoder overflows.": "The decoder overflows.",
		"org.x/pillow: Pillow: Bad thing":                                             "Bad thing",
		"[not called] pillow: bad: thing":                                             "[not called] Bad: thing",
		"":                                                                            "",
	} {
		if got := shortMessage(Finding{Package: "org.x:pillow", Message: msg}); got != want {
			t.Errorf("%q: got %q", msg, got)
		}
	}
}

func TestPackageBlock(t *testing.T) {
	r := &Report{}
	for i := range 6 {
		r.Findings = append(r.Findings, Finding{Tool: "trivy", Category: Vuln, Severity: High, Rule: fmt.Sprintf("CVE-%d", i), Package: "pillow",
			Version: "10.3.0", Fixed: fmt.Sprintf("12.%d", i), Target: joinTargets(ImageFrom+"api/Dockerfile", "requirements.txt"), Blocking: true})
	}
	r.Findings = append(r.Findings, Finding{Tool: "grype", Category: Vuln, Severity: Medium, Rule: "CVE-9", Package: "pillow", Version: "9.0", Blocking: true})
	var b bytes.Buffer
	r.Text(&b, false)
	for _, want := range []string{"pillow · 7 vulnerabilities · trivy+grype", "10.3.0  → 12.5  in requirements.txt, image from api/Dockerfile", "9.0     no fix yet", "CVE-2", "… and 4 more", "--all or the saved report"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &b)
		}
	}
	if strings.Contains(b.String(), "CVE-3") {
		t.Errorf("not shortened:\n%s", &b)
	}
	b.Reset()
	r.Text(&b, true)
	if !strings.Contains(b.String(), "CVE-9") || strings.Contains(b.String(), "more") {
		t.Errorf("--all:\n%s", &b)
	}
}

func TestRuleBlock(t *testing.T) {
	r := &Report{}
	for i := range 8 {
		f := Finding{Tool: "sonar", Category: Code, Severity: Low, Rule: "java:S115", File: fmt.Sprintf("F%d.java", i), Message: fmt.Sprintf("Rename C%d", i), Blocking: true}
		s := Finding{Tool: "gitleaks", Category: Secret, Severity: Critical, Rule: "key", File: fmt.Sprintf("s%d", i), Message: "A key", Blocking: true}
		r.Findings = append(r.Findings, f, s)
	}
	var b bytes.Buffer
	r.Text(&b, false)
	out := b.String()
	if strings.Count(out, "java:S115") != 1 || !strings.Contains(out, "Rename C4") || strings.Contains(out, "F5.java") || !strings.Contains(out, "… and 3 more") {
		t.Errorf("rule:\n%s", out)
	}
	if strings.Count(out, "A key") != 1 || !strings.Contains(out, "s7") {
		t.Errorf("secrets must never be shortened:\n%s", out)
	}
}
