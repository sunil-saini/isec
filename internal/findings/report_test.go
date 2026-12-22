package findings

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestLocation(t *testing.T) {
	for _, c := range []struct {
		f    Finding
		want string
	}{
		{Finding{File: "a.go", Line: 3}, "a.go:3"},
		{Finding{File: "a.go"}, "a.go"},
		{Finding{Package: "p", Version: "1"}, "p@1"},
		{Finding{Package: "p", Version: "1", Fixed: "2"}, "p@1 → 2"},
		{Finding{Target: "img"}, "img"},
	} {
		if got := c.f.Location(); got != c.want {
			t.Errorf("Location = %q, want %q", got, c.want)
		}
	}
}

func TestAdvisoryNeverBlocks(t *testing.T) {
	f := Finding{Category: Secret, Advisory: true, Blocking: true}
	f.Gate()
	if f.Blocking {
		t.Error("advisory finding blocks")
	}
}

func TestDedupeKeepsExistingFix(t *testing.T) {
	out := Dedupe([]Finding{
		{Tool: "trivy", Category: Vuln, Rule: "CVE-1", Severity: High, Fixed: "2", Sources: []string{"trivy-image"}},
		{Tool: "trivy", Category: Vuln, Rule: "CVE-1", Severity: Low, Sources: []string{"trivy-image"}},
	})
	if len(out) != 1 || out[0].Tool != "trivy" || out[0].Severity != High || out[0].Fixed != "2" || len(out[0].Sources) != 1 {
		t.Errorf("got %+v", out)
	}
}

func TestSort(t *testing.T) {
	fs := []Finding{
		{Tool: "b", Severity: Low},
		{Tool: "a", Severity: Low, Blocking: true},
		{Tool: "c", Severity: Critical},
		{Tool: "a", Severity: Low},
		{Tool: "z", Severity: Medium, Blocking: true},
	}
	Sort(fs)
	var got []string
	for _, f := range fs {
		got = append(got, f.Tool)
	}
	if strings.Join(got, ",") != "z,a,c,a,b" {
		t.Errorf("order = %v", got)
	}
}

func sample() *Report {
	return &Report{
		Repo: "r", Kinds: []string{"go"}, Mode: ModeChanged, Base: "origin/main",
		Tools: []Status{
			{Tool: "sonar", State: Ran, Count: 2, Blocked: 1, Detail: "gate OK"},
			{Tool: "grype", State: Skipped, Detail: "no image"},
			{Tool: "trivy", State: Errored, Detail: "boom"},
		},
		Findings: []Finding{
			{Tool: "sonar", Severity: High, Rule: "go:S1", File: "a.go", Line: 1, Message: "fix   this\nnow", Blocking: true},
			{Tool: "sonar", Severity: Low, Rule: "go:S2", File: "b.go", Message: strings.Repeat("x", 200)},
		},
		Extra: []string{"a note"},
	}
}

func TestReportText(t *testing.T) {
	var b bytes.Buffer
	sample().Text(&b, false)
	out := b.String()
	for _, want := range []string{"✗ sonar  1 blocking of 2 · gate OK", "○ grype  skipped · no image", "✗ trivy  failed · boom", " HIGH      go:S1 · sonar", "fix this now", "a.go:1", "a note"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "go:S2") {
		t.Error("non-blocking finding shown without all")
	}

	b.Reset()
	sample().Text(&b, true)
	if !strings.Contains(b.String(), "go:S2") || !strings.Contains(b.String(), "Not blocking · 1") {
		t.Errorf("all=true output:\n%s", b.String())
	}

	b.Reset()
	(&Report{Repo: "r", Mode: ModeFull}).Text(&b, true)
	if strings.Contains(b.String(), "Blocking") {
		t.Errorf("empty report:\n%s", b.String())
	}
}

func TestReportCounts(t *testing.T) {
	r := sample()
	if r.Blocking() != 1 || r.Errors() != 1 {
		t.Errorf("Blocking %d, Errors %d", r.Blocking(), r.Errors())
	}
	var b bytes.Buffer
	if err := r.JSON(&b); err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.Repo != "r" || len(back.Findings) != 2 {
		t.Errorf("round trip: %v %+v", err, back)
	}
}

func TestCleanJSONHasNoNull(t *testing.T) {
	var b bytes.Buffer
	if err := (&Report{}).JSON(&b); err != nil || strings.Contains(b.String(), "null") || !strings.Contains(b.String(), `"findings": []`) {
		t.Errorf("%v\n%s", err, &b)
	}
}
