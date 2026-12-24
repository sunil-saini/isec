package cli

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/runners"
	"github.com/sunil-saini/isec/internal/version"
)

func (s *session) report() *findings.Report {
	rep := &findings.Report{Version: version.Number(), Repo: s.repo.Name, Root: s.repo.Root, Kinds: s.repo.KindList(), Mode: findings.ModeFull}
	if !s.opts.full {
		rep.Mode, rep.Base = findings.ModeChanged, s.opts.base
	}
	all := findings.Dedupe(scope(s.repo, s.opts.full, s.found))
	if n := projectWide(s.found); n > 0 && !s.opts.full {
		rep.Extra = append(rep.Extra, findings.Plural(n, "SonarQube issue")+" about the whole project not shown (--full lists them)")
	}
	if note := downgradeUncalled(s.statuses, all, s.repo.GoModules); note != "" {
		rep.Extra = append(rep.Extra, note)
	}
	all = findings.JoinTargets(all)
	findings.Sort(all)
	rep.Findings = all
	for _, n := range append([]string{dockerBuild}, scannerNames()...) {
		if st, ok := s.statuses[n]; ok {
			st.Count, st.Blocked = count(all, n)
			rep.Tools = append(rep.Tools, st)
		}
	}
	return rep
}

// projectWide counts the SonarQube issues that name no file, so can't be tied to a branch.
func projectWide(fs []findings.Finding) int {
	n := 0
	for _, f := range fs {
		if f.Category == findings.Code && f.File == "" {
			n++
		}
	}
	return n
}

// scope applies the gate and, in changed mode, keeps repo-anchored findings only on touched
// lines. Vulns and image findings aren't tied to a line, so they always count.
func scope(r *repo.Repo, full bool, in []findings.Finding) []findings.Finding {
	var out []findings.Finding
	for _, f := range in {
		f.Gate()
		anchored := f.Target == "" && f.Category != findings.Secret && f.Category != findings.Vuln
		if !full && anchored {
			if !r.Touched(f.File, f.Line) {
				continue
			}
			f.Changed = true
		}
		if !full && f.Category == findings.Vuln && r.TouchedPackage(f.Target, f.Package, f.Version) {
			f.Changed = true
		}
		out = append(out, f)
	}
	return out
}

// downgradeUncalled: when govulncheck ran, a Go module vuln that only other scanners
// report is real but not reachable, so it stops blocking. That holds only for the
// modules govulncheck read.
func downgradeUncalled(st map[string]findings.Status, fs []findings.Finding, modules []string) string {
	if st[runners.Govulncheck.Name].State != findings.Ran {
		return ""
	}
	called := calledVulns(fs)
	n := 0
	for i := range fs {
		f := &fs[i]
		if f.Category == findings.Vuln && f.Blocking && !f.Malicious && filepath.Base(f.Target) == "go.mod" && slices.Contains(modules, filepath.Dir(f.Target)) &&
			!slices.ContainsFunc(append([]string{f.Rule}, f.Aliases...), func(id string) bool { return called[id] }) {
			f.Blocking = false
			f.Message = "[not called] " + f.Message
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return findings.Plural(n, "Go module vuln") + " not blocking: govulncheck finds no call to the vulnerable code (--all lists them)"
}

// calledVulns: every ID of the vulns govulncheck reported.
func calledVulns(fs []findings.Finding) map[string]bool {
	called := map[string]bool{}
	for _, f := range fs {
		if !slices.Contains(strings.Split(f.Tool, "+"), runners.Govulncheck.Name) {
			continue
		}
		called[f.Rule] = true
		for _, id := range f.Aliases {
			called[id] = true
		}
	}
	return called
}

func count(fs []findings.Finding, tool string) (n, blocking int) {
	for _, f := range fs {
		if slices.Contains(f.Sources, tool) {
			n++
			if f.Blocking {
				blocking++
			}
		}
	}
	return n, blocking
}

// finish saves the report, prints it and returns the exit code. A run of only some scanners
// has its own file, so it doesn't replace the report of a complete scan.
func (s *session) finish(rep *findings.Report, w io.Writer) int {
	name := "findings.json"
	if s.opts.only != "" || s.opts.skip != "" {
		name = "findings-partial.json"
	}
	out := filepath.Join(s.env.Work, name)
	if f, err := os.Create(out); err == nil {
		rep.Saved = out
		_ = rep.JSON(f)
		f.Close()
	}
	if s.opts.jsonOut {
		_ = rep.JSON(w)
	} else {
		rep.Text(w, s.opts.all)
		rep.Footer(w, tildePath(out), time.Since(s.progress.began))
	}
	switch {
	case rep.Blocking() > 0:
		return 1
	case rep.Errors() > 0:
		return 2
	}
	return 0
}

func tildePath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(p, home+string(filepath.Separator)) {
		return "~" + p[len(home):]
	}
	return p
}
