package cli

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/version"
)

var kindNames = map[string]string{"go": "Go", "python": "Python", "java": "Java", "docker": "Docker", "terraform": "Terraform", "k8s": "Kubernetes", "salt": "Salt", "rpm": "RPM", "github-actions": "GitHub Actions"}

// banner says up front what isec made of the repo and which scanners that leads to.
func (s *session) banner() {
	st := s.progress.st
	var kinds []string
	for _, k := range s.repo.KindList() {
		kinds = append(kinds, cmp.Or(kindNames[k], k))
	}
	if len(kinds) == 0 {
		kinds = []string{"nothing language-specific"}
	}
	var planned []string
	for _, rn := range s.selected() {
		switch {
		case isImageRunner(rn.Name):
			if !s.opts.noImage && s.env.Docker && (s.opts.image != "" || len(s.toBuild()) > 0) {
				planned = append(planned, rn.Name)
			}
		case rn.Skip(s.env) == "":
			planned = append(planned, rn.Name)
		}
	}
	row := func(k, v string) { fmt.Fprintf(s.log, "  %s  %s\n", st.Dim(fmt.Sprintf("%-8s", k)), v) }
	fmt.Fprintln(s.log)
	row("isec", version.Number())
	row("repo", st.Bold(findings.Clean(s.repo.Name)))
	row("project", st.Cyan(strings.Join(kinds, ", ")))
	switch {
	case s.repo.NoGit:
		row("scope", "whole folder "+st.Dim("(not a git repo, so no history and no tests)"))
	case s.opts.unchanged:
		row("scope", "whole repo "+st.Dim("(nothing changed vs "+findings.Clean(s.opts.base)+")"))
	case s.opts.full:
		row("scope", "whole repo "+st.Dim("(--full)"))
	default:
		branch := repo.Branch(context.Background(), s.repo.Root)
		row("branch", st.Bold(branch)+st.Dim(" → ")+s.opts.base+st.Dim(" · "+findings.Plural(len(s.repo.ChangedFiles()), "file")+" changed"))
	}
	row("scanners", strings.Join(planned, st.Dim(" · ")))
	fmt.Fprintln(s.log)
	for _, n := range append(planned, dockerBuild) {
		s.progress.nameW = max(s.progress.nameW, len(n))
	}
}
