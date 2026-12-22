package runners

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/tools"
)

var Gitleaks = Runner{
	Name: "gitleaks",
	Skip: needDocker,
	Run:  runGitleaks,
}

type leak struct {
	RuleID, Description, File, Commit string
	StartLine                         int
}

func runGitleaks(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
	scans, untracked, err := gitleaksScans(ctx, e)
	if err != nil {
		return nil, "", err
	}
	seen := map[string]bool{}
	var out []findings.Finding
	for _, s := range scans {
		leaks, err := gitleaksRun(ctx, e, s)
		if err != nil {
			return nil, "", err
		}
		for _, l := range leaks {
			if keepLeak(l, s[0], untracked, seen) {
				out = append(out, leakFinding(l, !e.Full))
			}
		}
	}
	return out, "", nil
}

// gitleaksScans: changed mode covers what a PR can carry (commits since the base, staged,
// unstaged and untracked files); full mode scans all history, since a leaked secret stays in it.
func gitleaksScans(ctx context.Context, e *Env) ([][]string, map[string]bool, error) {
	if e.Repo.NoGit {
		return [][]string{{"dir", "."}}, nil, nil
	}
	if e.Full {
		return [][]string{{"git", "."}}, nil, nil
	}
	scans := [][]string{
		{"git", "--log-opts=" + e.Repo.Base + "..HEAD", "."},
		{"git", "--pre-commit", "--staged", "."},
		{"git", "--pre-commit", "."},
	}
	files, err := e.Repo.Untracked(ctx)
	if err != nil {
		return nil, nil, err
	}
	untracked := map[string]bool{}
	for _, f := range files {
		untracked[f] = true
	}
	// One dir scan, kept to untracked files: it would also read git-ignored files like .env
	if len(untracked) > 0 {
		scans = append(scans, []string{"dir", "."})
	}
	return scans, untracked, nil
}

func gitleaksRun(ctx context.Context, e *Env, scan []string) ([]leak, error) {
	report := e.file("gitleaks.json")
	args := append(slices.Clone(scan), "--redact", "--no-banner", "--exit-code", "0", "--report-format", "json", "--report-path", report)
	res, err := container(ctx, e, tools.Gitleaks, "gitleaks", nil, args...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("gitleaks %s: %s", scan[0], execx.Tail(res.Stderr, 2))
	}
	// gitleaks exits 0 and reports no leaks when git can't read the history
	if bytes.Contains(res.Stderr, []byte("[git] fatal:")) {
		return nil, fmt.Errorf("gitleaks can't read the git history: %s", execx.Tail(res.Stderr, 2))
	}
	var leaks []leak
	return leaks, readJSON(report, "gitleaks report", &leaks)
}

// keepLeak drops dir-scan hits outside untracked files (nil: no git, keep all) and leaks an earlier scan reported.
func keepLeak(l leak, mode string, untracked, seen map[string]bool) bool {
	if mode == "dir" && untracked != nil && !untracked[strings.TrimPrefix(l.File, "./")] {
		return false
	}
	k := fmt.Sprintf("%s|%s|%d|%s", l.RuleID, l.File, l.StartLine, l.Commit)
	if seen[k] {
		return false
	}
	seen[k] = true
	return true
}

func leakFinding(l leak, changed bool) findings.Finding {
	msg := l.Description
	if l.Commit != "" {
		msg += " (commit " + l.Commit[:min(7, len(l.Commit))] + ")"
	}
	return findings.Finding{
		Tool: "gitleaks", Category: findings.Secret, Severity: findings.Critical,
		Rule: l.RuleID, Message: msg, File: l.File, Line: l.StartLine, Changed: changed,
	}
}
