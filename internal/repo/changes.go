package repo

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
)

type Span struct{ From, To int }

// DefaultBase is origin's default branch, falling back to origin/main.
func DefaultBase(ctx context.Context, root string) string {
	if res, err := execx.Run(ctx, root, "git", "symbolic-ref", "--short", "refs/remotes/origin/HEAD"); err == nil && res.Code == 0 {
		return strings.TrimSpace(string(res.Stdout))
	}
	return "origin/main"
}

// Branch is the checked-out branch, or "detached HEAD".
func Branch(ctx context.Context, root string) string {
	if res, err := execx.Run(ctx, root, "git", "symbolic-ref", "--short", "-q", "HEAD"); err == nil && res.Code == 0 {
		return strings.TrimSpace(string(res.Stdout))
	}
	return "detached HEAD"
}

// LoadChanged records the lines that differ from the merge base with base: commits,
// staged and unstaged edits together, plus every line of untracked files.
func (r *Repo) LoadChanged(ctx context.Context, base string) error {
	r.Changed = map[string][]Span{}
	mb, err := execx.Run(ctx, r.Root, "git", "merge-base", "--end-of-options", base, "HEAD")
	if err != nil || mb.Code != 0 {
		return &BaseError{Base: base, Msg: execx.Tail(mb.Stderr, 1)}
	}
	// The commit, not the name: a valid name such as main@{1 day ago} has spaces, which would
	// split into separate options for gitleaks.
	commit, err := gitOut(ctx, r.Root, "rev-parse", "--verify", "--end-of-options", base)
	if err != nil {
		return err
	}
	r.Base = strings.TrimSpace(commit)
	// The user's git config and the repo's .gitattributes can change this format or leave files out.
	diff, err := gitOut(ctx, r.Root, "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text",
		"--submodule=short", "--src-prefix=a/", "--dst-prefix=b/", strings.TrimSpace(string(mb.Stdout)))
	if err != nil {
		return err
	}
	parseDiff(diff, r.Changed)
	untracked, err := r.Untracked(ctx)
	if err != nil {
		return err
	}
	for _, f := range untracked {
		r.Changed[f] = []Span{{1, 1 << 30}}
	}
	return nil
}

// Untracked lists the files git doesn't track yet, without the ignored ones.
func (r *Repo) Untracked(ctx context.Context) ([]string, error) {
	out, err := gitOut(ctx, r.Root, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, err
	}
	return strings.FieldsFunc(out, func(c rune) bool { return c == 0 }), nil
}

func gitOut(ctx context.Context, root string, args ...string) (string, error) {
	res, err := execx.Run(ctx, root, "git", args...)
	if err == nil && res.Code != 0 {
		err = fmt.Errorf("git %s: %s", args[0], execx.Tail(res.Stderr, 2))
	}
	return string(res.Stdout), err
}

type BaseError struct{ Base, Msg string }

func (e *BaseError) Error() string {
	return "cannot diff against " + e.Base + " (" + e.Msg + "); fetch it, pass --base, or use --full"
}

var hunk = regexp.MustCompile(`^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

func parseDiff(diff string, out map[string][]Span) {
	var file string
	var body hunkBody
	for _, line := range strings.Split(diff, "\n") {
		if body.takes(line) {
			continue
		}
		if name, ok := strings.CutPrefix(line, "+++ "); ok {
			if file = diffPath(name); file != "" {
				out[file] = nil // changed even when lines were only removed
			}
			continue
		}
		m := hunk.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		body = hunkBody{removed: hunkLen(m[1]), added: hunkLen(m[3])}
		if start, _ := strconv.Atoi(m[2]); body.added > 0 && file != "" {
			out[file] = append(out[file], Span{start, start + body.added - 1})
		}
	}
}

// hunkBody counts the lines a hunk still has to come, since a changed line can itself look
// like a header.
type hunkBody struct{ removed, added int }

func (h *hunkBody) takes(line string) bool {
	if h.removed <= 0 && h.added <= 0 {
		return false
	}
	switch {
	case strings.HasPrefix(line, "-"):
		h.removed--
	case strings.HasPrefix(line, "+"):
		h.added--
	case !strings.HasPrefix(line, "\\"): // not "\ No newline at end of file"
		h.removed--
		h.added--
	}
	return true
}

// diffPath reads the name after "+++ "; a deleted file has none. Git quotes unusual names
// and ends one that has spaces with a tab.
func diffPath(name string) string {
	name = strings.TrimSuffix(name, "\t")
	if name == "/dev/null" {
		return ""
	}
	if plain, err := strconv.Unquote(name); err == nil {
		name = plain
	}
	return strings.TrimPrefix(name, "b/")
}

// hunkLen: a hunk header leaves out a length of one.
func hunkLen(s string) int {
	if s == "" {
		return 1
	}
	n, _ := strconv.Atoi(s)
	return n
}

// ChangedFiles lists the files the branch adds or modifies, sorted.
func (r *Repo) ChangedFiles() []string {
	return slices.Sorted(maps.Keys(r.Changed))
}

// Touched reports whether file:line is part of the change; line 0 means "anywhere in the file".
func (r *Repo) Touched(file string, line int) bool {
	spans, ok := r.Changed[file]
	if !ok {
		return false
	}
	if line <= 0 {
		return true
	}
	for _, s := range spans {
		if line >= s.From && line <= s.To {
			return true
		}
	}
	return false
}

var sameName = strings.NewReplacer("_", "-")

// TouchedPackage reports whether the change set this package's version in a lockfile. The
// name is on the same line or just above it, depending on the format.
func (r *Repo) TouchedPackage(file, pkg, version string) bool {
	if _, ok := r.Changed[file]; !ok || pkg == "" || version == "" {
		return false
	}
	b, err := os.ReadFile(filepath.Join(r.Root, file))
	if err != nil {
		return false
	}
	plain := func(s string) string { return sameName.Replace(strings.ToLower(s)) }
	pkg, version = plain(pkg), plain(version)
	lines := strings.Split(plain(string(b)), "\n")
	for i, line := range lines {
		if strings.Contains(line, version) && r.Touched(file, i+1) &&
			strings.Contains(strings.Join(lines[max(0, i-3):i+1], "\n"), pkg) {
			return true
		}
	}
	return false
}
