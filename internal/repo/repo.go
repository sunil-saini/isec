// Package repo describes what is being scanned: where it is (repo.go), what kind of project
// it is (detect.go) and which lines the branch changed (changes.go).
package repo

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
)

type Repo struct {
	Root        string
	Name        string
	GitDir      string // git data when it lives outside Root: a linked worktree or a submodule
	NoGit       bool   // a plain folder: no history, no branch, no ignore rules
	Base        string // commit the changed-mode diff is taken against
	Kinds       map[Kind]bool
	GoModules   []string // dirs with go.mod, relative to Root
	Dockerfiles []string // files named Dockerfile, relative to Root
	JavaModules []string // dirs with a Maven or Gradle build file, relative to Root
	Workflows   []string // GitHub Actions workflows and action definitions, relative to Root
	Changed     map[string][]Span
}

var notPlain = regexp.MustCompile(`[^a-z0-9]+`)

// ID names this repo's reports, image and SonarQube project. It carries a hash of the path,
// so two repos in folders of the same name don't mix.
func (r *Repo) ID() string {
	name := strings.Trim(notPlain.ReplaceAllString(strings.ToLower(r.Name), "-"), "-")
	sum := sha256.Sum256([]byte(r.Root))
	return fmt.Sprintf("%s-%x", cmp.Or(name, "repo"), sum[:4])
}

func (r *Repo) Has(k Kind) bool { return r.Kinds[k] }

func (r *Repo) KindList() []string {
	var out []string
	for _, k := range []Kind{Go, Python, Java, Docker, Terraform, K8s, Salt, RPM, GitHubActions} {
		if r.Kinds[k] {
			out = append(out, string(k))
		}
	}
	return out
}

// Open finds the git repo dir is in; without one, dir itself is what gets scanned.
func Open(ctx context.Context, dir string) (*Repo, error) {
	abs, err := folder(dir)
	if err != nil {
		return nil, err
	}
	if !underGit(abs) {
		return openFolder(abs)
	}
	res, err := execx.Run(ctx, abs, "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("git can't read the repo at %s: %s", abs, execx.Tail(res.Stderr, 2))
	}
	root := strings.TrimSpace(string(res.Stdout))
	r := &Repo{Root: root, Name: filepath.Base(root), Kinds: map[Kind]bool{}}
	res, err = execx.Run(ctx, root, "git", "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil || res.Code != 0 {
		return nil, &NotRepoError{Dir: dir}
	}
	if d := strings.TrimSpace(string(res.Stdout)); !strings.HasPrefix(d, root+string(filepath.Separator)) {
		r.GitDir = d
	}
	r.detect()
	r.dropIgnored(ctx)
	return r, nil
}

// dropIgnored leaves out Dockerfiles and workflows git ignores, such as those in another worktree or a
// downloaded copy inside the repo.
func (r *Repo) dropIgnored(ctx context.Context) {
	files := slices.Concat(r.Dockerfiles, r.Workflows)
	if len(files) == 0 {
		return
	}
	out, err := gitOut(ctx, r.Root, append([]string{"--literal-pathspecs", "ls-files", "--others", "--ignored", "--exclude-standard", "-z", "--"}, files...)...)
	if err != nil {
		return
	}
	ignored := strings.FieldsFunc(out, func(c rune) bool { return c == 0 })
	isIgnored := func(f string) bool {
		return slices.ContainsFunc(ignored, func(i string) bool {
			return i == f || strings.HasSuffix(i, "/") && strings.HasPrefix(f, i) // a nested repo is listed as its folder
		})
	}
	r.Dockerfiles = slices.DeleteFunc(r.Dockerfiles, isIgnored)
	r.Workflows = slices.DeleteFunc(r.Workflows, isIgnored)
}

func folder(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return "", err
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		return "", fmt.Errorf("%s is not a folder", dir)
	}
	return abs, nil
}

// underGit looks for .git itself: git's own "not a repository" is indistinguishable from
// its other failures, and those must not turn into a scan without history.
func underGit(dir string) bool {
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		up := filepath.Dir(dir)
		if up == dir {
			return false
		}
		dir = up
	}
}

func openFolder(root string) (*Repo, error) {
	home, _ := os.UserHomeDir()
	if h, err := filepath.EvalSymlinks(home); err == nil {
		home = h
	}
	if rel, err := filepath.Rel(root, home); err == nil && filepath.IsLocal(rel) {
		return nil, fmt.Errorf("%s is or contains the home folder; run isec in a project folder", root)
	}
	r := &Repo{Root: root, Name: filepath.Base(root), NoGit: true, Kinds: map[Kind]bool{}}
	r.detect()
	return r, nil
}

type NotRepoError struct{ Dir string }

func (e *NotRepoError) Error() string { return e.Dir + " is not inside a git repository" }
