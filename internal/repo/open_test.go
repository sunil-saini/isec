package repo

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
)

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func put(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newRepo(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git(t, root, "init", "-q", "-b", "main")
	for rel, body := range map[string]string{
		"go.mod":                    "module x\n",
		"tools/go.mod":              "module y\n",
		"main.go":                   "package main\n",
		"Dockerfile":                "FROM scratch\n",
		"requirements.txt":          "",
		"infra/main.tf":             "",
		"salt/top.sls":              "",
		"pkg.spec":                  "",
		"api/pom.xml":               "",
		"api/build.gradle":          "",
		"k8s/notes.yaml":            "a: b\n",
		"k8s/deploy.yml":            "kind: Deployment\n",
		".github/workflows/ci.yml":  "on: push\n",
		".github/workflows/off.yml": "# on: push\n\n",
		".github/workflows/x.md":    "on: push\n",
		"act/action.yaml":           "name: a\nruns:\n  using: composite\n",
		"other/action.yml":          "- debug: hi\n",
		"cache/action.yml":          "runs:\n",
		"vendor/v/go.mod":           "module v\n",
		"a/b/c/d/e/f/go.mod":        "module deep\n",
		"node_modules/x/Dockerfile": "",
	} {
		put(t, root, rel, body)
	}
	git(t, root, "add", ".", ":!cache")
	put(t, root, ".git/info/exclude", "cache/\n")
	git(t, root, "commit", "-q", "-m", "init")
	return root
}

func TestOpenDetects(t *testing.T) {
	root := newRepo(t)
	r, err := Open(context.Background(), filepath.Join(root, "k8s"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Root != root || r.Name != filepath.Base(root) {
		t.Errorf("root %s name %s", r.Root, r.Name)
	}
	if got := r.KindList(); !slices.Equal(got, []string{"go", "python", "java", "docker", "terraform", "k8s", "salt", "rpm", "github-actions"}) {
		t.Errorf("kinds = %v", got)
	}
	if !slices.Equal(r.JavaModules, []string{"api"}) {
		t.Errorf("Java modules = %v", r.JavaModules)
	}
	if !slices.Equal(r.Workflows, []string{".github/workflows/ci.yml", "act/action.yaml"}) {
		t.Errorf("workflows = %v", r.Workflows)
	}
	slices.Sort(r.GoModules)
	if !slices.Equal(r.GoModules, []string{".", "tools"}) {
		t.Errorf("modules = %v", r.GoModules)
	}
	if !r.Has(Go) || r.Has("cobol") {
		t.Error("Has is wrong")
	}
}

func TestOpenWorktree(t *testing.T) {
	root := newRepo(t)
	wt := filepath.Join(filepath.Dir(root), "wt")
	git(t, root, "worktree", "add", "-q", wt)
	for dir, want := range map[string]string{root: "", wt: filepath.Join(root, ".git")} {
		if r, err := Open(context.Background(), dir); err != nil || r.GitDir != want {
			t.Errorf("%s: git dir %q, want %q (%v)", dir, r.GitDir, want, err)
		}
	}
}

func TestOpenFolder(t *testing.T) {
	ctx := context.Background()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, "go.mod", "module x\n")
	r, err := Open(ctx, dir)
	if err != nil || !r.NoGit || r.Root != dir || !r.Has(Go) {
		t.Fatalf("plain folder: %+v %v", r, err)
	}
	t.Chdir(dir)
	if r, err := Open(ctx, "."); err != nil || r.Name != filepath.Base(dir) {
		t.Errorf("relative: %+v %v", r, err)
	}
	for _, bad := range []string{"nope", "go.mod"} {
		if _, err := Open(ctx, bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	put(t, dir, "me/x", "")
	t.Setenv("HOME", filepath.Join(dir, "me"))
	for _, tooBig := range []string{"me", ".", "/"} {
		if _, err := Open(ctx, tooBig); err == nil || !strings.Contains(err.Error(), "home folder") {
			t.Errorf("%s: %v", tooBig, err)
		}
	}
}

func TestOpenBrokenRepo(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, ".git", "gitdir: /nowhere\n")
	if r, err := Open(context.Background(), dir); err == nil {
		t.Fatalf("scanned as a plain folder: %+v", r)
	}
}

func TestDetectUnreadableDir(t *testing.T) {
	root := t.TempDir()
	put(t, root, "locked/Dockerfile", "")
	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o755) })
	r := &Repo{Root: root, Kinds: map[Kind]bool{}}
	r.detect()
	if r.Has(Docker) {
		t.Error("read a locked dir")
	}
}

func TestLoadChanged(t *testing.T) {
	ctx := context.Background()
	root := newRepo(t)
	git(t, root, "checkout", "-q", "-b", "feat")
	put(t, root, "main.go", "package main\n\nfunc main() {}\n")
	put(t, root, "new.txt", "x\n")
	r := &Repo{Root: root}
	if err := r.LoadChanged(ctx, "main"); err != nil {
		t.Fatal(err)
	}
	if got := r.ChangedFiles(); !slices.Equal(got, []string{"main.go", "new.txt"}) {
		t.Errorf("changed = %v", got)
	}
	if !r.Touched("main.go", 3) || r.Touched("main.go", 1) || !r.Touched("new.txt", 99) {
		t.Errorf("spans = %v", r.Changed)
	}

	var be *BaseError
	if err := r.LoadChanged(ctx, "nope"); !errors.As(err, &be) || be.Error() == "" {
		t.Errorf("bad base: %v", err)
	}
}

func TestDefaultBase(t *testing.T) {
	ctx := context.Background()
	root := newRepo(t)
	if got := DefaultBase(ctx, root); got != "origin/main" {
		t.Errorf("no origin: %s", got)
	}
	git(t, root, "update-ref", "refs/remotes/origin/trunk", "HEAD")
	git(t, root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
	if got := DefaultBase(ctx, root); got != "origin/trunk" {
		t.Errorf("origin HEAD: %s", got)
	}
}

func TestLoadChangedGitFails(t *testing.T) {
	orig := execx.Run
	t.Cleanup(func() { execx.Run = orig })
	for _, failOn := range []string{"rev-parse", "diff", "ls-files"} {
		execx.Run = func(ctx context.Context, dir, name string, args ...string) (execx.Result, error) {
			if args[0] == failOn {
				return execx.Result{}, errors.New("boom")
			}
			return execx.Result{Stdout: []byte("abc\n")}, nil
		}
		if err := (&Repo{}).LoadChanged(context.Background(), "main"); err == nil {
			t.Errorf("%s failing: no error", failOn)
		}
		execx.Run = func(ctx context.Context, dir, name string, args ...string) (execx.Result, error) {
			if args[0] == failOn {
				return execx.Result{Code: 128, Stderr: []byte("fatal: bad index")}, nil
			}
			return execx.Result{Stdout: []byte("abc\n")}, nil
		}
		if err := (&Repo{}).LoadChanged(context.Background(), "main"); err == nil || !strings.Contains(err.Error(), "bad index") {
			t.Errorf("%s exiting 128: %v", failOn, err)
		}
	}
}

var oddNames = []string{"with space.go", "café.go", "quo\"te.go", "tab\there.go"}

func write(t *testing.T, root, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// oddRepo has a branch "before" and changes since then that are easy to miss.
func oddRepo(t *testing.T, key, value string) string {
	root := newRepo(t)
	git(t, root, "config", key, value)
	write(t, root, "gone.go", "++ b/other.go\n")
	write(t, root, "long.go", "1\n\n3\n4\n5\n6\n7\n8\n9\n")
	write(t, root, "cut.go", "1\n2\n")
	write(t, root, "hidden.go", "1\n")
	git(t, root, "add", ".")
	git(t, root, "commit", "-qm", "base")
	git(t, root, "branch", "before")
	git(t, root, "rm", "-q", "gone.go")
	write(t, root, "long.go", "++ b/other.go\n\n3\n4\n5\n6\n7\nnew\n9")
	write(t, root, "cut.go", "1\n")
	write(t, root, "hidden.go", "2\n")
	write(t, root, ".gitattributes", "hidden.go -diff\n")
	for _, n := range oddNames {
		write(t, root, n, "x\n")
	}
	git(t, root, "add", ".")
	git(t, root, "commit", "-qm", "change")
	for _, n := range oddNames {
		write(t, root, "new "+n, "x\n")
	}
	return root
}

// Whatever a file is called and git is set to, a changed line has to be seen as changed.
func TestLoadChangedMissesNothing(t *testing.T) {
	type spot struct {
		file string
		line int
	}
	want := map[spot]bool{
		{"long.go", 1}: true, {"long.go", 8}: true, {"other.go", 0}: false, // from a line that looks like a header
		{"hidden.go", 1}: true, {"gone.go", 0}: false,
		{"cut.go", 0}: true, {"cut.go", 1}: false,
	}
	for _, n := range oddNames {
		want[spot{n, 1}], want[spot{"new " + n, 1}] = true, true
	}
	for key, value := range map[string]string{"diff.renames": "true", "diff.noprefix": "true", "diff.mnemonicPrefix": "true",
		"diff.suppressBlankEmpty": "true", "diff.interHunkContext": "9"} {
		r := &Repo{Root: oddRepo(t, key, value)}
		if err := r.LoadChanged(context.Background(), "before"); err != nil {
			t.Fatal(err)
		}
		for s, touched := range want {
			if r.Touched(s.file, s.line) != touched {
				t.Errorf("%s: Touched(%q, %d) = %v; changed: %q", key, s.file, s.line, !touched, r.ChangedFiles())
			}
		}
	}
}

func TestLoadChangedBase(t *testing.T) {
	root := newRepo(t)
	r := &Repo{Root: root}
	if err := r.LoadChanged(context.Background(), "HEAD^{/.}"); err != nil || len(r.Base) < 40 || strings.Trim(r.Base, "0123456789abcdef") != "" {
		t.Errorf("base %q, %v", r.Base, err)
	}
	for _, bad := range []string{"--all", "--output=x", "HEAD --output=x"} {
		if err := r.LoadChanged(context.Background(), bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestTouchedPackage(t *testing.T) {
	r := &Repo{Root: t.TempDir(), Changed: map[string][]Span{"uv.lock": {{2, 2}}, "gone.lock": {{1, 9}}}}
	put(t, r.Root, "uv.lock", "name = \"dnspython\"\nversion = \"1.15.0\"\nname = \"other\"\nversion = \"3.0\"\n")
	for _, c := range []struct {
		file, pkg, version string
		want               bool
	}{
		{"uv.lock", "dnspython", "1.15.0", true},
		{"uv.lock", "other", "3.0", false},
		{"uv.lock", "", "1.15.0", false},
		{"gone.lock", "dnspython", "1.15.0", false},
		{"go.mod", "dnspython", "1.15.0", false},
	} {
		if r.TouchedPackage(c.file, c.pkg, c.version) != c.want {
			t.Errorf("%+v", c)
		}
	}
}
