package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/runners"
)

var errBoom = errors.New("boom")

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
	if err := os.WriteFile(filepath.Join(root, rel), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newRepo: a Go repo with a Dockerfile on main, and a feat branch changing line 2 of a.go.
func newRepo(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git(t, root, "init", "-q", "-b", "main")
	put(t, root, "go.mod", "module x\n")
	put(t, root, "a.go", "package x\n\nvar a = 1\n")
	put(t, root, "Dockerfile", "FROM scratch\n")
	git(t, root, "add", ".")
	git(t, root, "commit", "-q", "-m", "init")
	git(t, root, "checkout", "-q", "-b", "feat")
	put(t, root, "a.go", "package x\nvar b = 2\nvar a = 1\n")
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	return root
}

type fakeDocker struct {
	mu    sync.Mutex
	calls [][]string
	fail  map[string]execx.Result // docker subcommand → result
}

// fakeExec passes git through to the real one and fakes docker and everything else.
func fakeExec(t *testing.T) *fakeDocker {
	t.Helper()
	f := &fakeDocker{fail: map[string]execx.Result{}}
	run, look := execx.Run, execx.LookPath
	execx.Run = func(ctx context.Context, dir, name string, args ...string) (execx.Result, error) {
		if name == "git" {
			return execx.Exec(ctx, dir, name, args...)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, append([]string{name}, args...))
		if r, ok := f.fail[args[0]]; ok {
			if r.Code < 0 {
				return execx.Result{}, errBoom
			}
			return r, nil
		}
		return execx.Result{Stdout: []byte("ok")}, nil
	}
	execx.LookPath = func(file string) (string, error) { return "/usr/bin/" + file, nil }
	t.Cleanup(func() { execx.Run, execx.LookPath = run, look })
	return f
}

func (f *fakeDocker) ran(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.calls, func(c []string) bool { return len(c) > 1 && c[1] == sub })
}

func fakeRunner(name string, fs ...findings.Finding) runners.Runner {
	return runners.Runner{
		Name: name,
		Skip: func(*runners.Env) string { return "" },
		Run: func(context.Context, *runners.Env) ([]findings.Finding, string, error) {
			return slices.Clone(fs), "did " + name, nil
		},
	}
}

func useRunners(t *testing.T, rs ...runners.Runner) {
	t.Helper()
	orig := registry
	registry = func() []runners.Runner { return rs }
	t.Cleanup(func() { registry = orig })
}

func scanIn(t *testing.T, root string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), append(append([]string{"scan"}, args...), root), streams{out: &out, err: &errb, in: strings.NewReader("")})
	return code, out.String(), errb.String()
}
