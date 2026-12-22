package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
)

const pushed = "refs/heads/feat 1111 refs/heads/feat 2222\n"

func hookRun(stdin string, args ...string) (int, string) {
	var out bytes.Buffer
	code := run(context.Background(), append([]string{"hook"}, args...), streams{out: &out, err: &out, in: strings.NewReader(stdin)})
	return code, out.String()
}

func hookRepo(t *testing.T) (root, hook string) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	root = newRepo(t)
	git(t, root, "update-ref", "refs/remotes/origin/main", "main")
	t.Chdir(root)
	return root, filepath.Join(root, ".git", "hooks", "pre-push")
}

func wantHook(t *testing.T, code int, text string, args ...string) {
	t.Helper()
	if got, out := hookRun("", args...); got != code || !strings.Contains(out, text) {
		t.Errorf("hook %v: %d %q, want %d %q", args, got, out, code, text)
	}
}

func TestHookInstall(t *testing.T) {
	_, hook := hookRepo(t)
	wantHook(t, 0, "not installed", "uninstall")
	wantHook(t, 0, "before every push", "install")
	if st, err := os.Stat(hook); err != nil || st.Mode()&0o100 == 0 {
		t.Fatalf("hook not executable: %v", err)
	}
	wantHook(t, 0, "already on", "install")
	wantHook(t, 0, "removed", "uninstall")
	if _, err := os.Stat(hook); err == nil {
		t.Error("hook still there")
	}
}

func TestHookKeepsOthers(t *testing.T) {
	root, hook := hookRepo(t)
	if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, root, ".git/hooks/pre-push", "#!/bin/sh\nmake lint\n")
	wantHook(t, 1, "isec hook run || exit 1", "install")
	wantHook(t, 0, "not installed", "uninstall")
	put(t, root, ".git/hooks/pre-push", "#!/bin/sh\nmake lint\nisec hook run || exit 1\n")
	wantHook(t, 0, "already on", "install")
	wantHook(t, 1, "by hand", "uninstall")

	git(t, root, "config", "core.hooksPath", ".husky/_")
	wantHook(t, 1, ".husky/_", "install")
}

func TestHookErrors(t *testing.T) {
	wantHook(t, 2, hookUsage)
	wantHook(t, 2, hookUsage, "sideways")
	t.Chdir(t.TempDir())
	wantHook(t, 1, "not inside a git repository", "install")
	wantHook(t, 1, "not inside a git repository", "uninstall")
}

func TestHookRun(t *testing.T) {
	secret := findings.Finding{Tool: "gitleaks", Category: findings.Secret, Severity: findings.Critical, Rule: "aws", File: "a.go", Line: 2}
	cases := map[string]struct {
		found  []findings.Finding
		docker int
		noBase bool
		stdin  string
		code   int
		text   string
	}{
		"clean":         {stdin: pushed, text: "PASS"},
		"finding":       {found: []findings.Finding{secret}, stdin: pushed, code: 1, text: "push blocked"},
		"no refs":       {found: []findings.Finding{secret}, code: 1, text: "push blocked"},
		"docker down":   {found: []findings.Finding{secret}, docker: 1, stdin: pushed, text: "NOT scanned"},
		"no base":       {noBase: true, stdin: pushed, text: "NOT fully scanned"},
		"branch delete": {found: []findings.Finding{secret}, stdin: "(delete) 0000 refs/heads/old 1111\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			root, _ := hookRepo(t)
			if c.noBase {
				git(t, root, "update-ref", "-d", "refs/remotes/origin/main")
			}
			useRunners(t, fakeRunner("gitleaks", c.found...))
			fakeExec(t).fail["info"] = execx.Result{Code: c.docker}
			t.Setenv("GIT_DIR", filepath.Join(root, ".git"))
			code, out := hookRun(c.stdin, "run")
			if code != c.code || !strings.Contains(out, c.text) {
				t.Errorf("code %d\n%s", code, out)
			}
			if name == "clean" && os.Getenv("GIT_DIR") != "" {
				t.Error("GIT_DIR reaches the scanners")
			}
		})
	}
}

func TestOnlyDeletes(t *testing.T) {
	gone := "(delete) 0 refs/heads/x 1\n"
	for in, want := range map[string]bool{"": false, gone: true, gone + "refs/heads/y 1 refs/heads/y 0\n": false,
		gone + strings.Repeat("x", 1<<20): false} {
		if onlyDeletes(strings.NewReader(in)) != want {
			t.Errorf("%.40q: %v", in, !want)
		}
	}
}
