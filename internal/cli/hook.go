package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/repo"
)

const (
	hookUsage = "usage: isec hook install|uninstall"
	hookLine  = "isec hook run"
	hookFile  = `#!/bin/sh
# Added by "isec hook install"; "isec hook uninstall" removes it.
if ! command -v isec >/dev/null 2>&1; then
  echo "isec: not on PATH, so this push was NOT scanned" >&2
  exit 0
fi
exec ` + hookLine + "\n"
)

func hookCmd(ctx context.Context, args []string, c streams) int {
	if len(args) != 1 {
		fmt.Fprintln(c.err, hookUsage)
		return 2
	}
	var act func(context.Context) (string, error)
	switch args[0] {
	case "install":
		act = installHook
	case "uninstall":
		act = uninstallHook
	case "run":
		return runHook(ctx, c)
	default:
		fmt.Fprintln(c.err, hookUsage)
		return 2
	}
	msg, err := act(ctx)
	if err != nil {
		fmt.Fprintln(c.err, "isec hook:", err)
		return 1
	}
	fmt.Fprintln(c.out, msg)
	return 0
}

func installHook(ctx context.Context) (string, error) {
	path, err := hookPath(ctx)
	if err != nil {
		return "", err
	}
	// A hooks path is shared between repos or belongs to a hook manager such as Husky.
	if dir := gitOut(ctx, "config", "core.hooksPath"); dir != "" {
		return "", fmt.Errorf("git takes this repo's hooks from %s; add this line to its pre-push hook by hand: %s", dir, hookLine)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if errors.Is(err, fs.ErrExist) {
		if b, _ := os.ReadFile(path); strings.Contains(string(b), hookLine) {
			return "already on: " + path, nil
		}
		return "", fmt.Errorf("%s already exists; add this line to it by hand: %s || exit 1", path, hookLine)
	}
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(hookFile)
	if err = errors.Join(err, f.Close()); err != nil {
		return "", err
	}
	return "isec now scans before every push from this repo; skip it once with git push --no-verify", nil
}

func uninstallHook(ctx context.Context) (string, error) {
	path, err := hookPath(ctx)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "not installed", nil
	case err != nil:
		return "", err
	case string(b) == hookFile:
		return "removed " + path, os.Remove(path)
	case strings.Contains(string(b), hookLine):
		return "", fmt.Errorf("%s has other content; remove its %q line by hand", path, hookLine)
	}
	return "not installed", nil
}

func hookPath(ctx context.Context) (string, error) {
	dir := gitOut(ctx, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if dir == "" {
		return "", &repo.NotRepoError{Dir: "."}
	}
	return filepath.Join(dir, "hooks", "pre-push"), nil
}

func gitOut(ctx context.Context, args ...string) string {
	res, err := execx.Run(ctx, "", "git", args...)
	if err != nil || res.Code != 0 {
		return ""
	}
	return strings.TrimSpace(string(res.Stdout))
}

// runHook blocks a push only on findings: a scan that can't run warns and lets it through,
// or people would drop the hook.
func runHook(ctx context.Context, c streams) int {
	if onlyDeletes(c.in) {
		return 0
	}
	// Git points hooks at this repo through GIT_DIR and friends; go test would inherit them,
	// and tests that create their own repos would write into this one.
	for _, v := range strings.Fields(gitOut(ctx, "rev-parse", "--local-env-vars")) {
		_ = os.Unsetenv(v)
	}
	if !dockerUp(ctx) {
		fmt.Fprintln(c.err, "isec: Docker isn't running, so this push was NOT scanned")
		return 0
	}
	c.in = nil // a push shouldn't wait for an answer about updates
	// Naming the base keeps a push without changes from scanning, and blocking on, the whole repo
	code := scan(ctx, []string{"--base", repo.DefaultBase(ctx, "")}, c)
	switch {
	case ctx.Err() != nil:
		return 1
	case code == 1:
		fmt.Fprintln(c.err, "isec: push blocked; fix the findings above, or skip the scan with git push --no-verify")
	case code != 0:
		fmt.Fprintln(c.err, "isec: the scan didn't finish, so this push was NOT fully scanned")
		return 0
	}
	return code
}

// onlyDeletes reads the refs git feeds a pre-push hook. No refs means a hook manager
// didn't pass them on, so that still scans.
func onlyDeletes(in io.Reader) bool {
	if in == nil || interactive(in) && isFile(in) {
		return false
	}
	n := 0
	s := bufio.NewScanner(in)
	for ; s.Scan(); n++ {
		if !strings.HasPrefix(s.Text(), "(delete) ") {
			return false
		}
	}
	return n > 0 && s.Err() == nil
}

func isFile(in io.Reader) bool {
	_, ok := in.(*os.File)
	return ok
}
