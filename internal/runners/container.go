package runners

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/paths"
	"github.com/sunil-saini/isec/internal/tools"
)

// Images are the scanners that run in Docker.
func Images() []string { return []string{tools.Trivy, tools.Grype, tools.Gitleaks, tools.SonarScanner} }

// container runs a scanner image against the repo. The repo and the report dir are mounted
// at their host paths, so paths in reports match the host; the tool's cache (vuln DBs)
// lives in ~/.cache/isec/<cache>. Runs as the host user so files stay owned by them.
func container(ctx context.Context, e *Env, image, cache string, env []string, args ...string) (execx.Result, error) {
	cdir := filepath.Join(paths.Cache(), cache)
	if err := os.MkdirAll(filepath.Join(cdir, "tmp"), 0o700); err != nil {
		return execx.Result{}, err
	}
	if err := pull(ctx, image); err != nil {
		return execx.Result{}, err
	}
	RepoMount.Lock()
	defer RepoMount.Unlock()
	run := append([]string{"run", "--rm",
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-v", e.Work + ":" + e.Work, "-v", cdir + ":/cache",
		// Some images' /tmp isn't writable by a non-root user
		"-e", "HOME=/cache/home", "-e", "TMPDIR=/cache/tmp",
		// The mounted repo belongs to another uid inside some VMs; let git read it
		"-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
	}, repoMounts(e)...)
	for _, kv := range env {
		run = append(run, "-e", kv)
	}
	run = append(run, image)
	return execx.Run(ctx, e.Repo.Root, "docker", append(run, args...)...)
}

// repoMounts is read-only, so no scanner can change the repo. It uses host paths, since the
// .git file of a worktree or submodule points at them.
func repoMounts(e *Env) []string {
	m := []string{"-v", e.Repo.Root + ":" + e.Repo.Root + ":ro", "-w", e.Repo.Root}
	if d := e.Repo.GitDir; d != "" {
		m = append(m, "-v", d+":"+d+":ro")
	}
	return m
}

// RepoMount serialises the short scanner containers and the image build: with several of
// them reading the same bind mount at once, Docker Desktop's file sharing intermittently
// reports existing directories as missing. Each run is seconds, so the cost is small.
var RepoMount sync.Mutex

var (
	pullMu sync.Mutex
	pulled = map[string]bool{}
)

// pull fetches a missing image up front, so the scanner's own stderr carries only its errors.
func pull(ctx context.Context, image string) error {
	pullMu.Lock()
	defer pullMu.Unlock()
	if pulled[image] {
		return nil
	}
	if res, err := execx.Run(ctx, "", "docker", "image", "inspect", "--format", "{{.Id}}", image); err == nil && res.Code == 0 {
		pulled[image] = true
		return nil
	}
	res, err := execx.Run(ctx, "", "docker", "pull", "-q", image)
	if err == nil && res.Code != 0 {
		err = errors.New(execx.Tail(res.Stderr, 2))
	}
	if err != nil {
		return fmt.Errorf("docker pull %s: %w", image, err)
	}
	pulled[image] = true
	return nil
}
