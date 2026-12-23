package runners

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/paths"
	"github.com/sunil-saini/isec/internal/tools"
)

const goCache = "go" // folder in ~/.cache/isec, /cache in the containers

// goRun runs the go command, or a tool that needs it, in one module of the repo. It only
// sees modules already on this machine.
func goRun(ctx context.Context, e *Env, mod string, args ...string) (execx.Result, error) {
	flags := []string{"-w", filepath.Join(e.Repo.Root, mod),
		"-e", "TMPDIR=/tmp", // file locks don't work in folders Docker Desktop shares
		"-e", "GOCACHE=/cache/build", "-e", "GOTOOLCHAIN=local", "-e", "GOPROXY=off", "-e", "GOSUMDB=off"}
	if dir := moduleCache(ctx); exists(dir) {
		flags = append(flags, "-v", dir+":/go/pkg/mod:ro")
	}
	return sandbox(ctx, e, tools.Go, goCache, flags, args...)
}

// moduleCache asks Go where it is; without Go here, editors and other tools use the default.
func moduleCache(ctx context.Context) string {
	if execx.Have("go") {
		// Outside the repo, whose go.mod could ask for another Go to be downloaded
		if res, err := execx.Run(ctx, paths.Cache(), "go", "env", "GOMODCACHE"); err == nil && res.Code == 0 {
			if dir := strings.TrimSpace(string(res.Stdout)); dir != "" {
				return dir
			}
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "go", "pkg", "mod")
}

// goError explains the two things a sandbox without a network can't fetch.
func goError(stderr []byte) error {
	switch {
	case bytes.Contains(stderr, []byte("GOTOOLCHAIN=local")):
		return errors.New("the project needs a newer Go than this isec has; upgrade isec")
	case bytes.Contains(stderr, []byte("GOPROXY=off")):
		return errors.New("some Go modules are not on this machine; run go mod download, then scan again")
	}
	if line := goSourceError.Find(stderr); line != nil {
		return errors.New(string(line)) // general advice follows it
	}
	return errors.New(execx.Tail(stderr, 2))
}

var goSourceError = regexp.MustCompile(`(?m)^\S+\.go:\d+:\d+: .+$`)

// installGovulncheck returns its path in the container. Only its own modules are downloaded.
func installGovulncheck(ctx context.Context) (string, error) {
	_, release, _ := strings.Cut(tools.Govulncheck, "@")
	image, _, _ := strings.Cut(tools.Go, "@")
	_, version, _ := strings.Cut(image, ":")
	dir := "bin/" + release + "-go" + version // an older Go can't read newer code
	if exists(filepath.Join(paths.Cache(), goCache, dir, "govulncheck")) {
		return "/cache/" + dir + "/govulncheck", nil
	}
	flags := []string{"-e", "GOBIN=/cache/" + dir, "-e", "GOPATH=/cache/tmp/gopath", "-e", "GOCACHE=/cache/build",
		"-e", "GOFLAGS=-modcacherw"} // or ~/.cache/isec couldn't be deleted
	return "/cache/" + dir + "/govulncheck", update(ctx, tools.Go, goCache, flags, "go", "install", tools.Govulncheck)
}

var (
	vulnDBURL    = "https://vuln.go.dev/vulndb.zip"
	vulnDBClient = &http.Client{Timeout: 2 * time.Minute}
)

const maxVulnDB = 1 << 30

// vulnDB returns the container's URL of today's copy of the whole Go vulnerability database. By default
// govulncheck asks the server for the entries it needs, which shows what the repo uses.
func vulnDB(ctx context.Context) (string, error) {
	root := filepath.Join(paths.Cache(), goCache, "db")
	today := time.Now().UTC().Format(time.DateOnly)
	dir := filepath.Join(root, today)
	if !exists(dir) {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return "", err
		}
		old, _ := os.ReadDir(root)
		if err := downloadVulnDB(ctx, root, dir); err != nil {
			return "", fmt.Errorf("download the Go vulnerability database: %w", err)
		}
		for _, o := range old {
			_ = os.RemoveAll(filepath.Join(root, o.Name()))
		}
	}
	return "file:///cache/db/" + today, nil
}

func downloadVulnDB(ctx context.Context, root, dir string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vulnDBURL, nil)
	if err != nil {
		return err
	}
	resp, err := vulnDBClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVulnDB))
	if err != nil {
		return err
	}
	z, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(root, "new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	// CopyFS refuses names that lead outside tmp
	if err := os.CopyFS(tmp, z); err != nil {
		return err
	}
	if !exists(filepath.Join(tmp, "index", "modules.json")) {
		return errors.New("unexpected content")
	}
	return os.Rename(tmp, dir)
}
