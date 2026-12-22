// Package runners holds the scanners, one file each. All of them turn their tool's output
// into findings.Finding.
package runners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
)

type Env struct {
	Repo    *repo.Repo
	Full    bool
	Work    string  // per-repo report dir, outside the repo
	Images  []Image // empty = no image scanners
	NoTests bool
	Docker  bool // daemon reachable
	Log     io.Writer
}

type Image struct {
	Name string
	Tar  string // docker save of it, read by the scanner containers
}

type Runner struct {
	Name string
	Bin  string // host binary it needs besides docker; empty = none
	// Skip returns a reason when the runner doesn't apply to this repo.
	Skip func(*Env) string
	Run  func(context.Context, *Env) ([]findings.Finding, string, error)
}

func (e *Env) file(name string) string { return filepath.Join(e.Work, name) }

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// All in run order; image runners go last since they wait for the build.
func All() []Runner {
	return []Runner{Gitleaks, Sonar, TrivyFS, Govulncheck, TrivyImage, Grype}
}

func needDocker(e *Env) string {
	if !e.Docker {
		return "docker is not running"
	}
	return ""
}

func needImage(e *Env) string {
	if r := needDocker(e); r != "" {
		return r
	}
	if len(e.Images) == 0 {
		return "no image to scan (no Dockerfile, a failed build, or --no-image)"
	}
	return ""
}

// eachImage goes on after a failure, so one bad image doesn't hide the others' findings.
func eachImage(e *Env, scan func(i int, img Image) ([]findings.Finding, error)) ([]findings.Finding, string, error) {
	var out []findings.Finding
	var errs []error
	for i, img := range e.Images {
		fs, err := scan(i, img)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", img.Name, err))
		}
		out = append(out, fs...)
	}
	detail := ""
	if n := len(e.Images); n > 1 {
		detail = findings.Plural(n, "image")
	}
	return out, detail, errors.Join(errs...)
}

// readJSON loads a scanner's report; what names it in the error.
func readJSON(path, what string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}
