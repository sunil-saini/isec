package runners

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
)

func coverageFile(i int) string { return fmt.Sprintf("coverage-%d.out", i) }

func gotestFile(i int) string { return fmt.Sprintf("gotest-%d.json", i) }

// goTests feeds coverage only: a failing test is noted, not fatal.
func goTests(ctx context.Context, e *Env) string {
	if !e.Repo.Has(repo.Go) {
		return ""
	}
	failed := 0
	for i, mod := range e.Repo.GoModules {
		if !testModule(ctx, e, i, mod) {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Sprintf("go test failed in %d module(s), coverage partial", failed)
	}
	return ""
}

// testModule runs the module's tests (changed packages only, unless --full) and reports
// whether they passed. Old reports go first, so a skipped run never uploads stale coverage.
func testModule(ctx context.Context, e *Env, i int, mod string) bool {
	_ = os.Remove(e.file(coverageFile(i)))
	_ = os.Remove(e.file(gotestFile(i)))
	pkgs := []string{"./..."}
	if !e.Full {
		pkgs = changedPackages(e.Repo.Root, e.Repo.GoModules, mod, e.Repo.ChangedFiles())
	}
	if e.NoTests || len(pkgs) == 0 {
		return true
	}
	fmt.Fprintf(e.Log, "  · sonar: go test %s (in %s)\n", findings.Clean(strings.Join(pkgs, " ")), findings.Clean(mod))
	args := append([]string{"test", "-timeout", "10m", "-coverprofile=" + e.file(coverageFile(i)), "-json"}, pkgs...)
	res, err := execx.Run(ctx, filepath.Join(e.Repo.Root, mod), "go", args...)
	if err != nil {
		return false
	}
	if err := os.WriteFile(e.file(gotestFile(i)), res.Stdout, 0o644); err != nil {
		return false
	}
	return res.Code == 0
}

// changedPackages lists, as ./dir patterns relative to mod, the packages of mod that hold a
// changed .go file.
func changedPackages(root string, modules []string, mod string, changed []string) []string {
	var out []string
	for _, f := range changed {
		if !goSource(f) || moduleOf(f, modules) != mod {
			continue
		}
		pkg, dir := packageOf(f, mod)
		if !slices.Contains(out, pkg) && exists(filepath.Join(root, mod, dir)) {
			out = append(out, pkg)
		}
	}
	return out
}

func goSource(f string) bool {
	p := "/" + f
	return strings.HasSuffix(f, ".go") && !strings.Contains(p, "/testdata/") && !strings.Contains(p, "/vendor/")
}

// moduleOf: a file belongs to the deepest module above it.
func moduleOf(f string, modules []string) string {
	owner, depth := "", -1
	for _, m := range modules {
		d := 0
		if m != "." {
			if !strings.HasPrefix(f, m+"/") {
				continue
			}
			d = len(m)
		}
		if d > depth {
			owner, depth = m, d
		}
	}
	return owner
}

func packageOf(f, mod string) (pkg, dir string) {
	dir = filepath.Dir(f)
	if mod != "." {
		dir, _ = filepath.Rel(mod, dir)
	}
	if dir == "." {
		return ".", dir
	}
	return "./" + filepath.ToSlash(dir), dir
}

func reportPaths(e *Env) (string, string) {
	var cov, rep []string
	for i := range e.Repo.GoModules {
		if fi, err := os.Stat(e.file(coverageFile(i))); err == nil && fi.Size() > 0 {
			cov = append(cov, "/scanwork/"+coverageFile(i))
			rep = append(rep, "/scanwork/"+gotestFile(i))
		}
	}
	return strings.Join(cov, ","), strings.Join(rep, ",")
}
