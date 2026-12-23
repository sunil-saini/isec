package runners

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
)

// Govulncheck reports only vulns whose vulnerable function the code actually calls.
var Govulncheck = Runner{
	Name: "govulncheck",
	Skip: func(e *Env) string {
		if !e.Repo.Has(repo.Go) {
			return "no go.mod"
		}
		return needDocker(e)
	},
	Run: runGovulncheck,
}

type vulnMsg struct {
	OSV *struct {
		ID, Summary string
		Aliases     []string
	}
	Finding *struct {
		OSV          string
		FixedVersion string `json:"fixed_version"`
		Trace        []struct{ Module, Version, Package, Function string }
	}
}

func runGovulncheck(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
	db, err := vulnDB(ctx)
	if err != nil {
		return nil, "", err
	}
	exe, err := installGovulncheck(ctx)
	if err != nil {
		return nil, "", err
	}
	var out []findings.Finding
	var errs []error
	for _, mod := range e.Repo.GoModules {
		res, err := goRun(ctx, e, mod, exe, "-db", db, "-format", "json", "./...")
		if err != nil {
			return nil, "", err
		}
		fs, err := parseGovulncheck(res.Stdout, mod)
		if err != nil || (res.Code != 0 && len(fs) == 0) {
			errs = append(errs, fmt.Errorf("%s: %w", mod, cmp.Or(err, goError(res.Stderr))))
			continue
		}
		out = append(out, fs...)
	}
	return out, "", errors.Join(errs...)
}

func parseGovulncheck(b []byte, mod string) ([]findings.Finding, error) {
	osv := map[string]struct {
		summary string
		aliases []string
	}{}
	seen := map[string]bool{}
	var out []findings.Finding
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		var m vulnMsg
		err := dec.Decode(&m)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if m.OSV != nil {
			osv[m.OSV.ID] = struct {
				summary string
				aliases []string
			}{m.OSV.Summary, m.OSV.Aliases}
		}
		f := m.Finding
		if f == nil || len(f.Trace) == 0 || f.Trace[0].Function == "" {
			continue // module- or package-level only: not called
		}
		if f.Trace[0].Module == "stdlib" {
			continue // about the Go in isec's container, not the project's
		}
		k := f.OSV + "|" + f.Trace[0].Module
		if seen[k] {
			continue
		}
		seen[k] = true
		o := osv[f.OSV]
		target := filepath.Join(mod, "go.mod")
		msg := strings.TrimSpace(o.summary + " " + strings.Join(o.aliases, " "))
		out = append(out, findings.Finding{
			Tool: "govulncheck", Category: findings.Vuln, Severity: findings.High,
			Rule: f.OSV, Aliases: o.aliases, Message: msg, Package: f.Trace[0].Module, Version: f.Trace[0].Version,
			Fixed: f.FixedVersion, Target: target,
		})
	}
	return out, nil
}
