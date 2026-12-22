package runners

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/tools"
)

// Govulncheck reports only vulns whose vulnerable function the code actually calls.
var Govulncheck = Runner{
	Name: "govulncheck",
	Bin:  "go",
	Skip: func(e *Env) string {
		if !e.Repo.Has(repo.Go) {
			return "no go.mod"
		}
		return ""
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
	var out []findings.Finding
	var errs []error
	for _, mod := range e.Repo.GoModules {
		dir := filepath.Join(e.Repo.Root, mod)
		res, err := execx.Run(ctx, dir, "go", "run", tools.Govulncheck, "-format", "json", "./...")
		if err != nil {
			return nil, "", err
		}
		fs, err := parseGovulncheck(res.Stdout, mod)
		if err != nil || (res.Code != 0 && len(fs) == 0) {
			msg := execx.Tail(res.Stderr, 2)
			if err != nil {
				msg = err.Error() + ": " + msg
			}
			errs = append(errs, fmt.Errorf("%s: %s", mod, msg))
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
		k := f.OSV + "|" + f.Trace[0].Module
		if seen[k] {
			continue
		}
		seen[k] = true
		o := osv[f.OSV]
		target := filepath.Join(mod, "go.mod")
		msg := strings.TrimSpace(o.summary + " " + strings.Join(o.aliases, " "))
		// stdlib findings describe the Go toolchain on this machine; the release build may use
		// another, so they inform rather than block
		stdlib := f.Trace[0].Module == "stdlib"
		if stdlib {
			msg = "[local Go toolchain] " + msg
		}
		out = append(out, findings.Finding{
			Tool: "govulncheck", Category: findings.Vuln, Severity: findings.High,
			Rule: f.OSV, Aliases: o.aliases, Message: msg, Package: f.Trace[0].Module, Version: f.Trace[0].Version,
			Fixed: f.FixedVersion, Target: target, Advisory: stdlib,
		})
	}
	return out, nil
}
