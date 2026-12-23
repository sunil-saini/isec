package runners

import (
	"context"
	"fmt"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/tools"
)

// grypeEnv wins over the repo's .grype.yaml, which could name another vulnerability database:
// every repo shares the cache.
var grypeEnv = []string{
	"-e", "GRYPE_DB_CACHE_DIR=/cache/db",
	"-e", "GRYPE_DB_UPDATE_URL=https://grype.anchore.io/databases",
	"-e", "GRYPE_DB_CA_CERT=",
	"-e", "GRYPE_DB_AUTO_UPDATE=true",
	"-e", "GRYPE_CHECK_FOR_APP_UPDATE=false",
}

// Grype reads .grype.yaml from the repo root (its cwd) for accepted findings.
var Grype = Runner{
	Name: "grype",
	Skip: needImage,
	Run:  runGrype,
}

type grypeVuln struct {
	ID, Severity, Description string
	Fix                       struct {
		Versions []string
		State    string
	}
}

type grypeReport struct {
	Matches []struct {
		Vulnerability          grypeVuln
		RelatedVulnerabilities []struct{ ID string }
		Artifact               struct{ Name, Version string }
	}
}

func runGrype(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
	return eachImage(e, func(i int, img Image) ([]findings.Finding, error) {
		return grypeImage(ctx, e, e.file(fmt.Sprintf("grype-%d.json", i)), img)
	})
}

func grypeImage(ctx context.Context, e *Env, out string, img Image) ([]findings.Finding, error) {
	res, err := container(ctx, e, tools.Grype, "grype", grypeEnv,
		"docker-archive:"+img.Tar, "-q", "-o", "json", "--file", out)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("grype: %s", execx.Tail(res.Stderr, 3))
	}
	var rep grypeReport
	if err := readJSON(out, "grype report", &rep); err != nil {
		return nil, err
	}
	var fs []findings.Finding
	for _, m := range rep.Matches {
		v := m.Vulnerability
		var aliases []string
		for _, r := range m.RelatedVulnerabilities {
			aliases = append(aliases, r.ID)
		}
		fs = append(fs, findings.Finding{
			Tool: "grype", Category: findings.Vuln, Severity: findings.ParseSeverity(v.Severity),
			Rule: v.ID, Aliases: aliases, Message: v.Description, Package: m.Artifact.Name,
			Version: m.Artifact.Version, Fixed: v.fixed(), Target: img.Name,
		})
	}
	return fs, nil
}

func (v grypeVuln) fixed() string {
	if v.Fix.State == "fixed" && len(v.Fix.Versions) > 0 {
		return v.Fix.Versions[0]
	}
	return ""
}
