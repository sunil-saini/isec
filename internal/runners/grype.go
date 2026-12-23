package runners

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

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
	"-e", "GRYPE_DB_AUTO_UPDATE=false",
	"-e", "GRYPE_CHECK_FOR_APP_UPDATE=false",
}

// GrypeFS knows malicious packages, most of which Trivy doesn't.
var GrypeFS = Runner{
	Name: "grype-fs",
	Skip: needDocker,
	Run: func(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
		args := []string{"dir:."}
		for _, d := range skipDirs {
			args = append(args, "--exclude", "./**/"+d+"/**")
		}
		fs, err := runGrype(ctx, e, "grype-fs.json", args, "")
		return fs, "", err
	},
}

// Grype reads .grype.yaml from the repo root (its cwd) for accepted findings.
var Grype = Runner{
	Name: "grype",
	Skip: needImage,
	Run: func(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
		return eachImage(e, func(i int, img Image) ([]findings.Finding, error) {
			return runGrype(ctx, e, fmt.Sprintf("grype-%d.json", i), []string{"docker-archive:" + img.Tar}, img.Name)
		})
	},
}

type grypeVuln struct {
	ID, Severity, Description string
	Fix                       struct {
		Versions []string
		State    string
	}
	CWEs []struct{ CWE string }
}

type grypeArtifact struct {
	Name, Version, PURL string
	Locations           []struct{ Path string }
}

type grypeReport struct {
	Matches []struct {
		Vulnerability          grypeVuln
		RelatedVulnerabilities []struct{ ID string }
		Artifact               grypeArtifact
	}
}

// runGrype reports against image, or against the dependency file when image is empty.
func runGrype(ctx context.Context, e *Env, name string, args []string, image string) ([]findings.Finding, error) {
	if err := update(ctx, tools.Grype, "grype", grypeEnv, "db", "update"); err != nil {
		return nil, err
	}
	out := e.file(name)
	res, err := container(ctx, e, tools.Grype, "grype", grypeEnv, append(args, "-q", "-o", "json", "--file", out)...)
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
		v, target := m.Vulnerability, image
		if image == "" {
			if target = m.Artifact.dependencyFile(); target == "" {
				continue
			}
		}
		var aliases []string
		for _, r := range m.RelatedVulnerabilities {
			aliases = append(aliases, r.ID)
		}
		fs = append(fs, findings.Finding{
			Tool: "grype", Category: findings.Vuln, Severity: findings.ParseSeverity(v.Severity),
			Rule: v.ID, Aliases: aliases, Message: v.Description, Package: m.Artifact.fullName(),
			Version: m.Artifact.Version, Fixed: v.fixed(), Target: target, Malicious: v.malicious(),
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

var malware = regexp.MustCompile(`(?i)^(embedded )?(malware|malicious (code|package)) in `)

// malicious: CWE-506 is embedded malicious code, but most of these advisories have only a title.
func (v grypeVuln) malicious() bool {
	return malware.MatchString(v.Description) || slices.ContainsFunc(v.CWEs, func(c struct{ CWE string }) bool { return c.CWE == "CWE-506" })
}

// fullName adds the Maven group, as Trivy does, so that both tools' findings merge.
func (a grypeArtifact) fullName() string {
	if rest, ok := strings.CutPrefix(a.PURL, "pkg:maven/"); ok {
		if group, _, ok := strings.Cut(rest, "/"); ok {
			return group + ":" + a.Name
		}
	}
	return a.Name
}

var dependencyFiles = []string{"go.mod", "pom.xml", "gradle.lockfile", "poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock",
	"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "composer.lock", "Gemfile.lock", "Cargo.lock",
	"packages.lock.json", "Package.resolved", "Podfile.lock", "pubspec.lock", "mix.lock"}

// dependencyFile is empty for what a build left in the repo, such as a binary: only the
// repo's own choices count.
func (a grypeArtifact) dependencyFile() string {
	for _, l := range a.Locations {
		base := path.Base(l.Path)
		if slices.Contains(dependencyFiles, base) || strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
			return strings.TrimPrefix(l.Path, "/")
		}
	}
	return ""
}
