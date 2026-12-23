package runners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/paths"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/tools"
)

const scanners = "--scanners"

// skipDirs hold other projects' code, or test data that is wrong on purpose.
var skipDirs = []string{"node_modules", "vendor", ".terraform", ".venv", "testdata"}

// TrivyFS: dependency vulns from lockfiles (go.mod, requirements, ...) and misconfigurations
// in Dockerfiles, Terraform and Kubernetes YAML. Secrets are gitleaks' job.
var TrivyFS = Runner{
	Name: "trivy-fs",
	Skip: needDocker,
	Run: func(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
		args := []string{"fs", scanners, "vuln,misconfig", "--skip-dirs", "**/" + strings.Join(skipDirs, ",**/"), "."}
		if !e.Repo.Has(repo.Java) {
			fs, _, err := runTrivy(ctx, e, "trivy-fs.json", args, "")
			return fs, "", err
		}
		fs, log, err := runTrivy(ctx, e, "trivy-fs.json", append(args, "--debug"), "")
		if err != nil {
			return fs, "", err
		}
		note, err := missingPoms(log)
		return fs, note, err
	},
}

var missingPom = regexp.MustCompile(`err="(\S+) was not found in local/remote repositories"`)

// missingPoms: Trivy only logs a Maven package it can't read, whose own dependencies then go
// unchecked. A few are normal, such as test tools; with most missing the scan didn't happen.
func missingPoms(log []byte) (note string, err error) {
	missing := map[string]bool{}
	for _, m := range missingPom.FindAllSubmatch(log, -1) {
		missing[string(m[1])] = true
	}
	if len(missing) == 0 {
		return "", nil
	}
	note = findings.Plural(len(missing), "Maven package") + " not in ~/.m2, so their own dependencies were not checked"
	if 2*len(missing) >= bytes.Count(log, []byte("[pom] Resolving...")) {
		return "", errors.New(note + "; build the project once, then scan again")
	}
	return note, nil
}

var TrivyImage = Runner{
	Name: "trivy-image",
	Skip: needImage,
	Run: func(ctx context.Context, e *Env) ([]findings.Finding, string, error) {
		return eachImage(e, func(i int, img Image) ([]findings.Finding, error) {
			args := []string{"image", scanners, "vuln,secret,misconfig", "--input", img.Tar}
			fs, _, err := runTrivy(ctx, e, fmt.Sprintf("trivy-image-%d.json", i), args, img.Name)
			return fs, err
		})
	},
}

type trivyResult struct {
	Target          string
	Vulnerabilities []struct {
		VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity, Title string
	}
	Misconfigurations []struct {
		ID, Title, Message, Severity, Status string
		CauseMetadata                        struct{ StartLine int }
	}
	Secrets []struct {
		RuleID, Title, Severity string
		StartLine               int
	}
}

func ignoreFile(root string) []string {
	for _, f := range []string{".trivyignore.yaml", ".trivyignore"} {
		if exists(filepath.Join(root, f)) {
			return []string{"--ignorefile", f}
		}
	}
	return nil
}

// mavenCache shares the dependencies Maven already downloaded: Trivy needs them to see indirect
// ones. Only that folder, since ~/.m2/settings.xml can hold passwords.
func mavenCache(e *Env) []string {
	home, err := os.UserHomeDir()
	if err != nil || !e.Repo.Has(repo.Java) {
		return nil
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(home, ".m2", "repository"))
	if err != nil {
		return nil
	}
	// Made here, or Docker would create it as root
	if err := os.MkdirAll(filepath.Join(paths.Cache(), "trivy", "home", ".m2", "repository"), 0o700); err != nil {
		return nil
	}
	return []string{"-v", dir + ":/cache/home/.m2/repository:ro"}
}

// trivyFlags: the repo's own trivy.yaml could name another vulnerability database, and every
// repo shares the cache.
var trivyFlags = []string{"--config", "/dev/null", "--disable-telemetry", "--skip-version-check", "--cache-dir", "/cache"}

// updateTrivy scans an empty folder: that downloads the vulnerabilities and the configuration checks.
func updateTrivy(ctx context.Context) error {
	if err := update(ctx, tools.Trivy, "trivy", nil, append([]string{"fs", "--quiet", scanners, "vuln,misconfig", "/mnt"}, trivyFlags...)...); err != nil {
		return err
	}
	if exists(filepath.Join(paths.Cache(), "trivy", "java-db")) {
		return updateJavaDB(ctx)
	}
	return nil
}

// updateJavaDB is apart as it is large, and only images with .jar files need it.
func updateJavaDB(ctx context.Context) error {
	return update(ctx, tools.Trivy, "trivy", nil, append([]string{"image", "--quiet", "--download-java-db-only"}, trivyFlags...)...)
}

func runTrivy(ctx context.Context, e *Env, name string, args []string, image string) (fs []findings.Finding, log []byte, err error) {
	if err := updateTrivy(ctx); err != nil {
		return nil, nil, err
	}
	out := e.file(name)
	full := append([]string{args[0], "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan", "--format", "json", "--output", out}, trivyFlags...)
	full = append(append(full, ignoreFile(e.Repo.Root)...), args[1:]...)
	res, err := container(ctx, e, tools.Trivy, "trivy", mavenCache(e), full...)
	if err == nil && res.Code != 0 && bytes.Contains(res.Stderr, []byte("Java DB")) {
		if err := updateJavaDB(ctx); err != nil {
			return nil, nil, err
		}
		res, err = container(ctx, e, tools.Trivy, "trivy", mavenCache(e), full...)
	}
	if err != nil {
		return nil, nil, err
	}
	if res.Code != 0 {
		return nil, nil, fmt.Errorf("trivy %s: %s", args[0], execx.Tail(res.Stderr, 3))
	}
	var rep struct{ Results []trivyResult }
	if err := readJSON(out, "trivy report", &rep); err != nil {
		return nil, nil, err
	}
	for _, r := range rep.Results {
		fs = append(fs, r.findings(image)...)
	}
	return fs, res.Stderr, nil
}

// findings: an image scan reports against the image, a repo scan against the lockfile or file.
func (r trivyResult) findings(image string) []findings.Finding {
	target := r.Target
	if image != "" {
		target = image
	}
	var fs []findings.Finding
	for _, v := range r.Vulnerabilities {
		fs = append(fs, findings.Finding{
			Tool: "trivy", Category: findings.Vuln, Severity: findings.ParseSeverity(v.Severity),
			Rule: v.VulnerabilityID, Message: v.Title, Package: v.PkgName, Version: v.InstalledVersion,
			Fixed: v.FixedVersion, Target: target,
		})
	}
	for _, m := range r.Misconfigurations {
		if m.Status != "" && m.Status != "FAIL" {
			continue
		}
		fs = append(fs, findings.Finding{
			Tool: "trivy", Category: findings.Misconfig, Severity: findings.ParseSeverity(m.Severity),
			Rule: m.ID, Message: m.Title + ": " + m.Message, File: r.Target, Line: m.CauseMetadata.StartLine, Target: image,
		})
	}
	for _, s := range r.Secrets {
		fs = append(fs, findings.Finding{
			Tool: "trivy", Category: findings.Secret, Severity: findings.ParseSeverity(s.Severity),
			Rule: s.RuleID, Message: s.Title, File: r.Target, Line: s.StartLine, Target: image,
		})
	}
	return fs
}
