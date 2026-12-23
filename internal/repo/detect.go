package repo

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type Kind string

const (
	Go            Kind = "go"
	Python        Kind = "python"
	Java          Kind = "java"
	Docker        Kind = "docker"
	Terraform     Kind = "terraform"
	K8s           Kind = "k8s"
	Salt          Kind = "salt"
	RPM           Kind = "rpm"
	GitHubActions Kind = "github-actions"
)

var skipDirs = map[string]bool{".git": true, "vendor": true, "node_modules": true, ".terraform": true, ".venv": true, "venv": true, "testdata": true}

var k8sKind = regexp.MustCompile(`(?m)^kind:\s*(Deployment|StatefulSet|DaemonSet|CronJob|Job|Pod|Service|Ingress|HTTPRoute)\b`)

var (
	actionRuns = regexp.MustCompile(`\bruns["']?\s*:`)
	notComment = regexp.MustCompile(`(?m)^\s*[^\s#]`)
)

func (r *Repo) detect() {
	_ = filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(r.Root, p)
		if d.IsDir() {
			return skipDir(d.Name(), rel)
		}
		r.classify(p, rel, d.Name())
		return nil
	})
}

func skipDir(name, rel string) error {
	if rel != "." && (skipDirs[name] || strings.Count(rel, string(filepath.Separator)) >= 5) {
		return filepath.SkipDir
	}
	return nil
}

func (r *Repo) classify(p, rel, name string) {
	switch {
	case name == "go.mod":
		r.Kinds[Go] = true
		r.GoModules = append(r.GoModules, filepath.Dir(rel))
	case kindOf(name) != "":
		r.Kinds[kindOf(name)] = true
		dir := filepath.Dir(rel)
		if name == "Dockerfile" {
			r.Dockerfiles = append(r.Dockerfiles, rel)
		}
		if kindOf(name) == Java && !slices.Contains(r.JavaModules, dir) {
			r.JavaModules = append(r.JavaModules, dir)
		}
	case isWorkflow(p, rel):
		r.Kinds[GitHubActions] = true
		r.Workflows = append(r.Workflows, filepath.ToSlash(rel))
	case !r.Kinds[K8s] && (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")):
		r.Kinds[K8s] = k8sManifest(p)
	}
}

func kindOf(name string) Kind {
	switch {
	case slices.Contains([]string{"requirements.txt", "pyproject.toml", "setup.py", "Pipfile"}, name):
		return Python
	case slices.Contains([]string{"pom.xml", "build.gradle", "build.gradle.kts"}, name):
		return Java
	case name == "Dockerfile" || strings.HasSuffix(name, ".Dockerfile") || strings.HasPrefix(name, "Dockerfile."):
		return Docker
	case strings.HasSuffix(name, ".tf"):
		return Terraform
	case strings.HasSuffix(name, ".sls"):
		return Salt
	case strings.HasSuffix(name, ".spec"):
		return RPM
	}
	return ""
}

// isWorkflow: a workflow that is all comments is switched off, and other tools have an
// action.yml too, but only GitHub's says what it runs.
func isWorkflow(p, rel string) bool {
	dir, name := filepath.Split(filepath.ToSlash(rel))
	switch {
	case dir == ".github/workflows/" && (strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")):
		b, err := os.ReadFile(p)
		return err != nil || notComment.Match(b)
	case name == "action.yml" || name == "action.yaml":
		b, err := os.ReadFile(p)
		return err != nil || actionRuns.Match(b)
	}
	return false
}

func k8sManifest(p string) bool {
	b, err := os.ReadFile(p)
	return err == nil && len(b) < 1<<20 && k8sKind.Match(b)
}
