package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/runners"
)

const dockerBuild = findings.BuildStep

// checkDockerfile refuses one that is missing or outside the repo.
func checkDockerfile(root, name string) error {
	if !filepath.IsLocal(name) {
		return fmt.Errorf("--dockerfile %s: give a path inside the repo, relative to its root", name)
	}
	file, err := filepath.EvalSymlinks(filepath.Join(root, name))
	if err != nil {
		return fmt.Errorf("--dockerfile %s: not found in %s", name, root)
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		return err
	}
	if rel, err := filepath.Rel(root, file); err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("--dockerfile %s: links to a file outside the repo", name)
	}
	return nil
}

func isImageRunner(name string) bool {
	return name == runners.TrivyImage.Name || name == runners.Grype.Name
}

func (s *session) runImage(ctx context.Context, rs []runners.Runner, before *sync.WaitGroup) {
	if len(rs) == 0 {
		return
	}
	if reason := s.imageSkip(); reason != "" {
		for _, rn := range rs {
			s.record(findings.Status{Tool: rn.Name, State: findings.Skipped, Detail: reason}, nil)
		}
		return
	}
	before.Wait()
	s.prepareImages(ctx)
	var wg sync.WaitGroup
	for _, rn := range rs {
		wg.Go(func() { s.run(ctx, rn) })
	}
	wg.Wait()
	for _, img := range s.env.Images {
		_ = os.Remove(img.Tar)
	}
}

// imageSkip: in changed mode an image is only rebuilt when its recipe or dependencies move.
func (s *session) imageSkip() string {
	if s.opts.noImage || s.opts.image != "" || len(s.dockerfiles()) == 0 || len(s.toBuild()) > 0 {
		return ""
	}
	return "no Dockerfile or dependency change on this branch (--full scans the image)"
}

func (s *session) dockerfiles() []string {
	if s.opts.dockerfile != "" {
		return []string{s.opts.dockerfile}
	}
	return s.repo.Dockerfiles
}

func (s *session) toBuild() []string {
	var out []string
	for _, df := range s.dockerfiles() {
		if s.opts.full || imageInputsChanged(s.repo, df) {
			out = append(out, df)
		}
	}
	return out
}

func (s *session) prepareImages(ctx context.Context) {
	if s.opts.noImage || !s.env.Docker {
		return
	}
	if s.opts.image != "" {
		if err := s.addImage(ctx, s.opts.image, s.opts.image); err != nil {
			s.record(findings.Status{Tool: dockerBuild, State: findings.Errored, Detail: err.Error()}, nil)
		}
		return
	}
	files := s.toBuild()
	if len(files) == 0 {
		return
	}
	if reason := s.unsafeToBuild(); reason != "" {
		s.record(findings.Status{Tool: dockerBuild, State: findings.Errored, Detail: "not built: " + reason}, nil)
		return
	}
	var built, failed []string
	for _, df := range files {
		tag, err := build(ctx, s.repo, df, s.opts.full, s.progress)
		if err == nil {
			err = s.addImage(ctx, tag, findings.ImageFrom+filepath.ToSlash(df))
		}
		if err != nil {
			failed = append(failed, df+": "+err.Error())
			continue
		}
		built = append(built, filepath.ToSlash(df))
	}
	st := findings.Status{Tool: dockerBuild, State: findings.Ran, Detail: strings.Join(built, ", ")}
	if len(failed) > 0 {
		st.State, st.Detail = findings.Errored, strings.Join(failed, " · ")+" (pass --image or --no-image)"
	}
	if n := len(s.dockerfiles()) - len(files); n > 0 {
		st.Detail += " · " + findings.Plural(n, "unchanged image") + " not scanned (--full scans all)"
	}
	s.record(st, nil)
}

// unsafeToBuild: a build installs the project's packages, which runs a malicious one.
func (s *session) unsafeToBuild() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.found {
		if f.Malicious {
			return "it could install the malicious package " + f.Package + " " + f.Version
		}
	}
	if s.statuses[runners.GrypeFS.Name].State == findings.Errored {
		return runners.GrypeFS.Name + " failed, so malicious packages can't be ruled out"
	}
	return ""
}

// addImage: name is what the report calls the image.
func (s *session) addImage(ctx context.Context, image, name string) error {
	tar := filepath.Join(s.env.Work, fmt.Sprintf("image-%d.tar", len(s.env.Images)))
	if err := save(ctx, image, tar); err != nil {
		return err
	}
	s.env.Images = append(s.env.Images, runners.Image{Name: name, Tar: tar})
	return nil
}

var notTag = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// imageTag names a throwaway image; nothing is pushed.
func imageTag(r *repo.Repo, dockerfile string) string {
	tag := "local"
	if part := strings.TrimSuffix(filepath.ToSlash(filepath.Clean(dockerfile)), "Dockerfile"); part != "" {
		tag += "-" + strings.Trim(notTag.ReplaceAllString(part, "-"), "-")
	}
	return "isec/" + r.ID() + ":" + tag[:min(len(tag), 128)] // Docker's limit
}

// build tries the Dockerfile's own folder as the context, then the repo root: both are common.
func build(ctx context.Context, r *repo.Repo, dockerfile string, fresh bool, p *progress) (string, error) {
	if err := checkDockerfile(r.Root, dockerfile); err != nil {
		return "", err
	}
	df := filepath.Join(r.Root, dockerfile)
	tag := imageTag(r, dockerfile)
	name := dockerBuild
	contexts := []string{filepath.Dir(df)}
	if contexts[0] != r.Root {
		name += " " + findings.Clean(filepath.Dir(dockerfile))
		contexts = append(contexts, r.Root)
	}
	args := []string{"build", "-q", "-f", df, "-t", tag}
	if fresh {
		// A cached "apk upgrade" or "apt-get upgrade" layer hides fixes CI's fresh build gets;
		// cache mounts (Go modules, build cache) still apply
		args = append(args, "--pull", "--no-cache")
	}
	start := p.start(name)
	runners.RepoMount.Lock()
	defer runners.RepoMount.Unlock()
	var first error
	for _, dir := range contexts {
		err := dockerRun(ctx, r.Root, append(slices.Clone(args), dir)...)
		if err == nil {
			p.done(name, start, false)
			return tag, nil
		}
		first = cmp.Or(first, err)
	}
	p.done(name, start, true)
	return "", fmt.Errorf("docker build: %w", first)
}

func dockerRun(ctx context.Context, dir string, args ...string) error {
	res, err := execx.Run(ctx, dir, "docker", args...)
	if err == nil && res.Code != 0 {
		err = errors.New(execx.Tail(res.Stderr, 4))
	}
	return err
}

// save exports the image for the scanner containers, so they need no docker socket.
func save(ctx context.Context, image, tar string) error {
	_ = os.Remove(tar)
	if err := dockerRun(ctx, "", "save", "-o", tar, image); err != nil {
		return fmt.Errorf("docker save %s: %w", image, err)
	}
	return nil
}

var imageDeps = []string{"go.mod", "go.sum", ".dockerignore", "pyproject.toml", "poetry.lock", "uv.lock",
	"Pipfile", "Pipfile.lock", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
	"pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "libs.versions.toml",
	"Gemfile.lock", "composer.lock", "Cargo.lock", "packages.lock.json"}

// imageInputsChanged: a dependency file counts for the images built in its folder, above or
// below it.
func imageInputsChanged(r *repo.Repo, dockerfile string) bool {
	df := filepath.ToSlash(filepath.Clean(dockerfile))
	for _, f := range r.ChangedFiles() {
		if f == df || imageInput(path.Base(f)) && (within(path.Dir(f), path.Dir(df)) || within(path.Dir(df), path.Dir(f))) {
			return true
		}
	}
	return false
}

func within(dir, parent string) bool {
	return parent == "." || dir == parent || strings.HasPrefix(dir, parent+"/")
}

func imageInput(base string) bool {
	return slices.Contains(imageDeps, base) ||
		strings.HasPrefix(base, "Dockerfile") || strings.HasSuffix(base, ".Dockerfile") ||
		(strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"))
}
