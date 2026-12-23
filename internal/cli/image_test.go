package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/findings"
	"github.com/sunil-saini/isec/internal/repo"
	"github.com/sunil-saini/isec/internal/runners"
)

func imageRunner(name string, seen *string) runners.Runner {
	return runners.Runner{
		Name: name,
		Skip: func(e *runners.Env) string {
			if len(e.Images) == 0 {
				return "no image"
			}
			return ""
		},
		Run: func(_ context.Context, e *runners.Env) ([]findings.Finding, string, error) {
			var names []string
			for _, img := range e.Images {
				names = append(names, img.Name)
			}
			*seen = strings.Join(names, " ")
			return []findings.Finding{{Tool: "trivy", Category: findings.Vuln, Severity: findings.High, Rule: "CVE-1", Package: "busybox", Version: "1", Fixed: "2", Target: e.Images[0].Name}}, "", nil
		},
	}
}

func TestNoBuildWithMaliciousPackage(t *testing.T) {
	root := newRepo(t)
	var seen string
	bad := fakeRunner("grype-fs", findings.Finding{Tool: "grype", Category: findings.Vuln, Severity: findings.Critical, Rule: "GHSA-1", Package: "chalk", Version: "5.6.1", Target: "package-lock.json", Malicious: true})
	broken := fakeRunner("grype-fs")
	broken.Run = func(context.Context, *runners.Env) ([]findings.Finding, string, error) { return nil, "", errBoom }
	for want, rn := range map[string]runners.Runner{"malicious package chalk 5.6.1": bad, "can't be ruled out": broken} {
		useRunners(t, rn, imageRunner("grype", &seen))
		f := fakeExec(t)
		if _, out, _ := scanIn(t, root, "--full"); f.ran("build") || seen != "" || !strings.Contains(strings.Join(strings.Fields(out), " "), want) {
			t.Errorf("%s: built %v\n%s", want, f.ran("build"), out)
		}
	}
}

func TestScanImageOptions(t *testing.T) {
	root := newRepo(t)
	var seen string
	useRunners(t, imageRunner("grype", &seen))

	f := fakeExec(t)
	if code, _, _ := scanIn(t, root, "--full", "--image", "nginx:1"); code != 1 || seen != "nginx:1" || f.ran("build") {
		t.Errorf("--image: code %d image %q", code, seen)
	}

	seen = ""
	f = fakeExec(t)
	if _, out, _ := scanIn(t, root, "--full", "--no-image"); seen != "" || f.ran("build") || !strings.Contains(out, "no image") {
		t.Errorf("--no-image built or scanned:\n%s", out)
	}

	f = fakeExec(t)
	f.fail["build"] = execx.Result{Code: 1, Stderr: []byte("bad FROM")}
	if _, out, _ := scanIn(t, root, "--full"); !strings.Contains(out, "docker build: bad FROM") {
		t.Errorf("build failure:\n%s", out)
	}

	for _, r := range []execx.Result{{Code: -1}, {Code: 1, Stderr: []byte("no space")}} {
		f = fakeExec(t)
		f.fail["save"] = r
		if _, out, _ := scanIn(t, root, "--full"); !strings.Contains(out, "docker save") {
			t.Errorf("save failure:\n%s", out)
		}
	}

	f = fakeExec(t)
	f.fail["info"] = execx.Result{Code: 1}
	if _, out, _ := scanIn(t, root, "--full"); f.ran("build") || !strings.Contains(out, "no image") {
		t.Errorf("docker down:\n%s", out)
	}

	fakeExec(t)
	outside := t.TempDir()
	put(t, outside, "Dockerfile", "FROM scratch\n")
	for link, to := range map[string]string{"out": outside, "in": root} {
		if err := os.Symlink(to, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkDockerfile(root, "in/Dockerfile"); err != nil {
		t.Errorf("link inside the repo: %v", err)
	}
	for _, name := range []string{"nope/Dockerfile", "../Dockerfile", root + "/Dockerfile", "out/Dockerfile"} {
		if code, _, errOut := scanIn(t, root, "--dockerfile", name); code != 2 || !strings.Contains(errOut, "--dockerfile "+name) {
			t.Errorf("%s: code %d: %s", name, code, errOut)
		}
	}
}

func TestImageInput(t *testing.T) {
	for name, want := range map[string]bool{"go.sum": true, "Dockerfile.dev": true, "api.Dockerfile": true,
		"requirements-dev.txt": true, "main.go": false, "requirements.md": false} {
		if imageInput(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

func TestScanEveryDockerfile(t *testing.T) {
	root := newRepo(t)
	for _, dir := range []string{"web", "api", "ignored"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		put(t, root, dir+"/Dockerfile", "FROM scratch\n")
	}
	put(t, root, ".gitignore", "ignored\n")
	git(t, root, "add", ".")
	git(t, root, "commit", "-q", "-m", "images")
	git(t, root, "branch", "-f", "main")
	var seen string
	useRunners(t, imageRunner("grype", &seen))

	f := fakeExec(t)
	scanIn(t, root, "--full")
	if seen != "image from Dockerfile image from api/Dockerfile image from web/Dockerfile" {
		t.Errorf("--full scanned %q", seen)
	}

	put(t, root, "web/package.json", "{}\n")
	_, out, _ := scanIn(t, root, "--base", "main")
	if seen != "image from Dockerfile image from web/Dockerfile" || !strings.Contains(out, "1 unchanged image") {
		t.Errorf("web changed, scanned %q:\n%s", seen, out)
	}

	f.fail["build"] = execx.Result{Code: 1, Stderr: []byte("no such file")}
	f.calls = nil
	code, out, _ := scanIn(t, root, "--full", "--dockerfile", "web/Dockerfile")
	builds := slices.DeleteFunc(slices.Clone(f.calls), func(c []string) bool { return c[1] != "build" })
	if code != 2 || len(builds) != 2 || builds[0][len(builds[0])-1] != filepath.Join(root, "web") || builds[1][len(builds[1])-1] != root {
		t.Errorf("code %d, builds %v:\n%s", code, builds, out)
	}
}

func TestImageTag(t *testing.T) {
	r := &repo.Repo{Root: "/r", Name: "r"}
	for df, want := range map[string]string{"Dockerfile": ":local", "a/b c/Dockerfile": ":local-a-b-c", "Dockerfile.dev": ":local-Dockerfile.dev"} {
		if got := imageTag(r, df); got != "isec/"+r.ID()+want {
			t.Errorf("%s: %s", df, got)
		}
	}
	if got := imageTag(r, strings.Repeat("x", 300)+"/Dockerfile"); len(got) != len("isec/"+r.ID()+":")+128 {
		t.Errorf("long tag: %d", len(got))
	}
}
